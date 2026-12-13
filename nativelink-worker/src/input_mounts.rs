// Copyright 2026 Trace Machina, Inc. All rights reserved.
//
// Licensed under the Functional Source License, Version 1.1, Apache 2.0 Future License (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    See LICENSE file for details
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use nativelink_error::{Code, Error, ResultExt, make_err};
use nativelink_proto::build::bazel::remote::execution::v2::{Command, Directory};
use nativelink_store::ac_utils::get_and_decode_digest;
use nativelink_store::fast_slow_store::FastSlowStore;
use nativelink_util::common::DigestInfo;
use parking_lot::Mutex;

use crate::directory_cache::{DigestLease, DirectoryCache, PreparedDirectory};

/// Selected immutable input subtrees and their cache pins for one action.
/// Pins remain held through cleanup, including after cancelled preparation.
#[derive(Debug)]
pub struct InputMounts {
    cache: Arc<DirectoryCache>,
    patterns: Vec<Pattern>,
    root: PathBuf,
    prepared: Mutex<Vec<(PathBuf, PreparedDirectory)>>,
}

/// One component of a selected path: a name, `*` (any one component) or
/// `**` (any number of components, none included).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Name(String),
    One,
    Any,
}

/// A selected path, relative to the action input root. A path whose
/// components are all names selects exactly that directory, as before
/// patterns existed. Wildcards select directories whose path is not known
/// until the action arrives, such as an output Buck2 names by its content
/// hash (`buck-out/*/art/root/**/__node_modules__/*/installed`).
#[derive(Debug, Clone)]
struct Pattern(Vec<Part>);

impl Pattern {
    fn parse(path: &str) -> Self {
        Self(
            path.split('/')
                .map(|part| match part {
                    "*" => Part::One,
                    "**" => Part::Any,
                    name => Part::Name(name.to_owned()),
                })
                .collect(),
        )
    }

    fn is_literal(&self) -> bool {
        self.0.iter().all(|part| matches!(part, Part::Name(_)))
    }

    /// Whether `path` is a directory this pattern selects.
    fn matches(&self, path: &[&str]) -> bool {
        fn go(parts: &[Part], path: &[&str]) -> bool {
            match (parts.first(), path.first()) {
                (None, None) => true,
                (Some(Part::Any), _) => go(&parts[1..], path) || (!path.is_empty() && go(parts, &path[1..])),
                (None, Some(_)) | (Some(_), None) => false,
                (Some(Part::One), Some(_)) => go(&parts[1..], &path[1..]),
                (Some(Part::Name(name)), Some(component)) => {
                    name == component && go(&parts[1..], &path[1..])
                }
            }
        }
        go(&self.0, path)
    }

    /// Whether `path` is, or is an ancestor of, a directory this pattern
    /// could select.
    fn could_extend(&self, path: &[&str]) -> bool {
        fn go(parts: &[Part], path: &[&str]) -> bool {
            match (parts.first(), path.first()) {
                (_, None) => true,
                (None, Some(_)) => false,
                (Some(Part::Any), Some(_)) => go(&parts[1..], path) || go(parts, &path[1..]),
                (Some(Part::One), Some(_)) => go(&parts[1..], &path[1..]),
                (Some(Part::Name(name)), Some(component)) => {
                    name == component && go(&parts[1..], &path[1..])
                }
            }
        }
        go(&self.0, path)
    }

    /// Whether `path` is inside, equal to, or an ancestor of a directory this
    /// pattern could select. For a literal pattern this is `paths_overlap`.
    fn overlaps(&self, path: &Path) -> bool {
        let components = components(path);
        self.could_extend(&components) || (1..=components.len()).any(|n| self.matches(&components[..n]))
    }

    /// Whether `path` lies inside (or is) a directory this pattern selects.
    fn contains(&self, path: &Path) -> bool {
        let components = components(path);
        (1..=components.len()).any(|n| self.matches(&components[..n]))
    }
}

fn components(path: &Path) -> Vec<&str> {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .collect()
}

/// Validates that mount paths are canonical, nonempty, and non-overlapping.
/// Paths are relative to the action input root. Mounting the whole root would
/// prevent the action from creating outputs.
///
/// A component may be `*` or `**` (see [`Pattern`]); any other component
/// containing `*` is refused, and so is a path of `**` alone, which would
/// select the root. Literal paths must not overlap one another. Wildcard
/// paths may: where two selected directories nest, the outer one is mounted
/// and the walk never reaches the inner one.
pub fn validate_paths(paths: &[String]) -> Result<(), Error> {
    for (i, path) in paths.iter().enumerate() {
        let pattern = Pattern::parse(path);
        let wildcards_valid = path
            .split('/')
            .all(|part| !part.contains('*') || part == "*" || part == "**")
            && !pattern.0.iter().all(|part| *part == Part::Any);
        if !is_canonical_relative(path)
            || !wildcards_valid
            || paths[..i].iter().any(|other| {
                other == path
                    || (pattern.is_literal()
                        && Pattern::parse(other).is_literal()
                        && paths_overlap(Path::new(path), Path::new(other)))
            })
        {
            return Err(make_err!(
                Code::InvalidArgument,
                "Read-only input mount paths must be nonempty, canonical, non-overlapping relative paths: {path:?}"
            ));
        }
    }
    Ok(())
}

/// Checks only the ancestors of selected paths, without walking their contents.
/// Actions without a matching directory should keep using the ordinary cache.
/// `paths` must have passed `validate_paths`.
pub async fn has_mountable_inputs(
    cas_store: &FastSlowStore,
    root_digest: DigestInfo,
    paths: &[String],
    lease: Option<&dyn DigestLease>,
) -> Result<bool, Error> {
    for path in paths {
        let pattern = Pattern::parse(path);
        if !pattern.is_literal() && find_match(cas_store, root_digest, &pattern.0, lease).await? {
            return Ok(true);
        }
    }
    'target: for path in paths.iter().filter(|path| Pattern::parse(path).is_literal()) {
        let mut digest = root_digest;
        for component in path.split('/') {
            if let Some(lease) = lease {
                lease.acquire(&digest);
            }
            let directory = get_and_decode_digest::<Directory>(cas_store, digest.into()).await?;
            let Some(child) = directory
                .directories
                .iter()
                .find(|child| child.name == component)
            else {
                continue 'target;
            };
            digest = child
                .digest
                .as_ref()
                .err_tip(|| "Missing input directory digest")?
                .try_into()?;
        }
        return Ok(true);
    }
    Ok(false)
}

/// Whether the tree at `digest` holds a directory `parts` selects, reading
/// only the directories on the way: none inside a match, and none whose path
/// the pattern cannot extend.
fn find_match<'a>(
    cas_store: &'a FastSlowStore,
    digest: DigestInfo,
    parts: &'a [Part],
    lease: Option<&'a dyn DigestLease>,
) -> futures::future::BoxFuture<'a, Result<bool, Error>> {
    Box::pin(async move {
        let Some(first) = parts.first() else {
            return Ok(true);
        };
        if *first == Part::Any && find_match(cas_store, digest, &parts[1..], lease).await? {
            return Ok(true);
        }
        if let Some(lease) = lease {
            lease.acquire(&digest);
        }
        let directory = get_and_decode_digest::<Directory>(cas_store, digest.into()).await?;
        for child in &directory.directories {
            let rest = match first {
                Part::Name(name) if *name != child.name => continue,
                Part::Name(_) | Part::One => &parts[1..],
                Part::Any => parts,
            };
            let child_digest: DigestInfo = child
                .digest
                .as_ref()
                .err_tip(|| "Missing input directory digest")?
                .try_into()?;
            if find_match(cas_store, child_digest, rest, lease).await? {
                return Ok(true);
            }
        }
        Ok(false)
    })
}

fn is_canonical_relative(path: &str) -> bool {
    !path.is_empty()
        && !path.contains(['\\', '\0'])
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

// Outputs are relative to the command's working directory and may use `..`
// (for example Chromium's ../clang-crashreports). Normalize lexically within
// the input root before checking overlap. Symlink aliases remain a workload
// constraint; resolving them would require walking the input tree on every hit.
fn resolve_output(cwd: &str, output: &str) -> Option<PathBuf> {
    if output.contains(['\\', '\0']) {
        return None;
    }
    let mut path = PathBuf::from(cwd);
    for component in Path::new(output).components() {
        match component {
            Component::Normal(part) => path.push(part),
            Component::CurDir => {}
            Component::ParentDir => {
                if !path.pop() {
                    return None;
                }
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(path)
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

impl InputMounts {
    /// Creates mount state for a compatible command, or returns `None` to use
    /// ordinary materialization. Declared outputs must not overlap a selected
    /// subtree: the output collector cannot see the child's private mounts.
    pub fn for_command(
        cache: Arc<DirectoryCache>,
        paths: &[String],
        root: &Path,
        command: &Command,
    ) -> Option<Arc<Self>> {
        let cwd = &command.working_directory;
        if !cwd.is_empty() && !is_canonical_relative(cwd) {
            return None;
        }
        let patterns: Vec<Pattern> = paths.iter().map(|path| Pattern::parse(path)).collect();
        if patterns.iter().any(|pattern| pattern.contains(Path::new(cwd))) {
            return None;
        }
        for output in command
            .output_paths
            .iter()
            .chain(&command.output_files)
            .chain(&command.output_directories)
        {
            // Empty output paths designate the whole working directory.
            let output = resolve_output(cwd, output)?;
            if patterns.iter().any(|pattern| pattern.overlaps(&output)) {
                return None;
            }
        }
        Some(Arc::new(Self {
            cache,
            patterns,
            root: root.to_owned(),
            prepared: Mutex::new(Vec::new()),
        }))
    }

    /// Prepares and pins a selected subtree before the input walk descends into it.
    /// Returns `true` when the caller should leave an empty mount point instead
    /// of materializing the subtree, or `false` when the path is not selected.
    pub async fn prepare(
        &self,
        path: &Path,
        digest: DigestInfo,
        lease: Option<&dyn DigestLease>,
    ) -> Result<bool, Error> {
        let Ok(relative) = path.strip_prefix(&self.root) else {
            return Ok(false);
        };
        let relative = components(relative);
        if !self.patterns.iter().any(|pattern| pattern.matches(&relative)) {
            return Ok(false);
        }
        let directory = self.cache.prepare_for_mount(digest, lease).await?;
        self.prepared.lock().push((path.to_owned(), directory));
        Ok(true)
    }

    /// Resolve a program in a prepared mount before the child namespace exists.
    /// Validate symlinks against the pinned source, then return its path in the
    /// child workspace, not the cache path hidden by namespace setup.
    #[cfg(target_os = "linux")]
    pub fn executable_path(
        &self,
        cwd: &str,
        program: &std::ffi::OsStr,
    ) -> Result<Option<PathBuf>, Error> {
        let Some(program) = program.to_str() else {
            return Ok(None);
        };
        let Some(relative) = resolve_output(cwd, program) else {
            return Ok(None);
        };
        let candidate = self.root.join(relative);
        for (target, directory) in self.prepared.lock().iter() {
            let Ok(suffix) = candidate.strip_prefix(target) else {
                continue;
            };
            let source = directory.path().canonicalize()?;
            let executable = source.join(suffix).canonicalize().err_tip(|| {
                format!(
                    "Could not resolve executable in read-only input mount: {}",
                    candidate.display()
                )
            })?;
            let relative = executable.strip_prefix(&source).map_err(|_| {
                make_err!(
                    Code::InvalidArgument,
                    "Executable symlink escapes its read-only input mount: {}",
                    candidate.display()
                )
            })?;
            return Ok(Some(target.join(relative)));
        }
        Ok(None)
    }

    /// Allocates mount paths and reads mount flags before entering pre-exec.
    #[cfg(target_os = "linux")]
    pub fn bind_mounts(&self) -> Result<Vec<crate::namespace_utils::ReadOnlyBindMount>, Error> {
        self.prepared
            .lock()
            .iter()
            .map(|(target, directory)| {
                crate::namespace_utils::ReadOnlyBindMount::new(directory.path(), target)
                    .map_err(Error::from)
            })
            .collect()
    }
}
