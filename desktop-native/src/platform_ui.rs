//! Native filesystem, executable discovery and data locations. This layer is
//! UI-only; it never changes RC1 archive/search semantics.
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

pub const COOPERATIVE_CANCEL: bool = cfg!(windows);
pub const HARD_MEMORY_LIMIT: bool = cfg!(any(windows, target_os = "linux"));

pub fn home_dir() -> Option<PathBuf> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    env::var_os(var).map(PathBuf::from).filter(|p| p.is_absolute())
}

fn absolute_var(key: &str) -> Option<PathBuf> {
    env::var_os(key).map(PathBuf::from).filter(|p| p.is_absolute())
}

/// Windows paths retain the established location; macOS and Linux follow
/// native Application Support and XDG config/state conventions respectively.
pub fn data_file(settings: bool) -> Option<PathBuf> {
    let (override_var, name, legacy_name) = if settings {
        ("AC_NATIVE_SETTINGS_FILE", "desktop-settings.json", ".adaptivecompress-settings.json")
    } else {
        ("AC_NATIVE_HISTORY_FILE", "desktop-history.json", ".adaptivecompress-history.json")
    };
    if let Some(custom) = env::var_os(override_var).filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(custom));
    }
    if cfg!(windows) {
        return absolute_var("LOCALAPPDATA").map(|p| p.join("AdaptiveCompress").join(name))
            .or_else(|| home_dir().map(|p| p.join(legacy_name)));
    }
    if cfg!(target_os = "macos") {
        return home_dir().map(|p| p.join("Library/Application Support/AdaptiveCompress").join(name));
    }
    let (key, default) = if settings { ("XDG_CONFIG_HOME", ".config") } else { ("XDG_STATE_HOME", ".local/state") };
    absolute_var(key).or_else(|| home_dir().map(|p| p.join(default)))
        .map(|p| p.join("adaptivecompress").join(name))
}

/// Same-directory temp + replace preserves the old complete document if a
/// write fails or the app exits before publication. Never delete an existing
/// configuration as a fallback for rename failure.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    for _ in 0..16 {
        let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let staging = parent.join(format!(".ac-desktop-{}-{seq}.tmp", std::process::id()));
        let mut f = match OpenOptions::new().write(true).create_new(true).open(&staging) {
            Ok(f) => f,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        };
        let result = f.write_all(bytes).and_then(|_| f.sync_all());
        drop(f);
        let result = result.and_then(|_| fs::rename(&staging, path));
        if result.is_err() { let _ = fs::remove_file(&staging); }
        return result;
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "cannot allocate settings staging file"))
}

pub fn clean_path(path: &Path) -> PathBuf {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    #[cfg(windows)]
    if let Some(text) = absolute.to_str() {
        if let Some(rest) = text.strip_prefix(r"\\?\UNC\") { return PathBuf::from(format!(r"\\{rest}")); }
        if let Some(rest) = text.strip_prefix(r"\\?\") {
            // Preserve special namespace paths; only unprefix ordinary drives.
            if rest.as_bytes().get(1) == Some(&b':') { return PathBuf::from(rest); }
        }
    }
    absolute
}

pub fn path_key(path: &str) -> String {
    #[cfg(windows)]
    {
        let mut key = path.replace('/', "\\");
        while key.len() > 3 && key.ends_with('\\') { key.pop(); }
        key.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        // Unix paths are case-sensitive in general, and '\\' is a filename
        // character rather than a separator. Never fold either of them.
        if path == "/" { "/".into() } else { path.trim_end_matches('/').to_string() }
    }
}

/// Resolve existing ancestors before comparing output and input so a symlink
/// or junction cannot bypass the 'output outside input directory' check.
fn resolved_path(path: &Path) -> PathBuf {
    let abs = clean_path(path);
    if let Ok(real) = fs::canonicalize(&abs) { return clean_path(&real); }
    let mut current = abs.as_path();
    let mut suffix = Vec::new();
    while let Some(parent) = current.parent() {
        let Some(name) = current.file_name() else { break; };
        suffix.push(name.to_os_string());
        current = parent;
        if let Ok(mut real) = fs::canonicalize(current) {
            for part in suffix.iter().rev() { real.push(part); }
            return clean_path(&real);
        }
    }
    abs
}

// Resolve both existing paths and not-yet-created destinations using the same
// canonical ancestor logic. Avoid textual-only checks (e.g. Windows junctions,
// case variants and relative aliases).
pub fn same_fs_path(a: &Path, b: &Path) -> bool {
    path_key(&resolved_path(a).to_string_lossy()) ==
        path_key(&resolved_path(b).to_string_lossy())
}

/// True for the directory itself or any descendant; a common string prefix
/// alone is not containment (e.g. data and database).
pub fn path_is_within(child: &Path, directory: &Path) -> bool {
    let child = resolved_path(child);
    let directory = resolved_path(directory);
    #[cfg(windows)]
    {
        let actual = path_key(&child.to_string_lossy());
        let mut parent = path_key(&directory.to_string_lossy());
        if actual == parent { return true; }
        if !parent.ends_with('\\') { parent.push('\\'); }
        actual.starts_with(&parent)
    }
    #[cfg(not(windows))]
    { child.starts_with(directory) }
}

/// The archive reader treats both slash forms as separators. Refuse unsafe
/// components before any destination directory is created, rather than letting
/// Path::join resolve an absolute segment or parent escape on the host.
pub fn extraction_member_target(root: &Path, member: &str) -> Result<PathBuf, String> {
    if member.is_empty() || member.starts_with(['/', '\\']) || member.contains('\0') {
        return Err(member.to_string());
    }
    let mut target = root.to_path_buf();
    for segment in member.split(['/', '\\']) {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(member.to_string());
        }
        #[cfg(windows)]
        {
            let reserved = segment.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
            let device = matches!(reserved.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") ||
                ["COM", "LPT"].iter().any(|prefix| reserved.strip_prefix(prefix)
                    .is_some_and(|suffix| matches!(suffix, "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")));
            if device || segment.ends_with([' ', '.']) || segment.contains(['<', '>', ':', '"', '|', '?', '*']) ||
                segment.chars().any(|c| c < ' ') {
                return Err(member.to_string());
            }
        }
        #[cfg(not(windows))]
        if target == root && segment.as_bytes().get(1) == Some(&b':') {
            return Err(member.to_string());
        }
        target.push(segment);
    }
    Ok(target)
}
// A compact reservation of the actual archive member paths. Shared directory
// creation is legal between concurrent extractions; writing the same file, or
// treating one task's file as another's directory, is not.
#[derive(Debug, Default)]
pub struct ExtractionPlan {
    files: std::collections::HashSet<String>,
    directories: std::collections::HashSet<String>,
}

impl ExtractionPlan {
    pub fn build<'a>(root: &Path, members: impl IntoIterator<Item = (&'a str, bool)>) -> Result<Self, String> {
        // The engine refuses links below the target root. Resolve the root once
        // (including junctions and existing ancestors), then build only validated
        // relative components; do not make an O(member count) canonicalize pass.
        let base = resolved_path(root);
        let mut plan = Self::default();
        plan.directories.insert(path_key(&base.to_string_lossy()));
        for (name, directory) in members {
            let target = extraction_member_target(&base, name)?;
            let key = path_key(&target.to_string_lossy());
            if directory { plan.directories.insert(key); }
            else { plan.files.insert(key); }
            for parent in target.ancestors().skip(1).take_while(|p| p.starts_with(&base)) {
                plan.directories.insert(path_key(&parent.to_string_lossy()));
            }
        }
        if let Some(conflict) = plan.files.intersection(&plan.directories).next() {
            return Err(conflict.clone());
        }
        Ok(plan)
    }

    /// A proposed regular file cannot replace a reserved file or required dir,
    /// nor be placed underneath a file scheduled to be written by another task.
    pub fn blocks_file(&self, path: &Path) -> bool {
        let path = resolved_path(path);
        let key = path_key(&path.to_string_lossy());
        self.files.contains(&key) || self.directories.contains(&key) ||
            path.ancestors().skip(1).any(|p| self.files.contains(&path_key(&p.to_string_lossy())))
    }

    pub fn conflicts_with(&self, other: &Self) -> bool {
        self.files.iter().any(|p| other.files.contains(p) || other.directories.contains(p)) ||
            other.files.iter().any(|p| self.directories.contains(p))
    }

    /// A live extraction must not write into a source directory being scanned
    /// by a compression task, or replace a source file.
    pub fn interferes_with_input(&self, input: &Path) -> bool {
        if !input.is_dir() { return self.blocks_file(input); }
        let root = path_key(&resolved_path(input).to_string_lossy());
        let mut prefix = root.clone();
        let separator = if cfg!(windows) { '\\' } else { '/' };
        if !prefix.ends_with(separator) { prefix.push(separator); }
        self.files.iter().chain(self.directories.iter())
            .any(|p| *p == root || p.starts_with(&prefix))
    }
}
pub fn output_conflict(output: &Path, input: &Path) -> Option<bool> {
    let output = resolved_path(output);
    let input_is_dir = input.is_dir();
    let input = resolved_path(input);
    let out_key = path_key(&output.to_string_lossy());
    let in_key = path_key(&input.to_string_lossy());
    if out_key == in_key { return Some(false); }
    if input_is_dir {
        #[cfg(windows)]
        let inside = { let mut prefix = in_key; if !prefix.ends_with('\\') { prefix.push('\\'); } out_key.starts_with(&prefix) };
        #[cfg(not(windows))]
        let inside = output.starts_with(input);
        if inside { return Some(true); }
    }
    None
}

fn executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else { return false; };
    if !meta.is_file() { return false; }
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; meta.permissions().mode() & 0o111 != 0 }
    #[cfg(not(unix))]
    { true }
}

/// A packaged sibling wins over overrides and the PATH. Explicit --engine
/// must resolve to a real binary or fail; never walk ancestors or implicitly
/// load a CLI from the current directory. Absolute PATH entries only.
pub fn locate_engine(explicit: Option<PathBuf>, executable_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = explicit { return executable(&path).then(|| clean_path(&path)); }
    let name = if cfg!(windows) { "acompress.exe" } else { "acompress" };
    let mut candidates = Vec::new();
    if let Some(dir) = executable_dir {
        candidates.push(dir.join(name));
        candidates.push(dir.join("engine").join(name));
        #[cfg(target_os = "macos")]
        if dir.file_name().is_some_and(|part| part == "MacOS") {
            if let Some(contents) = dir.parent() { candidates.push(contents.join("Resources").join(name)); }
        }
    }
    candidates.extend(env::var_os("ACOMPRESS_BIN").map(PathBuf::from).filter(|p| p.is_absolute()));
    #[cfg(not(windows))]
    if let Some(paths) = env::var_os("PATH") {
        candidates.extend(env::split_paths(&paths).filter(|p| p.is_absolute()).map(|p| p.join(name)));
    }
    candidates.into_iter().find(|p| executable(p)).map(|p| clean_path(&p))
}

/// Locate a native special directory without shell evaluation. XDG user-dir
/// syntax permits quoted absolute paths or $HOME-relative paths; reject other
/// expansions, command substitution, and ambiguous content.
#[cfg(target_os = "linux")]
pub fn user_dir(kind: &str, fallback: &str) -> Option<PathBuf> {
    let home = home_dir()?;
    let config = absolute_var("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
    let key = format!("XDG_{kind}_DIR=");
    if let Ok(content) = fs::read_to_string(config.join("user-dirs.dirs")) {
        if let Some(value) = content.lines().find_map(|line| line.trim().strip_prefix(&key)) {
            if let Some(value) = value.trim().strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
                let candidate = if value == "$HOME" { Some(home.clone()) }
                    else if let Some(suffix) = value.strip_prefix("$HOME/") { Some(home.join(suffix)) }
                    else { let p = PathBuf::from(value); p.is_absolute().then_some(p) };
                if let Some(path) = candidate.filter(|p| !p.to_string_lossy().contains(['$', '`', '\\', '"']) && p != &home) {
                    if path.is_dir() { return Some(path); }
                }
            }
        }
    }
    let path = home.join(fallback);
    path.is_dir().then_some(path)
}

#[cfg(not(target_os = "linux"))]
pub fn user_dir(_kind: &str, fallback: &str) -> Option<PathBuf> {
    let path = home_dir()?.join(fallback);
    path.is_dir().then_some(path)
}

#[cfg(unix)]
pub fn local_time() -> String {
    // Standard utility on both Darwin and Linux, absolute executable and no
    // shell. Honor the local machine's timezone rather than displaying epoch.
    for candidate in ["/bin/date", "/usr/bin/date"] {
        if let Ok(output) = Command::new(candidate).arg("+%Y-%m-%d %H:%M:%S").output() {
            if output.status.success() {
                if let Ok(text) = String::from_utf8(output.stdout) { return text.trim().to_owned(); }
            }
        }
    }
    use std::time::{SystemTime, UNIX_EPOCH};
    format!("UTC+{}s", SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};
    fn scratch() -> PathBuf {
        let p = env::temp_dir().join(format!("ac-native-platform-{}-{}", std::process::id(), SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir(&p).unwrap(); p
    }
    #[test]
    fn sibling_engine_takes_precedence_and_explicit_missing_fails() {
        let d = scratch();
        let engine = d.join(if cfg!(windows) { "acompress.exe" } else { "acompress" });
        fs::write(&engine, b"fixture").unwrap();
        #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; fs::set_permissions(&engine, fs::Permissions::from_mode(0o755)).unwrap(); }
        assert_eq!(locate_engine(None, Some(&d)), Some(clean_path(&engine)));
        assert!(locate_engine(Some(d.join("missing")), Some(&d)).is_none());
        fs::remove_file(engine).unwrap(); fs::remove_dir(d).unwrap();
    }
    #[test]
    fn path_conflicts_detect_inside_and_equal_but_not_shared_prefix() {
        let d = scratch(); let input = d.join("data"); fs::create_dir(&input).unwrap();
        assert_eq!(output_conflict(&input, &input), Some(false));
        assert_eq!(output_conflict(&input.join("archive.acp"), &input), Some(true));
        assert_eq!(output_conflict(&d.join("database.acp"), &input), None);
        fs::remove_dir(input).unwrap(); fs::remove_dir(d).unwrap();
    }
    #[test]
    fn extraction_targets_are_canonical_and_no_parent_escapes() {
        let d = scratch();
        let nested = d.join("dest");
        fs::create_dir(&nested).unwrap();
        let incoming = extraction_member_target(&nested, "folder/a.txt").unwrap();
        assert_eq!(incoming, nested.join("folder").join("a.txt"));
        assert!(same_fs_path(&incoming, &nested.join("folder/./a.txt")));
        assert!(path_is_within(&incoming, &nested));
        assert!(path_is_within(&nested, &nested));
        assert!(!path_is_within(&d.join("destination/a.txt"), &nested));
        let archive = nested.join("self.acp");
        fs::write(&archive, b"archive").unwrap();
        assert!(same_fs_path(&extraction_member_target(&nested,"self.acp").unwrap(), &archive));
        assert!(!same_fs_path(&extraction_member_target(&nested,"other.acp").unwrap(), &archive));
        for bad in ["", "/evil", "\\evil", "C:/evil", "../escape", "a/../b", "a//b", "./a"] {
            assert!(extraction_member_target(&nested,bad).is_err(), "{bad}");
        }
        #[cfg(windows)] {
            assert!(same_fs_path(&extraction_member_target(&nested,"SELF.ACP").unwrap(), &archive));
            for bad in ["CON.txt", "a:b", "a/COM1", "name.", "foo "] {
                assert!(extraction_member_target(&nested,bad).is_err(), "{bad}");
            }
        }
        #[cfg(not(windows))]
        assert!(!same_fs_path(&extraction_member_target(&nested,"SELF.ACP").unwrap(), &archive));
        fs::remove_file(&archive).unwrap();
        fs::remove_dir(nested).unwrap();
        fs::remove_dir(d).unwrap();
    }
    #[test]
    fn extraction_reservations_detect_only_file_conflicts() {
        let d = scratch();
        let a = ExtractionPlan::build(&d, [("shared/a.txt", false), ("shared", true)]).unwrap();
        let b = ExtractionPlan::build(&d, [("shared/b.txt", false), ("shared", true)]).unwrap();
        let same = ExtractionPlan::build(&d, [("shared/a.txt", false)]).unwrap();
        let nested = ExtractionPlan::build(&d, [("shared/a.txt/child", false)]).unwrap();
        assert!(!a.conflicts_with(&b));
        assert!(a.conflicts_with(&same));
        assert!(a.conflicts_with(&nested));
        assert!(a.blocks_file(&d.join("shared/a.txt")));
        assert!(a.blocks_file(&d.join("shared")));
        assert!(!a.blocks_file(&d.join("shared/b.txt")));
        assert!(a.interferes_with_input(&d));
        assert!(!a.interferes_with_input(&d.join("elsewhere.txt")));
        assert!(ExtractionPlan::build(&d, [("x", false), ("x/y", false)]).is_err());
        fs::remove_dir(d).unwrap();
    }
    #[test]
    fn keys_follow_platform_case_and_separator_rules() {
        #[cfg(unix)] { assert_ne!(path_key("/a/Foo"), path_key("/a/foo")); assert_ne!(path_key("/a/a\\b"), path_key("/a/a/b")); assert_eq!(path_key("/"), "/"); }
        #[cfg(windows)] { assert_eq!(path_key("C:/Foo/"), path_key(r"c:\foo")); assert_eq!(clean_path(Path::new(r"\\?\UNC\server\share")), PathBuf::from(r"\\server\share")); }
    }
    #[test]
    fn persisted_json_replaces_previous_complete_value() {
        let d = scratch(); let f = d.join("settings.json");
        write_atomic(&f, b"one").unwrap(); write_atomic(&f, b"two").unwrap();
        assert_eq!(fs::read(&f).unwrap(), b"two"); assert_eq!(fs::read_dir(&d).unwrap().count(), 1);
        fs::remove_file(f).unwrap(); fs::remove_dir(d).unwrap();
    }
}
