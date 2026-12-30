//! A virtual archive tree. Browsing/adding/removing nodes never writes to the
//! source filesystem. Only roots requiring a custom layout are materialised.
use std::{fs, io::{Read, Write}, path::{Path, PathBuf}, sync::atomic::{AtomicU64, Ordering}, time::{SystemTime, UNIX_EPOCH}};

use crate::{i18n, platform_ui::{clean_path, path_key, output_conflict}};

#[derive(Clone, Debug)]
pub(super) struct QueueItem {
    pub source: Option<PathBuf>,
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub children: Option<Vec<QueueItem>>,
    dirty: bool,
}

#[derive(Clone, Debug, Default)]
pub(super) struct QueueTree {
    pub roots: Vec<QueueItem>,
    pub location: Vec<String>,
}

fn err(source: &str, value: impl ToString) -> String {
    i18n::tf(source, &[("detail", value.to_string())])
}

fn same_name(a: &str, b: &str) -> bool {
    #[cfg(windows)] { a.to_lowercase() == b.to_lowercase() }
    #[cfg(not(windows))] { a == b }
}

pub(super) const ID_PREFIX: &str = "queue:/";

fn safe_metadata(path: &Path) -> Result<fs::Metadata, String> {
    let m = fs::symlink_metadata(path).map_err(|e| err("无法读取项目：{detail}", format!("{}: {e}", path.display())))?;
    let link = m.file_type().is_symlink();
    #[cfg(windows)]
    let link = link || {
        use std::os::windows::fs::MetadataExt;
        m.file_attributes() & 0x400 != 0
    };
    if link || !(m.is_file() || m.is_dir()) {
        return Err(err("清单不支持链接或特殊文件：{detail}", path.display()));
    }
    Ok(m)
}

/// Check lexical ancestors before opening an explicitly selected directory.
/// The stage walker checks every child before descending.
fn reject_link_ancestors(path: &Path) -> Result<(), String> {
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() { continue }
        safe_metadata(ancestor)?;
    }
    Ok(())
}

fn valid_name(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
    let reserved = matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || (base.starts_with("COM") || base.starts_with("LPT"))
            && base[3..].chars().count() == 1
            && base[3..].chars().next().is_some_and(|c| c.is_ascii_digit() || matches!(c, '¹' | '²' | '³'));
    !name.is_empty() && name != "." && name != ".." && !name.ends_with(['.', ' '])
        && !reserved && name.encode_utf16().count() <= 255
        && !name.chars().any(|c| c.is_control() || "/\\:<>\"|?*".contains(c))
}

impl QueueItem {
    pub fn from_path(path: &Path) -> Result<Self, String> {
        let cleaned = clean_path(path);
        reject_link_ancestors(&cleaned)?;
        Self::from_child(cleaned)
    }

    fn from_child(path: PathBuf) -> Result<Self, String> {
        let metadata = safe_metadata(&path)?;
        let name = path.file_name().and_then(|n| n.to_str())
            .filter(|name| valid_name(name))
            .ok_or_else(|| err("无效的归档项目名称：{detail}", path.display()))?.to_owned();
        let is_dir = metadata.is_dir();
        Ok(Self { source: Some(path), name, is_dir, size: if is_dir { 0 } else { metadata.len() },
            children: None, dirty: false })
    }

    fn virtual_folder(name: &str) -> Result<Self, String> {
        if !valid_name(name) {
            return Err(i18n::tr("请输入有效的文件夹名称（不能包含路径或保留字符）"));
        }
        Ok(Self { source: None, name: name.into(), is_dir: true, size: 0,
            children: Some(Vec::new()), dirty: true })
    }

    fn load_children(&mut self) -> Result<(), String> {
        if !self.is_dir { return Err(i18n::tr("该项目不是文件夹")); }
        if self.children.is_none() {
            let source = self.source.as_ref().expect("unloaded directory has source");
            reject_link_ancestors(source)?;
            self.children = Some(read_children(source)?);
        }
        Ok(())
    }

    pub fn requires_stage(&self) -> bool { self.source.is_none() || self.dirty }
    pub fn has_changes(&self) -> bool { self.dirty }
}

fn read_children(path: &Path) -> Result<Vec<QueueItem>, String> {
    read_children_cancellable(path, &|| false)
}

fn read_children_cancellable(path: &Path, cancel: &impl Fn() -> bool) -> Result<Vec<QueueItem>, String> {
    let mut children = Vec::new();
    for entry in fs::read_dir(path).map_err(|e| err("无法读取文件夹：{detail}", format!("{}: {e}", path.display())))? {
        cancelled(cancel)?;
        let entry = entry.map_err(|e| err("无法读取文件夹：{detail}", format!("{}: {e}", path.display())))?;
        children.push(QueueItem::from_child(entry.path())?);
    }
    children.sort_by(|a,b| b.is_dir.cmp(&a.is_dir).then(a.name.cmp(&b.name)));
    Ok(children)
}

fn at<'a>(items: &'a [QueueItem], location: &[String]) -> Option<&'a [QueueItem]> {
    if let Some((name, rest)) = location.split_first() {
        at(items.iter().find(|i| i.is_dir && i.name == *name)?.children.as_ref()?, rest)
    } else { Some(items) }
}
fn at_mut<'a>(items: &'a mut Vec<QueueItem>, location: &[String], changed: bool) -> Option<&'a mut Vec<QueueItem>> {
    if let Some((name, rest)) = location.split_first() {
        let item = items.iter_mut().find(|i| i.is_dir && i.name == *name)?;
        if changed { item.dirty = true; }
        at_mut(item.children.as_mut()?, rest, changed)
    } else { Some(items) }
}

impl QueueTree {
    pub fn is_empty(&self) -> bool { self.roots.is_empty() }
    pub fn current(&self) -> &[QueueItem] { at(&self.roots, &self.location).unwrap_or(&[]) }
    pub fn current_path(&self) -> String { format!("/{}", self.location.join("/")) }
    pub fn id(&self, item: &QueueItem) -> String {
        let mut components = self.location.clone();
        components.push(item.name.clone());
        format!("{ID_PREFIX}{}", components.join("/"))
    }

    pub fn find_current(&self, id: &str) -> Option<&QueueItem> {
        self.current().iter().find(|item| self.id(item) == id)
    }

    pub fn source_keys(&self) -> std::collections::HashSet<String> {
        self.current().iter().filter_map(|i| i.source.as_ref())
            .map(|p| path_key(&p.to_string_lossy())).collect()
    }

    fn add(&mut self, item: QueueItem) -> Result<(), String> {
        if self.current().iter().any(|i| same_name(&i.name, &item.name)) {
            return Err(err("当前位置已有同名项目：{detail}", &item.name));
        }
        at_mut(&mut self.roots, &self.location, true).expect("queue location exists").push(item);
        Ok(())
    }

    pub fn add_path(&mut self, path: &Path) -> Result<(), String> { self.add(QueueItem::from_path(path)?) }
    pub fn new_folder(&mut self, name: &str) -> Result<(), String> { self.add(QueueItem::virtual_folder(name)?) }

    pub fn open(&mut self, id: &str) -> Result<(), String> {
        let Some(name) = self.find_current(id).map(|i| i.name.clone()) else {
            return Err(i18n::tr("清单项目不存在"));
        };
        let item = at_mut(&mut self.roots, &self.location, false).unwrap()
            .iter_mut().find(|i| i.name == name).unwrap();
        item.load_children()?;
        self.location.push(name);
        Ok(())
    }

    pub fn up(&mut self) { self.location.pop(); }
    pub fn home(&mut self) { self.location.clear(); }
    pub fn clear(&mut self) { self.roots.clear(); self.home(); }

    pub fn remove(&mut self, id: &str) -> bool {
        let Some(index) = self.current().iter().position(|item| self.id(item) == id) else { return false };
        at_mut(&mut self.roots, &self.location, true).unwrap().remove(index);
        true
    }

    pub fn toggle(&mut self, path: &Path) -> Result<(), String> {
        let key = path_key(&clean_path(path).to_string_lossy());
        let found = self.current().iter().find(|i| i.source.as_ref()
            .is_some_and(|p| path_key(&p.to_string_lossy()) == key)).map(|i| self.id(i));
        if let Some(id) = found { self.remove(&id); Ok(()) } else { self.add_path(path) }
    }

    pub fn reorder(&mut self, source: usize, target: usize) -> bool {
        if source >= self.current().len() || target >= self.current().len() || source == target { return false }
        // ArchiveWriter orders directory members itself. Reordering within a
        // folder changes the display order but need not materialise it.
        let items = at_mut(&mut self.roots, &self.location, false).unwrap();
        let item = items.remove(source);
        items.insert(target, item);
        true
    }

    pub fn physical_sources(&self) -> Vec<PathBuf> {
        fn collect(items: &[QueueItem], out: &mut Vec<PathBuf>) {
            for item in items {
                if let Some(source) = &item.source { out.push(source.clone()); }
                if let Some(children) = &item.children { collect(children, out); }
            }
        }
        let mut out = Vec::new(); collect(&self.roots, &mut out); out
    }
}

static STAGE_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
struct Stage { root: PathBuf }
impl Stage {
    fn create(parent: &Path) -> Result<Self, String> {
        let parent = clean_path(&fs::canonicalize(parent).map_err(|e| err("无法创建清单临时目录：{detail}", e))?);
        for _ in 0..16 {
            let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
            let root = parent.join(format!(".ca-stage-{}-{:08x}", std::process::id(), (nonce as u32).wrapping_add(STAGE_ID.fetch_add(1, Ordering::Relaxed) as u32)));
            match fs::create_dir(&root) {
                Ok(()) => return Ok(Self { root }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(err("无法创建清单临时目录：{detail}", e)),
            }
        }
        Err(i18n::tr("无法分配唯一的清单临时目录"))
    }
}
impl Drop for Stage {
    fn drop(&mut self) {
        // This is the unique directory created by this job. Nothing is ever
        // moved out of a user's source. Never alter the metadata of hard links.
        if let Err(e) = fs::remove_dir_all(&self.root) {
            eprintln!("staging cleanup failed: {}: {e}", self.root.display());
        }
    }
}

#[derive(Debug)]
pub(super) struct PreparedInputs {
    pub paths: Vec<PathBuf>,
    _stage: Option<Stage>,
}

#[cfg(windows)]
fn available_bytes(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut avail = 0u64;
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, std::ptr::null_mut(), std::ptr::null_mut()) };
    (ok != 0).then_some(avail)
}
#[cfg(not(windows))]
fn available_bytes(_path: &Path) -> Option<u64> { None }

fn cancelled(cancel: &impl Fn() -> bool) -> Result<(), String> {
    if cancel() { Err(i18n::tr("已取消准备清单")) } else { Ok(()) }
}

fn stage_file(source: &Path, target: &Path, cancel: &impl Fn() -> bool, progress: &impl Fn(&Path)) -> Result<(), String> {
    cancelled(cancel)?;
    let metadata = safe_metadata(source)?;
    if !metadata.is_file() { return Err(err("清单文件类型发生变化：{detail}", source.display())); }
    progress(target);
    // Read-only hardlinks may be impossible to unlink on Windows without
    // changing attributes on the original, so copy instead.
    if !metadata.permissions().readonly() && fs::hard_link(source, target).is_ok() { return Ok(()) }
    if available_bytes(target.parent().unwrap()).is_some_and(|available| available < metadata.len()) {
        return Err(err("清单临时复制空间不足：{detail}", source.display()));
    }
    let result: std::io::Result<()> = (|| {
        let mut input = fs::File::open(source)?;
        let mut output = fs::OpenOptions::new().create_new(true).write(true).open(target)?;
        let mut buf = vec![0u8; 1024 * 1024];
        loop {
            if cancel() { return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "cancelled")); }
            let n = input.read(&mut buf)?;
            if n == 0 { break }
            output.write_all(&buf[..n])?;
        }
        if output.metadata()?.len() != metadata.len() { return Err(std::io::Error::other("source size changed during copy")); }
        if let Ok(modified) = metadata.modified() { output.set_times(fs::FileTimes::new().set_modified(modified))?; }
        Ok(())
    })();
    if cancel() { return cancelled(cancel); }
    result.map_err(|e| err("清单临时复制失败（请检查磁盘空间和权限）：{detail}", format!("{}: {e}", source.display())))
}

fn materialize(item: &QueueItem, target: &Path, cancel: &impl Fn() -> bool, progress: &impl Fn(&Path)) -> Result<(), String> {
    cancelled(cancel)?;
    if !valid_name(&item.name) { return Err(err("无效的归档项目名称：{detail}", &item.name)); }
    if !item.is_dir {
        let source = item.source.as_ref().ok_or_else(|| i18n::tr("清单文件缺少来源"))?;
        reject_link_ancestors(source)?;
        return stage_file(source, target, cancel, progress);
    }
    if let Some(source) = &item.source {
        reject_link_ancestors(source)?;
        if !safe_metadata(source)?.is_dir() { return Err(err("清单文件类型发生变化：{detail}", source.display())); }
    }
    fs::create_dir(target).map_err(|e| err("无法创建清单临时目录：{detail}", format!("{}: {e}", target.display())))?;
    progress(target);
    if item.requires_stage() {
        if let Some(children) = &item.children {
            for child in children { materialize(child, &target.join(&child.name), cancel, progress)?; }
            return Ok(());
        }
    }
    // An unmodified physical folder is read lazily without entering links.
    let source = item.source.as_ref().ok_or_else(|| i18n::tr("清单文件缺少来源"))?;
    for child in read_children_cancellable(source, cancel)? {
        cancelled(cancel)?;
        materialize(&child, &target.join(&child.name), cancel, progress)?;
    }
    Ok(())
}

/// Roots that retain their original layout go straight to the CLI. Virtual or
/// modified roots use a short-lived private directory beside the output archive.
/// Its lifetime encompasses the engine process and ends on success/failure.
pub(super) fn prepare_inputs(tree: &QueueTree, output: &Path, cancel: impl Fn() -> bool,
                             progress: impl Fn(&Path)) -> Result<PreparedInputs, String> {
    cancelled(&cancel)?;
    let sources = tree.physical_sources();
    for source in &sources {
        if output_conflict(output, source).is_some() {
            return Err(err("归档输出与清单来源路径冲突：{detail}", source.display()));
        }
    }
    let stage = if tree.roots.iter().any(QueueItem::requires_stage) {
        let parent = output.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        Some(Stage::create(parent)?)
    } else { None };
    let mut paths = Vec::with_capacity(tree.roots.len());
    for item in &tree.roots {
        cancelled(&cancel)?;
        if item.requires_stage() {
            let target = stage.as_ref().unwrap().root.join(&item.name);
            materialize(item, &target, &cancel, &progress)?;
            paths.push(clean_path(&target));
        } else {
            let source = item.source.as_ref().unwrap();
            reject_link_ancestors(source)?;
            if safe_metadata(source)?.is_dir() != item.is_dir { return Err(err("清单文件类型发生变化：{detail}", source.display())); }
            paths.push(source.clone());
        }
    }
    cancelled(&cancel)?;
    Ok(PreparedInputs { paths, _stage: stage })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn fixture() -> Stage {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join("queue-fixtures");
        fs::create_dir_all(&base).unwrap();
        Stage::create(&base).unwrap()
    }

    fn open(tree: &mut QueueTree, name: &str) {
        let id = tree.id(tree.current().iter().find(|i| i.name == name).unwrap());
        tree.open(&id).unwrap();
    }

    fn remove(tree: &mut QueueTree, name: &str) {
        let id = tree.id(tree.current().iter().find(|i| i.name == name).unwrap());
        assert!(tree.remove(&id));
    }

    fn fixture_tree(base: &Path) -> QueueTree {
        let real = base.join("alpha");
        fs::create_dir_all(real.join("nested")).unwrap();
        fs::write(real.join("existing.txt"), b"existing source").unwrap();
        fs::write(real.join("nested/keep.txt"), b"deep existing source").unwrap();
        fs::write(base.join("note.txt"), b"new note").unwrap();
        fs::write(base.join("augmentation.txt"), b"additional bytes").unwrap();
        fs::write(base.join("root.txt"), b"root bytes").unwrap();
        let mut tree=QueueTree::default();
        tree.add_path(&base.join("root.txt")).unwrap();
        tree.new_folder("bundle").unwrap();
        open(&mut tree, "bundle");
        tree.new_folder("notes").unwrap();
        tree.new_folder("empty").unwrap();
        tree.add_path(&real).unwrap();
        open(&mut tree, "notes");
        tree.add_path(&base.join("note.txt")).unwrap();
        tree.up();
        assert_eq!(tree.current_path(), "/bundle");
        open(&mut tree, "alpha");
        tree.add_path(&base.join("augmentation.txt")).unwrap();
        remove(&mut tree, "existing.txt");
        tree.home();
        tree
    }

    #[test]
    fn nested_tree_uses_no_source_writes_and_materializes_only_custom_root() {
        let base=fixture();
        let mut tree=fixture_tree(&base.root);
        assert_eq!(tree.roots.len(), 2);
        assert_eq!(tree.current_path(), "/");
        assert!(!tree.roots[0].requires_stage());
        assert!(tree.roots[1].requires_stage());
        open(&mut tree, "bundle");
        open(&mut tree, "notes");
        assert_eq!(tree.current().len(),1);
        assert_eq!(tree.current()[0].name, "note.txt");
        tree.home();
        let prepared=prepare_inputs(&tree,&base.root.join("test.acp"),||false,|_|{}).unwrap();
        assert_eq!(prepared.paths[0],clean_path(&base.root.join("root.txt")));
        let custom=&prepared.paths[1];
        assert!(custom.join("empty").is_dir());
        assert_eq!(fs::read(custom.join("notes/note.txt")).unwrap(),b"new note");
        assert_eq!(fs::read(custom.join("alpha/augmentation.txt")).unwrap(),b"additional bytes");
        assert_eq!(fs::read(custom.join("alpha/nested/keep.txt")).unwrap(),b"deep existing source");
        assert!(!custom.join("alpha/existing.txt").exists());
        assert!(base.root.join("alpha/existing.txt").is_file());
        assert!(!base.root.join("alpha/augmentation.txt").exists());
        let stage_root=custom.parent().unwrap().to_path_buf();
        drop(prepared);
        assert!(!stage_root.exists());
        assert_eq!(fs::read(base.root.join("note.txt")).unwrap(),b"new note");
    }

    #[test]
    fn name_collision_and_traversal_do_not_mutate_queue() {
        let base=fixture();
        let a=base.root.join("a");
        let b=base.root.join("b");
        fs::create_dir(&a).unwrap(); fs::create_dir(&b).unwrap();
        fs::write(a.join("same.txt"),b"original").unwrap();
        fs::write(b.join("same.txt"),b"conflict").unwrap();
        let mut tree=QueueTree::default();
        for invalid in ["", ".", "..", "../x", "x/y", "x\\y", "CON", "aux.txt", "CONIN$", "CONOUT$", "COM0", "LPT0", "COM¹", "LPT²", "COM3 .txt", "name.", "name "] {
            assert!(tree.new_folder(invalid).is_err(), "{invalid}");
        }
        tree.add_path(&a.join("same.txt")).unwrap();
        assert!(tree.add_path(&b.join("same.txt")).is_err());
        #[cfg(windows)]
        assert!(tree.new_folder("SAME.TXT").is_err());
        assert_eq!(tree.roots.len(),1);
        tree.new_folder("sub").unwrap();
        open(&mut tree,"sub");
        tree.add_path(&a.join("same.txt")).unwrap(); // same source, different member
        let id=tree.id(&tree.current()[0]);
        assert!(tree.remove(&id)); assert!(!tree.remove(&id));
        tree.up();
        assert!(tree.reorder(0,1));
        assert_eq!(tree.roots[0].name,"sub");
        assert!(!tree.reorder(9,1));
        tree.clear(); assert!(tree.is_empty()); assert!(tree.location.is_empty());
    }

    #[test]
    fn navigation_alone_keeps_original_directory_direct() {
        let base=fixture();
        let mut tree=QueueTree::default();
        let source=base.root.join("alpha");
        fs::create_dir(&source).unwrap(); fs::write(source.join("existing.txt"),b"file").unwrap();
        tree.add_path(&source).unwrap();
        open(&mut tree,"alpha");
        assert_eq!(tree.current().len(),1);
        tree.home();
        assert!(!tree.roots[0].requires_stage());
        let prepared=prepare_inputs(&tree,&base.root.join("out.acp"),||false,|_|{}).unwrap();
        assert_eq!(prepared.paths,[clean_path(&source)]);
        assert!(prepared._stage.is_none());
    }

    #[test]
    fn modified_real_root_is_staged_but_source_is_unchanged() {
        let base=fixture();
        let source=base.root.join("alpha");
        fs::create_dir(&source).unwrap(); fs::write(source.join("existing.txt"),b"keep").unwrap();
        fs::write(base.root.join("extra.txt"),b"new").unwrap();
        let mut tree=QueueTree::default();
        tree.add_path(&source).unwrap(); open(&mut tree,"alpha");
        tree.add_path(&base.root.join("extra.txt")).unwrap(); tree.home();
        assert!(tree.roots[0].requires_stage());
        let prepared=prepare_inputs(&tree,&base.root.join("out.acp"),||false,|_|{}).unwrap();
        assert_eq!(fs::read(prepared.paths[0].join("existing.txt")).unwrap(),b"keep");
        assert_eq!(fs::read(prepared.paths[0].join("extra.txt")).unwrap(),b"new");
        assert!(!source.join("extra.txt").exists());
        assert!(prepare_inputs(&tree,&source.join("danger.acp"),||false,|_|{}).is_err());
    }

    fn count_staging_children(path: &Path) -> usize {
        fs::read_dir(path).unwrap().filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".ca-stage-")).count()
    }

    #[test]
    fn cancellation_and_missing_input_cleanup() {
        let base=fixture();
        let mut tree=fixture_tree(&base.root);
        let seen=Cell::new(false);
        let result=prepare_inputs(&tree,&base.root.join("out.acp"),||seen.get(), |_|seen.set(true));
        assert!(result.is_err());
        assert_eq!(count_staging_children(&base.root),0);
        fs::remove_file(base.root.join("note.txt")).unwrap();
        let result=prepare_inputs(&tree,&base.root.join("out.acp"),||false,|_|{});
        assert!(result.is_err());
        assert_eq!(count_staging_children(&base.root),0);
        // An empty virtual root is a real directory, not a placeholder.
        tree.clear(); tree.new_folder("empty").unwrap();
        let prepared=prepare_inputs(&tree,&base.root.join("empty.acp"),||false,|_|{}).unwrap();
        assert!(prepared.paths[0].is_dir());
    }

    #[test]
    fn refuses_special_source_or_reparse_point() {
        let base=fixture();
        let source=base.root.join("real");
        fs::create_dir(&source).unwrap();
        let dst=base.root.join("link");
        #[cfg(windows)]
        let created=std::os::windows::fs::symlink_dir(&source,&dst).is_ok();
        #[cfg(unix)]
        let created=std::os::unix::fs::symlink(&source,&dst).is_ok();
        #[cfg(not(any(windows, unix)))]
        let created=false;
        if created {
            let mut tree=QueueTree::default();
            assert!(tree.add_path(&dst).is_err());
            #[cfg(windows)] let _=fs::remove_dir(&dst);
            #[cfg(unix)] let _=fs::remove_file(&dst);
        }
    }

    #[test]
    #[ignore = "requires frozen ACP_GUI_TEST_ENGINE"]
    fn nested_queue_real_v9_roundtrip() {
        let base=fixture();
        let tree=fixture_tree(&base.root);
        let archive=base.root.join("out.acp");
        let prepared=prepare_inputs(&tree,&archive,||false,|_|{}).unwrap();
        let staged=prepared.paths[1].parent().unwrap().to_path_buf();
        let engine=crate::Engine::locate(Some(std::env::var_os("ACP_GUI_TEST_ENGINE").unwrap().into())).unwrap();
        let mut settings=crate::CompressionSettings::default();
        settings.preset=0; settings.threads=2;
        let live=std::sync::Arc::new(std::sync::Mutex::new(crate::LiveJob::default()));
        let report=engine.compress(&prepared.paths,&archive,&settings,&live).unwrap();
        assert_eq!(engine.info(&archive).unwrap().version,9);
        assert_eq!(report.files,4);
        assert!(engine.test(&archive).unwrap().ok);
        drop(prepared);
        assert!(!staged.exists());
        let members=engine.list(&archive).unwrap().entries;
        let actual:std::collections::BTreeSet<_>=members.iter().map(|e|e.path.replace('\\',"/")).collect();
        let expected:std::collections::BTreeSet<_>=["root.txt","bundle","bundle/notes","bundle/notes/note.txt",
            "bundle/empty","bundle/alpha","bundle/alpha/augmentation.txt","bundle/alpha/nested","bundle/alpha/nested/keep.txt"].into_iter().map(String::from).collect();
        assert_eq!(actual,expected);
        let out=base.root.join("restored");
        fs::create_dir(&out).unwrap();
        engine.decompress(&archive,&out,false,2,None).unwrap();
        for (member, source) in [("root.txt","root.txt"),("bundle/notes/note.txt","note.txt"),
            ("bundle/alpha/augmentation.txt","augmentation.txt"),("bundle/alpha/nested/keep.txt","alpha/nested/keep.txt")] {
            assert_eq!(fs::read(out.join(member)).unwrap(),fs::read(base.root.join(source)).unwrap());
        }
        assert!(out.join("bundle/empty").is_dir());
        assert!(!out.join("bundle/alpha/existing.txt").exists());
        assert!(base.root.join("alpha/existing.txt").is_file());
        assert!(!base.root.join("alpha/augmentation.txt").exists());
        // Verify empty-only archive behavior too.
        let mut empty=QueueTree::default(); empty.new_folder("empty-only").unwrap();
        let ar=base.root.join("empty-only.acp");
        let prepared=prepare_inputs(&empty,&ar,||false,|_|{}).unwrap();
        engine.compress(&prepared.paths,&ar,&settings,&live).unwrap();
        assert!(engine.test(&ar).unwrap().ok);
        let restored=base.root.join("empty-restore"); fs::create_dir(&restored).unwrap();
        engine.decompress(&ar,&restored,false,2,None).unwrap();
        assert!(restored.join("empty-only").is_dir());
        println!("Queue archive: {} bytes, {} entries, 4 files restored byte-identically; empty-only restored",report.archive_bytes,actual.len());
    }
}
