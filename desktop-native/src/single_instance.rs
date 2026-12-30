use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use serde::{Deserialize, Serialize};

/// Profile/session-local single instance. The OS releases the exclusive lock
/// on process exit/crash. Requests and acknowledgements are ordinary atomic
/// files inside the private profile, never a network listener.
const LIMIT: u64 = 128 * 1024;
const WAIT: Duration = Duration::from_secs(10);
const TTL: Duration = Duration::from_secs(30);
static SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
struct Owner { pid: u32, generation: String }
#[derive(Debug, Serialize, Deserialize)]
struct Request { owner: Owner, archive: Option<PathBuf> }
#[derive(Debug)]
pub struct Activation { pub archive: Option<PathBuf>, id: String }

pub enum Instance {
    Primary(Primary),
    Forwarded,
}

pub struct Primary {
    _lock: File,
    root: PathBuf,
    owner: Owner,
}

fn err(msg: &str) -> io::Error { io::Error::other(msg.to_owned()) }
fn id() -> String {
    format!("{}-{}-{}", std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos(),
        SEQ.fetch_add(1, Ordering::Relaxed))
}
fn valid_id(s: &str) -> bool { !s.is_empty() && s.len() < 100 && s.bytes().all(|b| b.is_ascii_digit() || b == b'-') }
fn session_key() -> String {
    #[cfg(windows)]
    {
        #[link(name="kernel32")]
        unsafe extern "system" { fn ProcessIdToSessionId(pid:u32, sid:*mut u32) -> i32; }
        let mut session=0;
        if unsafe { ProcessIdToSessionId(std::process::id(), &mut session) } != 0 { return session.to_string(); }
        return "default".into();
    }
    #[cfg(not(windows))]
    {
        // A desktop is an activation domain. Multiple simultaneous GUI sessions
        // for the same Unix account must not forward to an inaccessible display.
        use std::hash::{Hash, Hasher};
        let mut h=std::collections::hash_map::DefaultHasher::new();
        for k in ["XDG_SESSION_ID","WAYLAND_DISPLAY","DISPLAY"] { std::env::var_os(k).hash(&mut h); }
        format!("{:016x}",h.finish())
    }
}
fn profile_root() -> io::Result<PathBuf> {
    let settings=crate::platform_ui::data_file(true).ok_or_else(||err("settings directory unavailable"))?;
    let settings=crate::platform_ui::clean_path(&settings);
    let dir=settings.parent().ok_or_else(||err("settings parent unavailable"))?;
    fs::create_dir_all(dir)?;
    let parent=fs::canonicalize(dir)?;
    let mut name=settings.file_name().ok_or_else(||err("settings filename unavailable"))?.to_os_string();
    name.push(format!(".context-instance-{}",session_key()));
    Ok(parent.join(name))
}
fn ensure_private(root: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let mut b=fs::DirBuilder::new(); b.mode(0o700);
        if let Err(e)=b.create(root) { if e.kind()!=io::ErrorKind::AlreadyExists { return Err(e); } }
        let m=fs::symlink_metadata(root)?;
        if !m.is_dir() || m.file_type().is_symlink() || m.permissions().mode() & 0o077 != 0 {return Err(err("instance directory is not private"));}
    }
    #[cfg(windows)]
    {
        match fs::create_dir(root) { Ok(())=>(),Err(e) if e.kind()==io::ErrorKind::AlreadyExists=>(), Err(e)=>return Err(e) }
        let m=fs::symlink_metadata(root)?;
        use std::os::windows::fs::MetadataExt;
        if !m.is_dir() || m.file_attributes() & 0x400 != 0 {return Err(err("instance directory is a reparse point"));}
    }
    Ok(())
}
fn read<T: for<'a> Deserialize<'a>>(p: &Path) -> io::Result<T> {
    let m=fs::symlink_metadata(p)?;
    if !m.is_file() || m.file_type().is_symlink() || m.len()>LIMIT { return Err(err("invalid instance message")); }
    let mut bytes=vec![];
    File::open(p)?.take(LIMIT+1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT { return Err(err("oversize instance message")); }
    serde_json::from_slice(&bytes).map_err(io::Error::other)
}
fn write<T: Serialize>(p:&Path,v:&T)->io::Result<()> {
    let b=serde_json::to_vec(v).map_err(io::Error::other)?;
    if b.len() as u64>LIMIT { return Err(err("instance message too large")); }
    crate::platform_ui::write_atomic(p,&b)
}
fn grant_focus(pid:u32) {
    #[cfg(windows)]
    {
        #[link(name="user32")]
        unsafe extern "system" { fn AllowSetForegroundWindow(pid:u32)->i32; }
        unsafe { AllowSetForegroundWindow(pid); }
    }
    #[cfg(not(windows))]
    let _=pid;
}
fn lock_at(root:&Path) -> io::Result<File> {
    let p=root.join("owner.lock");
    if let Ok(m)=fs::symlink_metadata(&p) {
        if !m.is_file() || m.file_type().is_symlink(){return Err(err("invalid instance lock"));}
    }
    OpenOptions::new().read(true).write(true).create(true).truncate(false).open(p)
}

/// Uses only one profile domain. Explicit isolated settings files naturally
/// produce distinct domains; --version and --check-engine bypass this entirely.
pub fn begin(archive: Option<&Path>) -> io::Result<Instance> {
    let archive=archive.map(crate::platform_ui::clean_path);
    begin_at(&profile_root()?,archive)
}
fn begin_at(root:&Path,archive:Option<PathBuf>)->io::Result<Instance> {
    ensure_private(root)?;
    let lock=lock_at(root)?;
    let deadline=Instant::now()+WAIT;
    let mut sent: Option<(Owner,String)>=None;
    loop {
        match lock.try_lock() {
            Ok(())=>{
                // We alone own the domain. New generation prevents executing
                // stale requests left by a prior crashed/exited process.
                let owner=Owner{pid:std::process::id(),generation:id()};
                if let Some((_,id))=sent.take() { let _=fs::remove_file(root.join(format!("request-{id}.json"))); }
                write(&root.join("owner.json"),&owner)?;
                return Ok(Instance::Primary(Primary{_lock:lock,root:root.to_owned(),owner}));
            },
            Err(std::fs::TryLockError::WouldBlock)=>{},
            Err(std::fs::TryLockError::Error(e))=>return Err(e),
        }
        if let Some((owner,id))=&sent {
            let ack=root.join(format!("ack-{id}.json"));
            if read::<Owner>(&ack).is_ok_and(|v|v==*owner) {
                let _=fs::remove_file(ack);
                return Ok(Instance::Forwarded);
            }
        }
        if let Ok(owner)=read::<Owner>(&root.join("owner.json")) {
            if owner.pid!=0 && valid_id(&owner.generation) && sent.as_ref().is_none_or(|(old,_)|*old!=owner) {
                if let Some((_,old))=sent.take() { let _=fs::remove_file(root.join(format!("request-{old}.json"))); }
                grant_focus(owner.pid);
                let id=id();
                write(&root.join(format!("request-{id}.json")),&Request{owner:owner.clone(),archive:archive.clone()})?;
                sent=Some((owner,id));
            }
        }
        if Instant::now()>=deadline {
            // Leave the request for a slow but live owner to process; it can
            // never accidentally apply to a later generation.
            return Err(err("existing window has not responded; no new window opened"));
        }
        std::thread::sleep(Duration::from_millis(70));
    }
}
impl Primary {
    /// Poll on the UI event loop. No daemon, no cross-thread UI mutation.
    pub fn drain(&self) -> Vec<Activation> {
        let mut out=vec![];
        let Ok(entries)=fs::read_dir(&self.root) else { return out; };
        for e in entries.flatten() {
            let name=e.file_name(); let Some(name)=name.to_str() else {continue};
            if let Some(id)=name.strip_prefix("ack-").and_then(|s|s.strip_suffix(".json")) {
                if valid_id(id) && e.metadata().and_then(|m|m.modified()).ok().and_then(|t|t.elapsed().ok()).is_some_and(|age|age>TTL) {
                    let _=fs::remove_file(e.path());
                }
                continue;
            }
            let Some(id)=name.strip_prefix("request-").and_then(|s|s.strip_suffix(".json")) else {continue};
            if !valid_id(id) {continue;}
            let fresh=e.metadata().and_then(|m|m.modified()).ok().and_then(|t|t.elapsed().ok()).is_some_and(|age|age<=TTL);
            if fresh {
                if let Ok(req)=read::<Request>(&e.path()) {
                if req.owner==self.owner {
                    // Never accept arbitrary commands: only activate or an
                    // absolute ordinary ACP filename, checked again by GUI.
                    if req.archive.as_ref().is_none_or(|p| p.is_absolute() && p.extension().and_then(|s|s.to_str()).is_some_and(|s|s.eq_ignore_ascii_case("acp"))) {
                        out.push(Activation{archive:req.archive,id:id.to_owned()});
                    } else {
                        out.push(Activation{archive:None,id:id.to_owned()});
                    }
                }
                }
            }
            // No directory recursion, and no deletion outside the private mailbox.
            let _=fs::remove_file(e.path());
            if out.len()>=16 {break;}
        }
        out
    }
    pub fn acknowledge(&self, activation:&Activation) {
        let _=write(&self.root.join(format!("ack-{}.json",activation.id)),&self.owner);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn root()->PathBuf { let base=std::env::var_os("ACP_GUI_TEST_ROOT").map(PathBuf::from).unwrap_or_else(std::env::temp_dir); fs::create_dir_all(&base).unwrap(); base.join(format!("ca-instance-{}",id())) }
    #[test]
    fn second_start_is_forwarded_and_lock_releases() {
        let root=root();
        let Instance::Primary(p)=begin_at(&root,None).unwrap() else {panic!()};
        let path=crate::platform_ui::clean_path(Path::new("fixture.acp"));
        let other=root.clone(); let expected=path.clone();
        let t=std::thread::spawn(move||begin_at(&other,Some(path)).unwrap());
        let deadline=Instant::now()+Duration::from_secs(4);
        loop {
            let got=p.drain();
            if let Some(a)=got.first() {assert_eq!(a.archive.as_ref(),Some(&expected));p.acknowledge(a);break;}
            assert!(Instant::now()<deadline); std::thread::sleep(Duration::from_millis(20));
        }
        assert!(matches!(t.join().unwrap(),Instance::Forwarded));
        drop(p);
        assert!(matches!(begin_at(&root,None).unwrap(),Instance::Primary(_)));
        let _=fs::remove_dir_all(root);
    }
    #[test]
    fn stale_generation_cannot_open_archive() {
        let root=root();
        let Instance::Primary(p)=begin_at(&root,None).unwrap() else {panic!()};
        write(&root.join("request-123.json"),&Request{owner:Owner{pid:1,generation:"1-2-3".into()},archive:Some(crate::platform_ui::clean_path(Path::new("stale.acp")))}).unwrap();
        assert!(p.drain().is_empty());
        assert!(!root.join("request-123.json").exists());
        drop(p); let _=fs::remove_dir_all(root);
    }
}
