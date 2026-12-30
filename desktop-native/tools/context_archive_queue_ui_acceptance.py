"""Independent Context Archive virtual queue acceptance on Windows.

Runs only synthetic fixtures in a new output directory and a newly launched GUI.
It never edits source files. Tests actual UIA actions, a physical double click
(target PID and bounds checked), real V9 archive listing/checksum/extraction, and
complete per-file SHA validation. Existing settings/history isolated.
"""
import argparse, base64, ctypes as ct, hashlib, json, os, subprocess, time
from ctypes import wintypes as wt
from pathlib import Path

def sha(p):
    with p.open("rb") as f: return hashlib.file_digest(f, "sha256").hexdigest()

def main():
    ap = argparse.ArgumentParser()
    for key in ("gui","engine","out"): ap.add_argument("--"+key, required=True, type=Path)
    args = ap.parse_args()
    gui = args.gui.resolve()
    engine = args.engine.resolve()
    out = args.out.resolve()
    if gui.parent / "acompress.exe" != engine: raise ValueError("use packaged colocated engine")
    out.mkdir(parents=True, exist_ok=False)
    inputs = out / "inputs"
    inputs.mkdir()
    fixture = {
        "root-note.txt": b"root note\n" * 80,
        "inject.txt": b"bundle data\n" * 80,
        "nested.txt": b"nested data\n" * 40,
        "augmentation.txt": b"queued only, outside physical folder\n",
        "remove-me.txt": b"remove from queue, not physical source\n",
        "alpha/seed.txt": b"seed\n" * 60,
    }
    for name, data in fixture.items():
        f = inputs / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(data)
    expected = {
        "root-note.txt": fixture["root-note.txt"],
        "bundle/inject.txt": fixture["inject.txt"],
        "bundle/notes/nested.txt": fixture["nested.txt"],
        "bundle/alpha/seed.txt": fixture["alpha/seed.txt"],
        "bundle/alpha/augmentation.txt": fixture["augmentation.txt"],
    }
    settings = out / "settings.json"
    history = out / "history.json"
    settings.write_text(json.dumps({"language":"en","theme":"light","preset":1,"threads":1}),"utf8")
    env = {**os.environ,"AC_NATIVE_SETTINGS_FILE":str(settings),"AC_NATIVE_HISTORY_FILE":str(history)}
    env["PATH"] = str(Path(env["WINDIR"])/"System32")+";"+env["WINDIR"]
    env.pop("ACOMPRESS_BIN",None)
    user = ct.windll.user32
    try: user.SetThreadDpiAwarenessContext(ct.c_void_p(-4))
    except AttributeError: user.SetProcessDPIAware()
    user.WindowFromPoint.argtypes=[wt.POINT];user.WindowFromPoint.restype=wt.HWND
    user.GetForegroundWindow.restype=wt.HWND
    proc = subprocess.Popen([gui,"--path",inputs], cwd=out, env=env)
    hwnd = 0
    result={"gui_sha256":sha(gui),"engine_sha256":sha(engine),"actions":[],"checks":{}}
    def poll(fn,timeout=30):
        end=time.monotonic()+timeout
        while time.monotonic()<end:
            v=fn()
            if v:return v
            if proc.poll() is not None:raise RuntimeError("GUI exited early: "+str(proc.returncode))
            time.sleep(.2)
        raise RuntimeError("condition did not become true")
    def window():
        found=[]
        @ct.WINFUNCTYPE(wt.BOOL,wt.HWND,wt.LPARAM)
        def enum(w,_):
            pid=wt.DWORD();user.GetWindowThreadProcessId(w,ct.byref(pid))
            if pid.value==proc.pid and user.IsWindowVisible(w):
                title=ct.create_unicode_buffer(256);user.GetWindowTextW(w,title,256)
                if title.value=="Context Archive":found.append(int(w))
            return True
        user.EnumWindows(enum,0);return found[0] if found else 0
    ps=r"""
$ProgressPreference='SilentlyContinue'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$root=[Windows.Automation.AutomationElement]::FromHandle([IntPtr]__HWND__)
$label='__LABEL__';$mode='__MODE__';$value='__VALUE__'
$until=(Get-Date).AddSeconds(9)
do {
  $els=$root.FindAll([Windows.Automation.TreeScope]::Descendants,[Windows.Automation.Condition]::TrueCondition)
  $names=@()
  foreach($el in $els) {
    $n=$el.Current.Name
    if(-not $n -or $el.Current.IsOffscreen){continue}
    $names += $n
    if($mode -eq 'wait' -and $n.StartsWith($label)){Write-Output 'SEEN';exit 0}
    if($n -ne $label -or -not $el.Current.IsEnabled){continue}
    if($mode -eq 'invoke'){
       $p=$null
       if($el.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern,[ref]$p)){$p.Invoke();Write-Output 'INVOKED';exit 0}
    }
    if($mode -eq 'value'){
       $p=$null
       if($el.TryGetCurrentPattern([Windows.Automation.ValuePattern]::Pattern,[ref]$p)){
          $p.SetValue($value);Write-Output 'SET';exit 0
       }
       $el.SetFocus();Write-Output 'FOCUSED';exit 0
    }
    if($mode -eq 'point'){
       $r=$el.Current.BoundingRectangle
       if(-not $r.IsEmpty){Write-Output ('POINT '+[int]($r.X+$r.Width/2)+' '+[int]($r.Y+$r.Height/2));exit 0}
    }
  }
  if($mode -eq 'list'){Write-Output ($names|ConvertTo-Json -Compress);exit 0}
  if($mode -eq 'title-audit'){
     if($null -eq $root){Write-Output 'INVALID_ROOT';exit 0}
     if(@($names | Where-Object {$_.Contains($value)}).Count -ne 0){Write-Output 'OBSOLETE_TITLE';exit 0}
     if($names -contains $label){Write-Output 'TITLE_AUDITED';exit 0}
  }
  Start-Sleep -Milliseconds 150
}while((Get-Date) -lt $until)
Write-Output 'NOT_READY'
"""
    def uia(label, mode="invoke", value=""):
        replace=lambda s:s.replace("'","''")
        code=ps.replace("__HWND__",str(hwnd)).replace("__LABEL__",replace(label)).replace("__MODE__",mode).replace("__VALUE__",replace(value))
        cmd=base64.b64encode(code.encode("utf-16-le")).decode("ascii")
        raw=subprocess.check_output(["powershell.exe","-NoProfile","-EncodedCommand",cmd],timeout=20,creationflags=subprocess.CREATE_NO_WINDOW)
        return raw.decode("utf8","replace").strip().splitlines()[-1]
    def action(label,mode="invoke",value=""):
        receipt=uia(label,mode,value)
        if receipt=="FOCUSED":
            user.SetForegroundWindow(hwnd)
            time.sleep(.1)
            if user.GetForegroundWindow()!=hwnd: raise RuntimeError("cannot focus isolated GUI")
            # ASCII-only synthetic names. No keyboard delivery unless our
            # expected window is foreground.
            user.keybd_event(0x11,0,0,0);user.keybd_event(0x41,0,0,0)
            user.keybd_event(0x41,0,2,0);user.keybd_event(0x11,0,2,0)
            # Unicode SendInput works for ASCII or non-ASCII absolute paths
            # without assuming the user's keyboard layout. No clipboard change.
            class KEYBDINPUT(ct.Structure):
                _fields_=[("wVk",wt.WORD),("wScan",wt.WORD),("dwFlags",wt.DWORD),("time",wt.DWORD),("dwExtraInfo",ct.c_size_t)]
            class MOUSEINPUT(ct.Structure):
                _fields_=[("dx",wt.LONG),("dy",wt.LONG),("mouseData",wt.DWORD),("dwFlags",wt.DWORD),("time",wt.DWORD),("dwExtraInfo",ct.c_size_t)]
            class HARDWAREINPUT(ct.Structure):
                _fields_=[("uMsg",wt.DWORD),("wParamL",wt.WORD),("wParamH",wt.WORD)]
            class INPUTUNION(ct.Union):
                _fields_=[("ki",KEYBDINPUT),("mi",MOUSEINPUT),("hi",HARDWAREINPUT)]
            class INPUT(ct.Structure):
                _fields_=[("type",wt.DWORD),("u",INPUTUNION)]
            encoded=value.encode("utf-16-le")
            for i in range(0,len(encoded),2):
                code=int.from_bytes(encoded[i:i+2],"little")
                items=(INPUT*2)(INPUT(1,INPUTUNION(ki=KEYBDINPUT(0,code,4,0,0))),
                                INPUT(1,INPUTUNION(ki=KEYBDINPUT(0,code,6,0,0))))
                if user.SendInput(2,items,ct.sizeof(INPUT))!=2:raise RuntimeError("isolated field input failed")
            receipt="TYPED"
        if receipt not in {"INVOKED","SEEN","SET","TYPED"}:
            raise RuntimeError(f"{mode} {label!r} failed: {receipt}")
        result["actions"].append([label,receipt,value])
        time.sleep(.22)
    def dbl(label):
        receipt=uia(label,"point")
        if not receipt.startswith("POINT "):raise RuntimeError(f"no UIA point for {label}: {receipt}")
        x,y=map(int,receipt.split()[1:])
        user.SetForegroundWindow(hwnd);time.sleep(.25)
        if user.GetForegroundWindow()!=hwnd:raise RuntimeError("isolated GUI not foreground")
        target=user.WindowFromPoint(wt.POINT(x,y));pid=wt.DWORD()
        user.GetWindowThreadProcessId(target,ct.byref(pid))
        if pid.value!=proc.pid:raise RuntimeError("double-click would leave isolated GUI")
        previous=wt.POINT();user.GetCursorPos(ct.byref(previous))
        try:
            user.SetCursorPos(x,y)
            for _ in range(2):
                user.mouse_event(2,0,0,0,0);user.mouse_event(4,0,0,0,0);time.sleep(.05)
        finally:user.SetCursorPos(previous.x,previous.y)
        result["actions"].append([label,"PHYSICAL_DOUBLE_CLICK"])
        time.sleep(.35)
    def engine_json(*a):
        return json.loads(subprocess.check_output([engine,*a,"--json"],cwd=out,env=env,timeout=90))
    def screenshot(name):
        from PIL import ImageGrab
        im=ImageGrab.grab(window=hwnd)
        if im.width<600:raise RuntimeError("invalid window capture")
        # Crop only right queue region; exclude physical file tree/personal paths.
        im.crop((round(im.width*.755),round(im.height*.06),im.width-3,im.height-3)).save(out/name)
    def mkfolder(name):
        action("New queue folder")
        action("Folder name","value",name)
        action("Create folder")
        action("Open queue folder "+name,"wait")
    def source_add(name):action("Add "+name+" to queue")
    def wait_archive():
        acps=list(inputs.rglob("*.acp"))
        if not acps:acps=list(out.glob("*.acp"))
        # Ignore source fixture members; the fixture contains no .acp input.
        return acps[0] if len(acps)==1 else None
    try:
        hwnd=poll(window)
        time.sleep(.8)
        title=ct.create_unicode_buffer(256)
        user.GetWindowTextW(hwnd,title,256)
        assert title.value=="Context Archive", "English native window title is not the exact brand"
        result["checks"]["english_native_title_exact"]=True
        source_add("root-note.txt")
        names=json.loads(uia("","list"))
        assert "Add files to queue" not in names and "Add folder to queue" not in names, "obsolete queue control is visible"
        result["checks"]["obsolete_queue_import_buttons_absent"]=True
        mkfolder("bundle")
        action("New queue folder")
        action("Folder name","value","bundle")
        action("Create folder")
        action("An item of the same name already exists here: bundle","wait")
        action("Cancel folder creation")
        action("New queue folder")
        action("Folder name","value","CON")
        action("Create folder")
        action("Enter a valid folder name","wait")
        action("Cancel folder creation")
        result["checks"]["duplicate_and_reserved_folder_names_rejected"]=True
        dbl("Open queue folder bundle")
        action("Queue path /bundle","wait")
        source_add("inject.txt")
        mkfolder("notes")
        dbl("Open queue folder notes")
        action("Queue path /bundle/notes","wait")
        source_add("nested.txt")
        action("Queue parent folder")
        source_add("alpha")
        dbl("Open queue folder alpha")
        action("Queue path /bundle/alpha","wait")
        action("Select queue item seed.txt","wait")
        source_add("augmentation.txt")
        source_add("remove-me.txt")
        action("Remove remove-me.txt")
        screenshot("01-navigated-queue.png")
        action("Queue parent folder")
        mkfolder("empty")
        action("Queue root")
        screenshot("02-root-queue.png")
        # Extra local-only evidence, after hiding the physical tree. Do not
        # include the full control inventory in a receipt or failure message.
        try:
            if "Expand or collapse This PC" in json.loads(uia("","list")):
                action("Expand or collapse This PC")
                from PIL import ImageGrab
                ImageGrab.grab(window=hwnd).save(out/"03-full-window-svg.png")
                result["checks"]["local_full_window_evidence"]=True
        except Exception:
            result["checks"]["local_full_window_evidence"]=False
        for n,b in fixture.items():
            assert (inputs/n).read_bytes()==b, f"source changed: {n}"
        assert not (inputs/"alpha/augmentation.txt").exists(), "queue addition wrote to physical source"
        result["checks"]["sources_unchanged"]=True
        action("Start compression")
        archive=poll(wait_archive,90)
        info=engine_json("info",archive)
        listing=engine_json("list",archive)
        assert info["version"]==9 and info["files"]==len(expected),info
        actual={e["path"].replace("\\","/") for e in listing["entries"] if e["type"]=="file"}
        assert actual==set(expected),{"expected":sorted(expected),"actual":sorted(actual)}
        dirs={e["path"].replace("\\","/") for e in listing["entries"] if e["type"]=="dir"}
        assert "bundle/empty" in dirs,dirs
        result["checks"]["exact_v9_members"]=sorted(actual)
        result["checks"]["directory_members"]=sorted(dirs)
        result["checks"]["archive_sha256"]=sha(archive)
        assert engine_json("test",archive)["ok"]
        action("History")
        action("View summary","wait")
        action("View archive")
        action("Verify integrity")
        action("Verification passed","wait")
        action("Extract all")
        action("Extracted","wait")
        dest=archive.parent/(archive.stem+"-restore")
        poll(lambda:all((dest/n).is_file() for n in expected))
        actual_files={f.relative_to(dest).as_posix() for f in dest.rglob("*") if f.is_file()}
        assert actual_files==set(expected),actual_files
        for n,b in expected.items():assert (dest/n).read_bytes()==b,n
        assert (dest/"bundle/empty").is_dir(), "empty directory not restored"
        result["checks"]["archive_bytes"]=archive.stat().st_size
        result["checks"]["every_member_sha256"]={n:sha(dest/n) for n in expected}
        result["checks"]["empty_directory_restored"]=True
        for n,b in fixture.items():
            assert (inputs/n).read_bytes()==b, f"source changed during archive job: {n}"
        assert not (inputs/"alpha/augmentation.txt").exists()
        assert not list(archive.parent.glob(".ca-stage-*")), "staging directory left after job"
        result["checks"]["sources_unchanged_after_actual_archive_job"]=True
        result["checks"]["temporary_queue_staging_cleaned"]=True
        result["checks"]["verify_and_extract_by_GUI"]=True
        user.PostMessageW(hwnd,0x10,0,0)
        proc.wait(timeout=10)
        hwnd=0

        neg=out/"negative"
        src=neg/"source"; dst=neg/"destination"
        src.mkdir(parents=True);dst.mkdir()
        (src/"self.acp").write_bytes(b"synthetic member only")
        (src/"marker.txt").write_bytes(b"must not be published on rejected extraction")
        original=dst/"self.acp"
        subprocess.run([engine,"compress",src/"marker.txt",src/"self.acp","-o",original,
                        "--mode","fast","--threads","1","--json"],cwd=out,env=env,check=True,
                       stdout=subprocess.DEVNULL,timeout=30)
        digest=sha(original)
        proc=subprocess.Popen([gui,"--open",original],cwd=out,env=env)
        hwnd=poll(window)
        action("Extract path","value",str(dst))
        action("Extract all")
        action("Extraction would overwrite its source archive","wait")
        assert sha(original)==digest and not (dst/"marker.txt").exists()
        result["checks"]["self_overwrite_rejected_before_any_member_written"]=True
        # Induce a deterministic settings I/O failure without touching real
        # settings: replace our own fixture file with a directory. User should
        # receive a persistence error, not the success toast.
        preserved=out/"settings-before-failure.json"
        settings.rename(preserved)
        settings.mkdir()
        try:
            action("Settings")
            action("Save settings")
            action("Settings applied for this session, but could not be saved","wait")
            assert settings.is_dir() and preserved.is_file()
            result["checks"]["settings_save_failure_truthfully_reported"]=True
        finally:
            settings.rmdir()
            preserved.rename(settings)
    except Exception as e:
        result["error"]=str(e)
        try:result["relevant_controls_at_failure"]=[n for n in json.loads(uia("","list")) if n.startswith(("Queue ","Open queue ","Select queue ","Extract","Verification","View summary","View archive","Settings","Save settings","Folder name","Create folder","Cancel folder"))]
        except Exception:pass
        raise
    finally:
        (out/"context-archive-queue-ui-acceptance.json").write_text(json.dumps(result,indent=2,ensure_ascii=False),"utf8")
        if hwnd:user.PostMessageW(hwnd,0x10,0,0)
        try:proc.wait(timeout=5)
        except subprocess.TimeoutExpired:proc.terminate();proc.wait(timeout=3)

    # Brand title contract in an actual second launch, using Chinese UI and
    # fully separate fixture preferences. Never alter real user settings.
    zh_settings=out/"settings-zh.json"
    zh_settings.write_text(json.dumps({"language":"zh","theme":"light","preset":1,"threads":1}),"utf8")
    zh_env={**env,"AC_NATIVE_SETTINGS_FILE":str(zh_settings),"AC_NATIVE_HISTORY_FILE":str(out/"history-zh.json")}
    proc=subprocess.Popen([gui,"--path",inputs],cwd=out,env=zh_env)
    hwnd=0
    try:
        hwnd=poll(window)
        time.sleep(.8)
        title=ct.create_unicode_buffer(256)
        user.GetWindowTextW(hwnd,title,256)
        assert title.value=="Context Archive", "Chinese native window title is not the exact brand"
        # Verify Chinese positive control and absence of obsolete Chinese
        # subtitle from the same visible UIA tree snapshot. No negative waits
        # on a handle which may be recreated by the operating system.
        marker="\u65b0\u5efa\u6e05\u5355\u6587\u4ef6\u5939"
        forbidden="\u6587\u4ef6\u4e0e\u538b\u7f29"
        audit=uia(marker,"title-audit",forbidden)
        assert audit=="TITLE_AUDITED", "Chinese UI title audit failed: "+audit
        result["actions"].append([marker,audit,""])
        from PIL import ImageGrab
        hwnd=poll(window)
        ImageGrab.grab(window=hwnd).save(out/"04-zh-title-full-window.png")
        result["checks"]["chinese_native_title_exact"]=True
        result["checks"]["window_title_exact"]=True
        result["checks"]["chinese_title_screenshot"]="04-zh-title-full-window.png"
    except Exception as e:
        result["error"]=str(e)
        raise
    finally:
        (out/"context-archive-queue-ui-acceptance.json").write_text(json.dumps(result,indent=2,ensure_ascii=False),"utf8")
        if hwnd:user.PostMessageW(hwnd,0x10,0,0)
        try:proc.wait(timeout=5)
        except subprocess.TimeoutExpired:proc.terminate();proc.wait(timeout=3)

if __name__=="__main__":main()
