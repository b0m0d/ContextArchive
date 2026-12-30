"""Actual Windows single-instance process, UI and archive acceptance.
Only synthetic fixture directory, explicitly isolated settings, and known
spawned PIDs are accessed. Requires packaged GUI and real frozen engine.
"""
import argparse,base64,ctypes as ct,hashlib,json,os,subprocess,time
from ctypes import wintypes as wt
from pathlib import Path

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def wait(fn,timeout=30):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        v=fn()
        if v:return v
        time.sleep(.08)
    raise RuntimeError("condition timeout")
def main():
    parser=argparse.ArgumentParser()
    for key in ("gui","engine","out"):parser.add_argument("--"+key,required=True,type=Path)
    a=parser.parse_args();gui=a.gui.resolve();engine=a.engine.resolve();out=a.out.resolve()
    assert gui.parent/"acompress.exe"==engine
    out.mkdir(parents=True,exist_ok=False)
    src=out/"inputs";src.mkdir();archives=out/"incoming";archives.mkdir()
    note=src/"forwarded.txt";note.write_bytes(b"forwarded archive fixture\n"*40)
    source=archives/"payload-file.txt";source.write_bytes(note.read_bytes())
    arc=archives/"incoming archive.acp"
    busy_src=src/"busy.txt";busy_src.write_bytes(b"real compression during duplicate activation\n"*4096)
    env={**os.environ,"PATH":str(Path(os.environ["WINDIR"])/"System32")+";"+os.environ["WINDIR"]}
    env.pop("ACOMPRESS_BIN",None)
    def profile(name):
        p=out/(name+"-settings.json");p.write_text(json.dumps({"language":"en","theme":"light","preset":0,"threads":1}),"utf8")
        return {**env,"AC_NATIVE_SETTINGS_FILE":str(p),"AC_NATIVE_HISTORY_FILE":str(out/(name+"-history.json"))}
    def command(args,ev=env):
        p=subprocess.run(args,cwd=out,env=ev,timeout=40,capture_output=True)
        assert p.returncode==0,(p.returncode,p.stderr.decode("utf8","replace")[-400:])
        return p
    command([engine,"compress",source,"-o",arc,"-m","store","--json"])
    assert json.loads(command([engine,"test",arc,"--json"]).stdout)["ok"]
    ev=profile("race");procs=[]
    user=ct.windll.user32
    user.GetForegroundWindow.restype=wt.HWND
    user.GetWindowThreadProcessId.argtypes=[wt.HWND,ct.POINTER(wt.DWORD)]
    def launch(args=(),e=ev):
        p=subprocess.Popen([gui,*args],cwd=out,env=e,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        procs.append(p);return p
    def windows(ps):
        ids={p.pid for p in ps};found=[]
        @ct.WINFUNCTYPE(wt.BOOL,wt.HWND,wt.LPARAM)
        def enum(w,_):
            pid=wt.DWORD();user.GetWindowThreadProcessId(w,ct.byref(pid))
            if pid.value in ids and user.IsWindowVisible(w):
                title=ct.create_unicode_buffer(256);user.GetWindowTextW(w,title,256)
                if title.value=="Context Archive":found.append((pid.value,int(w)))
            return True
        user.EnumWindows(enum,0)
        return found
    def frame(p):
        return wait(lambda:next((w for pid,w in windows([p]) if pid==p.pid),None))
    def close(p,w):
        user.PostMessageW(w,0x10,0,0)
        assert p.wait(timeout=10)==0
    def wait_exit(p):
        assert p.wait(timeout=15)==0
    def uia(w,label,invoke=False):
        # Exact known synthetic/control label; never emit the actual tree.
        text=r"""
$ErrorActionPreference='Stop'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$root=[Windows.Automation.AutomationElement]::FromHandle([IntPtr]__HWND__)
$label='__LABEL__'
$until=(Get-Date).AddSeconds(6)
do {
 foreach($el in $root.FindAll([Windows.Automation.TreeScope]::Descendants,[Windows.Automation.Condition]::TrueCondition)) {
   if($el.Current.IsOffscreen -or -not $el.Current.Name.StartsWith($label)){continue}
   if(!__INVOKE__){Write-Output 'SEEN';exit 0}
   if($el.Current.Name -eq $label -and $el.Current.IsEnabled){
      $p=$null
      if($el.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern,[ref]$p)) {$p.Invoke();Write-Output 'INVOKED';exit 0}
   }
 }
 Start-Sleep -Milliseconds 100
}while((Get-Date) -lt $until)
Write-Output 'ABSENT'
"""
        code=text.replace("__HWND__",str(w)).replace("__LABEL__",label.replace("'","''")).replace("__INVOKE__","$true" if invoke else "$false")
        cmd=base64.b64encode(code.encode("utf-16-le")).decode("ascii")
        p=subprocess.run(["powershell.exe","-NoProfile","-EncodedCommand",cmd],timeout=14,capture_output=True,creationflags=subprocess.CREATE_NO_WINDOW)
        assert p.returncode==0,"UIA failed for known control: "+label
        return p.stdout.decode("utf8","replace").strip().splitlines()[-1]
    result={"gui_sha256":sha(gui),"engine_sha256":sha(engine),"checks":{}}
    try:
        # Simulate simultaneous shortcuts before any owner window exists.
        burst=[launch(["--path",str(src)]) for _ in range(8)]
        deadline=time.monotonic()+20;max_seen=0
        while time.monotonic()<deadline:
            max_seen=max(max_seen,len(windows(burst)))
            assert max_seen<=1,"duplicate top-level window"
            living=[p for p in burst if p.poll() is None]
            if len(living)==1 and windows(living):break
            time.sleep(.06)
        else:raise RuntimeError("startup storm did not converge")
        primary=living[0];w=frame(primary)
        assert all(p is primary or p.returncode==0 for p in burst)
        result["checks"]["concurrent_launches"]=8
        result["checks"]["max_simultaneous_windows"]=max_seen
        result["checks"]["existing_owner_pid"]=primary.pid
        # Minimise only the isolated owner. Another shortcut must restore it.
        user.ShowWindow(w,6);wait(lambda:user.IsIconic(w)!=0)
        wait_exit(launch())
        wait(lambda:user.IsIconic(w)==0)
        assert windows([primary])==[(primary.pid,w)]
        result["checks"]["minimized_restored_same_window"]=True
        result["checks"]["foreground_after_restore"]=user.GetForegroundWindow()==w
        # --check-engine must be available while the GUI lock exists.
        check=command([gui,"--check-engine"],ev)
        assert json.loads(check.stdout)["version"]=="acompress 0.6.0"
        assert windows([primary])==[(primary.pid,w)]
        result["checks"]["headless_bypass"]=True
        # Naked shell-associated ACP path must open in the same existing GUI.
        wait_exit(launch([str(arc)]))
        assert uia(w,"Preview payload-file.txt")=="SEEN"
        assert windows([primary])==[(primary.pid,w)]
        result["checks"]["shell_archive_forwarded"]=True
        close(primary,w)
        # Graceful shutdown and then crash of an idle synthetic instance.
        primary=launch(["--path",str(src)]);w=frame(primary)
        result["checks"]["restart_after_close"]=True
        primary.terminate();primary.wait(timeout=10)
        primary=launch(["--open",str(arc)]);w=frame(primary)
        assert uia(w,"Preview payload-file.txt")=="SEEN"
        result["checks"]["restart_after_crash"]=True
        close(primary,w)
        # A deterministic in-progress job, using a test-only delay launcher
        # which passes every command, including the actual compression, to the
        # real engine. No fake output or production engine modifications.
        marker=out/"busy-engine-started.txt"
        csharp=out/"DelayEngine.cs";wrapper=out/"DelayEngine.exe"
        csharp.write_text(r"""
using System;
using System.Diagnostics;
using System.IO;
using System.Threading;
class DelayEngine {
 static string Q(string s) {
   return "\""+s.Replace("\\","\\\\").Replace("\"","\\\"")+"\"";
 }
 static int Main(string[] args) {
   if(args.Length>0 && args[0]=="compress") {
     File.WriteAllText(Environment.GetEnvironmentVariable("CA_TEST_BUSY_MARKER"),"real engine invocation pending");
     Thread.Sleep(9000);
   }
   var file=Environment.GetEnvironmentVariable("CA_TEST_REAL_ENGINE");
   // Fixture arguments contain no quotes and use normal paths. Quote each
   // argument without rewriting ordinary backslashes, as Windows CRT expects.
   var psi=new ProcessStartInfo(file);
   psi.Arguments=String.Join(" ",Array.ConvertAll(args,x=>"\""+x.Replace("\"","\\\"")+"\""));
   psi.UseShellExecute=false;
   using(var proc=Process.Start(psi)){proc.WaitForExit();return proc.ExitCode;}
 }
}
""","utf8")
        csc=Path(os.environ["WINDIR"])/"Microsoft.NET"/"Framework64"/"v4.0.30319"/"csc.exe"
        command([csc,"/nologo","/target:exe","/out:"+str(wrapper),csharp])
        busy_ev={**profile("busy"),"CA_TEST_REAL_ENGINE":str(engine),"CA_TEST_BUSY_MARKER":str(marker)}
        p=launch(["--path",str(src),"--engine",str(wrapper)],busy_ev);w=frame(p)
        assert uia(w,"Add busy.txt to queue",True)=="INVOKED"
        assert uia(w,"Start compression",True)=="INVOKED"
        wait(marker.exists)
        wait_exit(launch(["--open",str(arc)],busy_ev))
        assert uia(w,"A task is active; archive not switched.")=="SEEN"
        assert p.poll() is None and windows([p])==[(p.pid,w)]
        # Wait for the real backend to finish and verify generated output with
        # the frozen executable, independent of the UI/time-delay launcher.
        def busy_archive():
            fs=[f for f in src.rglob("*.acp") if f.is_file()]
            return fs[0] if len(fs)==1 else None
        produced=wait(busy_archive,40)
        assert json.loads(command([engine,"test",produced,"--json"]).stdout)["ok"]
        decoded=out/"busy-restored"
        command([engine,"decompress",produced,"-o",decoded,"--json"])
        found=list(decoded.rglob("busy.txt"));assert len(found)==1 and sha(found[0])==sha(busy_src)
        result["checks"]["busy_activation_refused_without_interrupting_real_job"]=True
        result["checks"]["busy_archive_sha256"]=sha(produced)
        # Once complete, the same shell action should now open into owner.
        wait_exit(launch(["--open",str(arc)],busy_ev))
        assert uia(w,"Preview payload-file.txt")=="SEEN"
        result["checks"]["idle_activation_after_busy"]=True
        close(p,w)
        result["pass"]=True
    except Exception as e:
        result["error"]=str(e)
        raise
    finally:
        (out/"single-instance-acceptance.json").write_text(json.dumps(result,indent=2,ensure_ascii=False),"utf8")
        # Only our own explicitly launched fixture processes may be closed.
        for p in procs:
            if p.poll() is None:
                for _,w in windows([p]):user.PostMessageW(w,0x10,0,0)
                try:p.wait(timeout=12)
                except subprocess.TimeoutExpired:p.terminate();p.wait(timeout=5)
if __name__=="__main__":main()
