"""Windows UIA regression for only the newly launched candidate window.

Use an isolated synthetic fixture and settings/history files. Screenshots are
cropped to the compression queue or settings dialog, never the user's disk tree.
"""
import argparse, base64, ctypes as ct, hashlib, json, os, subprocess, time
from ctypes import wintypes as wt
from pathlib import Path
from PIL import ImageGrab

def sha(p):
    with p.open("rb") as f: return hashlib.file_digest(f,"sha256").hexdigest()

def main():
    ap=argparse.ArgumentParser()
    for key in ("gui","engine","out"): ap.add_argument("--"+key,required=True,type=Path)
    a=ap.parse_args(); out=a.out.resolve();out.mkdir(parents=True,exist_ok=False)
    inputs=out/"inputs";inputs.mkdir()
    data={"sensors.csv":b"sensor,value\n"+b"A,12\nB,14\n"*640,"readme.txt":b"Native GUI profile test\n"*30}
    for n,b in data.items(): (inputs/n).write_bytes(b)
    settings=out/"settings.json";history=out/"history.json"
    settings.write_text(json.dumps({"language":"zh","theme":"light","preset":0,"threads":0}),"utf8")
    env={**os.environ,"AC_NATIVE_SETTINGS_FILE":str(settings),"AC_NATIVE_HISTORY_FILE":str(history)}
    # Clean PATH checks that the package contains all actual native DLL dependencies.
    env["PATH"]=str(Path(env["WINDIR"])/"System32")+";"+env["WINDIR"]
    user=ct.windll.user32
    try:user.SetThreadDpiAwarenessContext(ct.c_void_p(-4))
    except AttributeError:user.SetProcessDPIAware()
    if a.engine.resolve()!=a.gui.resolve().parent/"acompress.exe":
        raise ValueError("V9 UIA must use the bundled engine by default")
    env.pop("ACOMPRESS_BIN",None)
    proc=subprocess.Popen([a.gui.resolve(),"--path",inputs],cwd=out,env=env)
    hwnd=0;trace=[];images=[];result={"gui_sha256":sha(a.gui),"engine_sha256":sha(a.engine)}
    def poll(fn,timeout=20):
        end=time.monotonic()+timeout
        while time.monotonic()<end:
            v=fn()
            if v:return v
            if proc.poll() is not None:raise RuntimeError("GUI exited early "+str(proc.returncode))
            time.sleep(.15)
        raise RuntimeError("condition did not become true")
    def window():
        found=[]
        @ct.WINFUNCTYPE(wt.BOOL,wt.HWND,wt.LPARAM)
        def enum(w,_):
            pid=wt.DWORD();user.GetWindowThreadProcessId(w,ct.byref(pid))
            if pid.value==proc.pid and user.IsWindowVisible(w):
                title=ct.create_unicode_buffer(256);user.GetWindowTextW(w,title,256)
                if title.value == "Context Archive":found.append(int(w))
            return True
        user.EnumWindows(enum,0);return found[0] if found else 0
    ps=r"""
$ProgressPreference='SilentlyContinue'; Add-Type -AssemblyName UIAutomationClient; Add-Type -AssemblyName UIAutomationTypes
$root=[Windows.Automation.AutomationElement]::FromHandle([IntPtr]HWND)
$label='LABEL';$mode='MODE';$until=(Get-Date).AddSeconds(8)
do {
  $els=$root.FindAll([Windows.Automation.TreeScope]::Descendants,[Windows.Automation.Condition]::TrueCondition)
  foreach($el in $els){
    $n=$el.Current.Name
    if(-not $n -or $el.Current.IsOffscreen){continue}
    if($mode -eq 'wait' -and $n.StartsWith($label)){Write-Output 'SEEN';exit 0}
    if($mode -eq 'invoke' -and $n -eq $label -and $el.Current.IsEnabled){
      $inv=$null
      if($el.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern,[ref]$inv)){
         $inv.Invoke();Write-Output 'INVOKED';exit 0
      }
    }
  }
  Start-Sleep -Milliseconds 150
}while((Get-Date) -lt $until)
Write-Output 'NOT_READY'
"""
    def action(label,mode="invoke"):
        script=ps.replace("HWND",str(hwnd)).replace("LABEL",label.replace("'","''")).replace("MODE",mode)
        cmd=base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        raw=subprocess.check_output(["powershell.exe","-NoProfile","-EncodedCommand",cmd],timeout=20,creationflags=subprocess.CREATE_NO_WINDOW)
        receipt=raw.decode("ascii","ignore").strip().splitlines()[-1]
        if receipt not in ("INVOKED","SEEN"):raise RuntimeError(f"{mode} {label} failed: {receipt}")
        trace.append([label,receipt]);time.sleep(.2)
    def snap(name,kind):
        im=ImageGrab.grab(window=hwnd)
        if im.width<600 or im.height<440:raise RuntimeError("invalid window capture")
        # Main right region contains only the synthetic queue; settings captures
        # use the centered modal boundaries, never the folder tree behind it.
        if kind=="queue":
            box=(round(im.width*.69),round(im.height*.17),im.width-6,im.height-6)
        else:
            # Intentionally omit the modal margins and sidebar; share only the
            # settings content, not dimmed unrelated folders behind the dialog.
            box=(round(im.width*.27),round(im.height*.12),round(im.width*.91),round(im.height*.87))
        im.crop(box).save(out/name);images.append(name)
    def saved():return json.loads(settings.read_text("utf8"))
    try:
        hwnd=poll(window);time.sleep(.7)
        result["window_title_exact"]=True;result["window_title"]="Context Archive"
        action("将 sensors.csv 加入清单");action("将 readme.txt 加入清单")
        for label,preset in [("快速",1),("高压缩",2),("平衡",0)]:
            action(label);poll(lambda:saved()["preset"]==preset)
        snap("01-three-profile-queue.png","queue")
        action("设置");action("设置分类 压缩默认值")
        action("选择方案 高压缩");snap("02-three-profile-settings.png","settings")
        action("展开");snap("03-advanced-settings.png","settings")
        action("手动");action("内存 4 GiB");action("时限 480 s");action("分块 1 MiB");action("固实 64 KiB");action("固实组 4 MiB")
        # Verify overrides are persisted, then reset via the actual UI affordance.
        action("保存设置")
        poll(lambda:saved()["preset"]==2 and saved()["threads"]==4 and saved()["memory_mib"]==4096 and saved()["max_seconds"]==480 and saved()["frame_mib"]==1 and saved()["solid_kib"]==64 and saved()["solid_group_mib"]==4)
        action("设置");action("设置分类 压缩默认值");action("展开");action("恢复默认")
        action("选择方案 平衡");action("保存设置")
        poll(lambda:saved()["preset"]==0 and saved()["threads"]==0 and saved()["memory_mib"]==0 and saved()["max_seconds"]==0 and saved()["frame_mib"]==0 and saved()["solid_kib"]==0 and saved()["solid_group_mib"]==0 and saved()["strict_size"]==True)
        action("开始压缩")
        archive=inputs/"archives"/"sensors.acp"
        poll(lambda:archive.is_file(),60)
        action("历史");action("查看摘要","wait")
        action("查看归档");action("校验完整","wait")
        action("ACP v9 归档需使用支持 V9 的引擎解压。","wait")
        info=json.loads(subprocess.check_output([str(a.engine.resolve()),"info",str(archive),"--json"],cwd=out,env=env))
        assert info["version"]==9 and info["graphs"] and info["files"]==2,info
        result["archive_version"]=info["version"]
        result["strict_default"]=saved()["strict_size"]
        result["bundled_engine_default"]=True
        action("校验完整");action("校验通过","wait")
        action("解压全部");action("已解压到","wait")
        dest=archive.parent/"sensors-restore"
        poll(lambda:all((dest/n).is_file() for n in data))
        for n,b in data.items():
            if (dest/n).read_bytes()!=b:raise RuntimeError("GUI restored unequal data "+n)
        result["gui_task"]={"archive_bytes":archive.stat().st_size,"archive_sha256":sha(archive),"both_restored":True}
        result["settings_roundtrip"]=True
        # Actual registered Open-With command: use a fresh process with archive argument.
        user.PostMessageW(hwnd,0x10,0,0);proc.wait(timeout=12);hwnd=0
        proc=subprocess.Popen([a.gui.resolve(),"--open",archive],cwd=out,env=env)
        hwnd=poll(window)
        action("ACP v9 归档需使用支持 V9 的引擎解压。","wait")
        action("校验完整");action("校验通过","wait")
        result["open_with_command_verified"]=True
    except Exception as error:
        result["interaction_error"]=str(error)
        raise
    finally:
        result.update({"images":images,"actions":trace})
        (out/"v9-rc1-ui-smoke.json").write_text(json.dumps(result,ensure_ascii=False,indent=2),"utf8")
        if hwnd:user.PostMessageW(hwnd,0x10,0,0)
        try:proc.wait(timeout=4)
        except subprocess.TimeoutExpired:proc.terminate();proc.wait(timeout=3)
    print(json.dumps(result,ensure_ascii=False))

if __name__=="__main__":main()
