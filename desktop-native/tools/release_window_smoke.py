"""Capture only our newly launched Windows UI (no full-screen screenshots).
Run after Cargo build with --gui --engine --archive --out. Requires local Pillow.
"""
from __future__ import annotations
import argparse, ctypes as ct, hashlib, json, os, subprocess, time
from ctypes import wintypes as wt
from pathlib import Path
from PIL import ImageGrab, ImageStat

def digest(p):
    return hashlib.file_digest(p.open("rb"),"sha256").hexdigest()

def main():
    ap=argparse.ArgumentParser()
    for k in ("gui","engine","archive","out"): ap.add_argument("--"+k,type=Path,required=True)
    args=ap.parse_args()
    out=args.out.resolve(); out.mkdir(parents=True,exist_ok=False)
    sample=out/"inputs";sample.mkdir()
    (sample/"sensors.csv").write_text("sensor,time,value\n"+"".join(f"{i%7},{i},{(i*11)%501}\n" for i in range(400)),encoding="ascii")
    (sample/"readme.txt").write_text("Local archive smoke test.\n"*24,encoding="ascii")
    user=ct.windll.user32
    try: user.SetThreadDpiAwarenessContext(ct.c_void_p(-4))
    except AttributeError: user.SetProcessDPIAware()
    env=os.environ.copy()
    # Keep the smoke deterministic: use isolated settings/history unless the
    # caller explicitly provided files (for example to test a saved language).
    if not env.get("AC_NATIVE_SETTINGS_FILE"):
        env["AC_NATIVE_SETTINGS_FILE"]=str(out/"settings.json")
    if not env.get("AC_NATIVE_HISTORY_FILE"):
        env["AC_NATIVE_HISTORY_FILE"]=str(out/"history.json")
    proc=subprocess.Popen([str(args.gui.resolve()),"--engine",str(args.engine.resolve()),"--path",str(sample),"--open",str(args.archive.resolve())],cwd=out,env=env)
    hwnd=0
    trace=[]
    try:
        for _ in range(100):
            if proc.poll() is not None: raise RuntimeError(f"GUI exited: {proc.returncode}")
            hits=[]
            @ct.WINFUNCTYPE(wt.BOOL,wt.HWND,wt.LPARAM)
            def cb(w,_):
                pid=wt.DWORD(); user.GetWindowThreadProcessId(w,ct.byref(pid))
                if pid.value==proc.pid and user.IsWindowVisible(w):
                    title=ct.create_unicode_buffer(256); user.GetWindowTextW(w,title,256)
                    if "AdaptiveCompress" in title.value: hits.append(int(w))
                return True
            user.EnumWindows(cb,0)
            if hits: hwnd=hits[0]; break
            time.sleep(.2)
        if not hwnd: raise RuntimeError("No product window")
        time.sleep(.8)
        def snap(name):
            im=ImageGrab.grab(window=hwnd)
            if im.width<300 or max(ImageStat.Stat(im).stddev)<6: raise RuntimeError("Empty product window")
            dest=out/(name+".png");im.save(dest)
            # Export crops directly from this app's captured window for sharing:
            # the disk tree is unrelated and may show unrelated personal folder names.
            crop={"02-real-graphs":(.181,.205,.819,.795),"05-queue":(.191,.184,.989,.948)}.get(name)
            if crop is not None:
                l,t,r,b=crop
                box=(round(l*im.width),round(t*im.height),round(r*im.width),round(b*im.height))
                im.crop(box).save(out/(name+"-share.png"))
            return list(im.size)
        dims=snap("01-archive")
        # Only UI Automation descendants of the product window are inspected.
        ps="""$ProgressPreference="SilentlyContinue"; Add-Type -AssemblyName UIAutomationClient; Add-Type -AssemblyName UIAutomationTypes;
$root=[Windows.Automation.AutomationElement]::FromHandle([IntPtr]HWND);
$deadline=(Get-Date).AddSeconds(8); $mode='MODE';
do {
  $all=$root.FindAll([Windows.Automation.TreeScope]::Descendants,[Windows.Automation.Condition]::TrueCondition);
  foreach ($el in $all) {
    $n=$el.Current.Name;
    if (-not $n -or $el.Current.IsOffscreen) {continue}
    if ($mode -eq 'wait' -and $n.StartsWith('LABEL')) {Write-Output 'SEEN'; exit 0}
    if ($mode -eq 'invoke' -and $n -eq 'LABEL' -and $el.Current.IsEnabled) {
      $invoke=$null;
      if ($el.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern,[ref]$invoke)) {
        $invoke.Invoke();Write-Output 'INVOKED';exit 0
      }
    }
  }
  Start-Sleep -Milliseconds 150
} while((Get-Date) -lt $deadline)
Write-Output 'NOT_READY'"""
        def action(label,mode):
            import base64
            cmd=ps.replace("HWND",str(hwnd)).replace("MODE",mode).replace("LABEL",label.replace("'","''"))
            script=base64.b64encode(cmd.encode("utf-16-le")).decode("ascii")
            raw=subprocess.check_output(["powershell.exe","-NoProfile","-EncodedCommand",script],timeout=16,creationflags=subprocess.CREATE_NO_WINDOW)
            raw=raw.decode("ascii","ignore").strip().splitlines()
            if raw and raw[-1] in ("INVOKED","SEEN"):
                trace.append([label,"UIA "+raw[-1]]);time.sleep(.25);return
            raise RuntimeError("GUI control/state not ready: "+mode+" "+label)
        def click(label): action(label,"invoke")
        def wait_for(label): action(label,"wait")
        result={"gui_sha256":digest(args.gui),"engine_sha256":digest(args.engine),"archive_sha256":digest(args.archive),"window_pixels":dims,"images":["01-archive.png"]}
        for label,name,closing in [("查看实际计算图","02-real-graphs","关闭"),("关于 AdaptiveCompress","03-about","关闭")]:
            try:
                click(label);snap(name);result["images"].append(name+".png");click(closing)
            except Exception as e:
                result["interaction_error"]=str(e);snap("failure-product-window");break
        if "interaction_error" not in result:
            try:
                click("历史");snap("04-history-initial");result["images"].append("04-history-initial.png");click("关闭历史")
                click("返回文件")
                click("将 sensors.csv 加入清单")
                click("将 readme.txt 加入清单")
                snap("05-queue");result["images"].append("05-queue.png")
                click("设置");snap("06-settings");result["images"].append("06-settings.png")
                click("保存设置");wait_for("开始压缩")
                click("开始压缩")
                generated=sample/"archives"/"sensors.acp"
                for _ in range(100):
                    if generated.exists(): break
                    time.sleep(.1)
                if not generated.is_file():raise RuntimeError("GUI produced no archive")
                click("历史");wait_for("查看摘要");snap("07-history-completed");result["images"].append("07-history-completed.png")
                click("查看摘要");wait_for("继续整理");snap("08-summary");result["images"].append("08-summary.png");click("继续整理")
                click("查看归档");wait_for("校验完整")
                click("校验完整");wait_for("校验通过");snap("09-verified");result["images"].append("09-verified.png")
                click("解压全部");wait_for("已解压到")
                snap("10-extract-status");result["images"].append("10-extract-status.png")
                dest=generated.parent/"sensors-restore"
                for _ in range(80):
                    if (dest/"sensors.csv").is_file() and (dest/"readme.txt").is_file(): break
                    time.sleep(.1)
                for name in ("sensors.csv","readme.txt"):
                    if not (dest/name).is_file() or digest(sample/name)!=digest(dest/name):
                        raise RuntimeError("GUI restore mismatch: "+name)
                result["gui_task"]={"archive_bytes":generated.stat().st_size,"archive_sha256":digest(generated),
                    "input_sha256":{n:digest(sample/n) for n in ("sensors.csv","readme.txt")},"both_restored":True}
            except Exception as e: result["interaction_error"]=str(e);snap("failure-product-window")
        result["actions"]=trace
        (out/"window-smoke.json").write_text(json.dumps(result,ensure_ascii=False,indent=2),"utf8")
        print(json.dumps(result,ensure_ascii=True))
        if "interaction_error" in result:raise SystemExit(2)
    finally:
        if hwnd: user.PostMessageW(hwnd,0x10,0,0)
        try: proc.wait(timeout=4)
        except subprocess.TimeoutExpired: proc.terminate();proc.wait(timeout=3)
if __name__=="__main__":main()
