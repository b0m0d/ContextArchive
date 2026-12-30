"""Stage the cross-platform desktop's Windows x64 candidate with frozen V9 engine.
Native icon, clean PATH, UIA, isolated actual installer and shell integration.
Requires exact binary SHA-256 and existing 47/47 frozen CTest evidence.
"""
from __future__ import annotations
import argparse, json, os, re, shutil, subprocess, tempfile, zipfile
import ctypes
from pathlib import Path
from stage_release import ROOT, sha, emit, verified, include_runtime, notices, exercise, run
import make_app_icon as app_icon
import xml.etree.ElementTree as ET

def icon_check(exe, ico):
    # Verify the actual PE RT_GROUP_ICON / RT_ICON bytes against every ICO image.
    import struct
    import ctypes.wintypes as wt
    k=ctypes.windll.kernel32
    k.LoadLibraryExW.argtypes=[wt.LPCWSTR,ctypes.c_void_p,wt.DWORD];k.LoadLibraryExW.restype=ctypes.c_void_p
    k.FindResourceW.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p];k.FindResourceW.restype=ctypes.c_void_p
    k.LoadResource.argtypes=[ctypes.c_void_p,ctypes.c_void_p];k.LoadResource.restype=ctypes.c_void_p
    k.LockResource.argtypes=[ctypes.c_void_p];k.LockResource.restype=ctypes.c_void_p
    k.SizeofResource.argtypes=[ctypes.c_void_p,ctypes.c_void_p];k.SizeofResource.restype=wt.DWORD
    k.FreeLibrary.argtypes=[ctypes.c_void_p];k.FreeLibrary.restype=wt.BOOL
    enum_t=ctypes.WINFUNCTYPE(wt.BOOL,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_ssize_t)
    k.EnumResourceNamesW.argtypes=[ctypes.c_void_p,ctypes.c_void_p,enum_t,ctypes.c_ssize_t];k.EnumResourceNamesW.restype=wt.BOOL
    data=ico.read_bytes();reserved,kind,n=struct.unpack_from("<HHH",data)
    if reserved or kind!=1 or n!=7:raise RuntimeError("invalid canonical ICO")
    expected={}
    for j in range(n):
        w,h,c,res,planes,bpp,length,offset=struct.unpack_from("<BBBBHHII",data,6+j*16)
        expected[(w or 256,h or 256)]=data[offset:offset+length]
    if sorted(expected)!=[(s,s) for s in (16,24,32,48,64,128,256)]:raise RuntimeError("unexpected ICO inventory")
    lib=k.LoadLibraryExW(str(exe),None,2)
    if not lib:raise OSError("cannot load PE resources as data")
    groups=[]
    @enum_t
    def collect(_lib,_typ,name,_arg):
        value=int(name or 0)
        if value<65536:groups.append(value)
        return True
    def resource(name,typ):
        h=k.FindResourceW(lib,name,typ)
        if not h:raise RuntimeError(f"missing PE resource {typ}/{name}")
        g=k.LoadResource(lib,h); ptr=k.LockResource(g);size=k.SizeofResource(lib,h)
        if not ptr or not size:raise RuntimeError("invalid PE icon resource")
        return ctypes.string_at(ptr,size)
    try:
        if not k.EnumResourceNamesW(lib,14,collect,0) or not groups:raise RuntimeError("no embedded PE icon groups")
        matching=[]
        for grp in groups:
            b=resource(grp,14);reserved,typ,n=struct.unpack_from("<HHH",b)
            if reserved or typ!=1:raise RuntimeError("invalid PE icon group")
            observed={}
            for j in range(n):
                w,h,c,res,planes,bpp,length,rid=struct.unpack_from("<BBBBHHIH",b,6+j*14)
                image=resource(rid,3)
                if len(image)!=length:raise RuntimeError("PE icon length disagreement")
                observed[(w or 256,h or 256)]=image
            if observed==expected:matching.append(grp)
        if not matching or (exe.name=="ContextArchive.exe" and 1 not in matching):raise RuntimeError("embedded icon not identical to canonical source")
    finally:k.FreeLibrary(lib)
    return {"groups":groups,"matching_groups":matching,"source_icon_sha256":sha(ico),"source_sizes":sorted(expected),"exact_resource_match":True}


def check_engine(folder, work, version):
    exe=folder/"ContextArchive.exe"
    env={**os.environ,"PATH":str(Path(os.environ["WINDIR"])/"System32")+";"+os.environ["WINDIR"],"AC_NATIVE_SETTINGS_FILE":str(work/"headless-settings.json"),"AC_NATIVE_HISTORY_FILE":str(work/"headless-history.json")}
    env.pop("ACOMPRESS_BIN",None)
    r=run([exe,"--check-engine"],cwd=work,env=env,timeout=30)
    record=json.loads(r.stdout)
    if Path(record["path"]).resolve()!=(folder/"acompress.exe").resolve() or record["version"]!="acompress "+version:
        raise RuntimeError("desktop selected unexpected engine: "+str(record))
    failure=subprocess.run([str(exe),"--check-engine","--engine",str(work/"missing-acomp.exe")],cwd=work,env=env,capture_output=True,timeout=30)
    if failure.returncode==0:raise RuntimeError("explicit missing engine was silently replaced")
    return {"bundled_engine":True,"version":record["version"],"explicit_missing_rejected":True}


def make_installer(out, work, folder, zip_path, checks, name, version, ico):
    sdk=Path(os.environ["WINDIR"])/"Microsoft.NET"/"Framework64"/"v4.0.30319"/"csc.exe"
    setup=out/(name+"-Setup.exe")
    stamp=work/"ReleaseStamp.g.cs"
    stamp.write_text('using System.Reflection;\n[assembly:AssemblyFileVersion("'+version+'.0")]\n[assembly:AssemblyInformationalVersion("'+name+'")]\ninternal static class ReleaseStamp {internal const string Id="'+name+'";}\n',encoding="ascii")
    origin=ROOT/"desktop-native"/"tools"/"windows"
    run([sdk,"/nologo","/target:winexe","/platform:x64","/optimize+","/codepage:65001","/define:ACP_RUST_DESKTOP",
         "/r:System.Windows.Forms.dll","/r:System.Drawing.dll","/r:Microsoft.CSharp.dll","/r:System.IO.Compression.dll","/r:System.IO.Compression.FileSystem.dll",
         "/win32icon:"+str(ico),"/out:"+str(setup),"/resource:"+str(zip_path)+",app.zip",stamp,origin/"Setup.cs",origin/"WindowsIntegration.cs"],timeout=120)
    evidence=out/"evidence";evidence.mkdir(exist_ok=True);installed=work/"installed"
    run([setup,"--wizard-smoke",installed,evidence],timeout=110)
    for shot in ("setup-start.png","setup-done.png"):
        if not (evidence/shot).read_bytes().startswith(b"\x89PNG"):raise RuntimeError("missing wizard capture")
    for rel,digest in checks.items():verified(installed/rel,digest)
    installed_engine=check_engine(installed,work,version)
    if subprocess.run([str(setup),"--extract",str(installed)],capture_output=True).returncode==0:raise RuntimeError("installer overwrote an existing directory")
    # Use an isolated simulated user Desktop, Programs folder and exclusive QA registry branch.
    # The genuine current user's shell configuration remains untouched.
    qa=work/("acp-qa-"+os.urandom(8).hex());qa.mkdir()
    target=qa/"installed";run([setup,"--extract",target],timeout=90)
    run([setup,"--integration-smoke",target,qa],timeout=90)
    if not (qa/"shell-qa.txt").is_file():raise RuntimeError("shell integration receipt absent")
    if not (target/"user-notes.txt").is_file():raise RuntimeError("user file not preserved")
    shutil.copy2(qa/"shell-qa.txt",evidence/"shell-qa.txt")
    # Separate exact-uninstall test for plain wizard install, with a user archive.
    preserve=installed/"user-notes.txt";preserve.write_text("retain unrelated user file",encoding="ascii")
    archive=installed/"user-data.acp";archive.write_bytes(b"keep archive")
    linked=installed.resolve();assert linked.is_relative_to(work.resolve()) and work.resolve().is_relative_to(ROOT/"release")
    run([setup,"--remove-exact-release",installed],timeout=90)
    if not preserve.is_file() or not archive.is_file() or any((installed/rel).is_file() for rel in checks):raise RuntimeError("uninstall preservation failed")
    return setup,icon_check(setup,ico),installed_engine


def main():
    ap=argparse.ArgumentParser()
    for name in ("engine","gui","sdk"):ap.add_argument("--"+name,required=True,type=Path)
    for name in ("engine-sha","gui-sha"):ap.add_argument("--"+name,required=True)
    ap.add_argument("--with-installer",action="store_true")
    ap.add_argument("--ctest-log",required=True,type=Path)
    ap.add_argument("--ctest-sha",required=True)
    ap.add_argument("--rust-test-log",required=True,type=Path)
    ap.add_argument("--rust-build-log",required=True,type=Path)
    ap.add_argument("--queue-qa-report",required=True,type=Path,help="Independent real V9 virtual-queue UI acceptance for these same binary hashes")
    ap.add_argument("--single-instance-qa-report",required=True,type=Path,help="Real concurrent-process, restore, archive forward, and busy/restart acceptance for this exact GUI and engine")
    a=ap.parse_args();
    if not a.with_installer: ap.error("RC1 requires verified setup wizard")
    cli=a.engine.resolve(strict=True);gui=a.gui.resolve(strict=True)
    if not cli.is_relative_to(ROOT) or not gui.is_relative_to(ROOT):
        raise ValueError("must select explicit local build artifacts from this repository")
    verified(cli,a.engine_sha);verified(gui,a.gui_sha)
    ctest=a.ctest_log.resolve(strict=True)
    if not ctest.is_relative_to(ROOT/"build"):raise ValueError("CTests must be from this checkout")
    verified(ctest,a.ctest_sha)
    # Handle Windows PowerShell redirection that may have emitted UTF-16.
    raw=ctest.read_bytes();log=raw.decode("utf-16" if raw[:2] in (b"\xff\xfe",b"\xfe\xff") else "utf8",errors="replace")
    totals=re.findall(r"100% tests passed(?:, 0 tests failed)? out of (\d+)",log)
    if not totals or int(totals[-1])!=47:raise ValueError("incomplete or unsuccessful full CTest receipt")
    passed=re.findall(r"^\s*(\d+)/47\s+Test\s+#\d+:.+?\bPassed\s+",log,re.MULTILINE)
    if len(passed)!=47 or sorted(map(int,passed))!=list(range(1,48)):raise ValueError("missing CTest Passed rows")
    rust_test=a.rust_test_log.resolve(strict=True);rust_build=a.rust_build_log.resolve(strict=True)
    if not rust_test.is_relative_to(ROOT/"build") or not rust_build.is_relative_to(ROOT/"build"):raise ValueError("Rust receipts must be from this checkout")
    def readlog(p):
        data=p.read_bytes();return data.decode("utf-16" if data[:2] in (b"\xff\xfe",b"\xfe\xff") else "utf8",errors="replace")
    passed_rust=re.findall(r"test result: ok\. (\d+) passed; 0 failed; 0 ignored",readlog(rust_test))
    if not passed_rust or int(passed_rust[-1])<42 or "queue_tree::tests::nested_queue_real_v9_roundtrip" not in readlog(rust_test) or "release_tests::packaged_engine_roundtrip" not in readlog(rust_test) or "single_instance::tests::second_start_is_forwarded_and_lock_releases" not in readlog(rust_test) or "single_instance::tests::stale_generation_cannot_open_archive" not in readlog(rust_test):raise RuntimeError("missing complete Context Archive queue+engine Rust test receipt")
    if not re.search(r"Finished `release` profile",readlog(rust_build)):raise RuntimeError("missing successful release build receipt")
    single_path=a.single_instance_qa_report.resolve(strict=True)
    if not single_path.is_relative_to(ROOT/"build"):
        raise ValueError("Single-instance UI receipt must be from this checkout isolated build fixtures")
    single_qa=json.loads(single_path.read_text("utf-8-sig"))
    if single_qa.get("error") or single_qa.get("pass") is not True or single_qa.get("gui_sha256")!=a.gui_sha.lower() or single_qa.get("engine_sha256")!=a.engine_sha.lower():
        raise RuntimeError("Single-instance actual UI receipt failed or binary hash mismatch")
    schecks=single_qa.get("checks",{})
    if schecks.get("concurrent_launches")!=8 or schecks.get("max_simultaneous_windows")!=1:
        raise RuntimeError("Eight concurrent starts must produce at most one window")
    for scheck in ("minimized_restored_same_window","headless_bypass","shell_archive_forwarded","restart_after_close","restart_after_crash","busy_activation_refused_without_interrupting_real_job","idle_activation_after_busy"):
        if schecks.get(scheck) is not True:
            raise RuntimeError("Missing single-instance actual acceptance: "+scheck)
    if not re.fullmatch(r"[0-9a-fA-F]{64}",schecks.get("busy_archive_sha256","")) or not isinstance(schecks.get("foreground_after_restore"),bool):
        raise RuntimeError("Missing busy actual archive integrity or foreground observation")
    queue_path=a.queue_qa_report.resolve(strict=True)
    if not queue_path.is_relative_to(ROOT/"build"):
        raise ValueError("Queue UI receipt must be from this checkout's isolated build fixtures")
    queue_qa=json.loads(queue_path.read_text("utf-8-sig"))
    if queue_qa.get("error") or queue_qa.get("gui_sha256")!=a.gui_sha.lower() or queue_qa.get("engine_sha256")!=a.engine_sha.lower():
        raise RuntimeError("Queue UI gate failed or is not bound to these binary hashes")
    qchecks=queue_qa.get("checks",{})
    if qchecks.get("window_title_exact") is not True and queue_qa.get("window_title_exact") is not True:
        raise RuntimeError("new release native title not verified exactly Context Archive")
    if qchecks.get("english_native_title_exact") is not True or qchecks.get("chinese_native_title_exact") is not True or qchecks.get("chinese_title_screenshot") != "04-zh-title-full-window.png":
        raise RuntimeError("exact English brand title must be verified under both locales with Chinese visual evidence")
    for check in ("obsolete_queue_import_buttons_absent", "duplicate_and_reserved_folder_names_rejected", "sources_unchanged", "empty_directory_restored", "sources_unchanged_after_actual_archive_job", "temporary_queue_staging_cleaned", "verify_and_extract_by_GUI", "self_overwrite_rejected_before_any_member_written", "settings_save_failure_truthfully_reported"):
        if qchecks.get(check) is not True: raise RuntimeError("missing real queue UI acceptance check: "+check)
    expected_members={"root-note.txt","bundle/inject.txt","bundle/notes/nested.txt","bundle/alpha/seed.txt","bundle/alpha/augmentation.txt"}
    if set(qchecks.get("exact_v9_members",[]))!=expected_members or set(qchecks.get("every_member_sha256",{}))!=expected_members or "bundle/empty" not in qchecks.get("directory_members",[]):
        raise RuntimeError("real queue UI did not confirm exact nested V9 membership and restore")
    if sum(action[1]=="PHYSICAL_DOUBLE_CLICK" for action in queue_qa.get("actions",[]) if len(action)>=2)<3:
        raise RuntimeError("missing physical double-click navigation acceptance")
    if not all(re.fullmatch(r"[0-9a-fA-F]{64}",x) for x in qchecks["every_member_sha256"].values()):
        raise RuntimeError("queue restore SHA-256 receipt is incomplete")
    queue_shots=("01-navigated-queue.png","02-root-queue.png","04-zh-title-full-window.png") + (("03-full-window-svg.png",) if qchecks.get("local_full_window_evidence") is True else ())
    for shot in queue_shots:
        if not (queue_path.parent/shot).read_bytes().startswith(b"\x89PNG"):
            raise RuntimeError("missing queue screenshot: "+shot)
    icon_assets=app_icon.output_files()
    app_icon.verify_formats(icon_assets)
    if any(path.read_bytes()!=data for path,data in icon_assets.items()):
        raise RuntimeError("native resources are not generated from the selected SVG master")
    icon_design={"master": "ContextArchive.svg", "svg_sha256":sha(app_icon.MASTER),
                 "original_raster_sha256":sha(app_icon.ORIGINAL),
                 "silhouette_iou":app_icon.reference_overlap(ET.fromstring(app_icon.MASTER.read_bytes()),app_icon.original()),
                 "real_paths": 3,"background": "transparent","embedded_raster":False}
    version=(ROOT/"VERSION").read_text("ascii").strip()
    name=f"ContextArchive-{version}-Windows-x64-V9-desktop-candidate-{a.engine_sha[:10].lower()}-{a.gui_sha[:10].lower()}"
    release=(ROOT/"release").resolve(strict=True);dst=release/name
    if dst.exists():raise FileExistsError(dst)
    with tempfile.TemporaryDirectory(prefix=".v9rc-",dir=release) as temp:
        work=Path(temp).resolve();out=work/name;out.mkdir();folder=out/"portable";folder.mkdir()
        shutil.copy2(cli,folder/"acompress.exe");shutil.copy2(gui,folder/"ContextArchive.exe")
        verified(folder/"acompress.exe",a.engine_sha);verified(folder/"ContextArchive.exe",a.gui_sha)
        ico=ROOT/"desktop-native"/"assets"/"icon"/"AdaptiveCompress.ico"
        ico_evidence=icon_check(folder/"ContextArchive.exe",ico)
        shutil.copy2(ico,folder/"ContextArchive.ico")
        shutil.copy2(app_icon.MASTER,folder/"ContextArchive.svg")
        imports=include_runtime(folder,a.sdk.resolve(strict=True))
        rust_notices=notices(folder,a.sdk.resolve(strict=True))
        shutil.copy2(ROOT/"desktop-native"/"tools"/"windows"/"PORTABLE-README.txt",folder/"README.txt")
        emit(folder/"MANIFEST.json",{"name":name,"version":version,"scope":"local candidate","files":{p.relative_to(folder).as_posix():sha(p) for p in sorted(folder.rglob("*")) if p.is_file()}})
        checks={p.relative_to(folder).as_posix():sha(p) for p in sorted(folder.rglob("*")) if p.is_file()}
        zip_path=out/(name+".zip")
        with zipfile.ZipFile(zip_path,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6,strict_timestamps=False) as z:
            for rel in checks:z.write(folder/rel,rel)
        extracted=work/"unpacked";extracted.mkdir()
        with zipfile.ZipFile(zip_path) as z:z.extractall(extracted)
        for rel,digest in checks.items():verified(extracted/rel,digest)
        scratch=work/"exercise";scratch.mkdir()
        cli_receipt=exercise(extracted,scratch,version)
        gui_engine=check_engine(extracted,scratch,version)
        # Validate all three modes through the copy extracted from the ZIP.
        env={**os.environ,"PATH":str(Path(os.environ["WINDIR"])/"System32")+";"+os.environ["WINDIR"]}
        source=scratch/"samples"
        original={f.name:sha(f) for f in source.iterdir()}
        modes={}
        common=["--routes","unified","--mature-backend","--archive-budget","auto","--threads","auto"]
        for mode in ("fast","balanced","extreme"):
            archive=scratch/(mode+".acp");dest=scratch/(mode+"-restored")
            def call(*args):
                return subprocess.run([str(extracted/"acompress.exe"),*map(str,args)],cwd=scratch,env=env,check=True,capture_output=True,timeout=180)
            call("compress",source,"-o",archive,"--mode",mode,*common)
            call("test",archive);call("decompress",archive,"-o",dest,"--threads","auto")
            rebuilt={f.name:sha(f) for f in dest.rglob("*") if f.is_file()}
            if original!=rebuilt:raise RuntimeError("mode roundtrip failed "+mode)
            info=json.loads(call("info",archive,"--json").stdout)
            if info["version"]!=9 or info["files"]!=len(original):raise RuntimeError("not a V9 archive: "+mode)
            modes[mode]={"archive_bytes":archive.stat().st_size,"archive_sha256":sha(archive),"archive_version":info["version"],"all_restored":True}
        # Validate optional tolerance and explicit Store through the same V9 writer.
        for label,extra in (("tolerant",["--decode-tolerance-bp","100"]),("explicit_store",["-m","store"])):
            archive=scratch/(label+".acp");dest=scratch/(label+"-restored")
            call("compress",source,"-o",archive,*extra)
            info=json.loads(call("info",archive,"--json").stdout)
            assert info["version"]==9,info
            call("test",archive);call("decompress",archive,"-o",dest)
            assert {f.name:sha(f) for f in dest.rglob("*") if f.is_file()}==original
            modes[label]={"archive_bytes":archive.stat().st_size,"archive_sha256":sha(archive),"archive_version":info["version"],"all_restored":True}
        evidence=out/"evidence";evidence.mkdir()
        shutil.copy2(rust_test,evidence/"rust-tests.log")
        shutil.copy2(rust_build,evidence/"rust-release-build.log")
        shutil.copy2(single_path,evidence/"single-instance-acceptance.json")
        shutil.copy2(queue_path,evidence/"context-archive-queue-ui-acceptance.json")
        for shot in queue_shots: shutil.copy2(queue_path.parent/shot,evidence/shot)
        ui_tmp=work/"gui-smoke"
        r=subprocess.run([os.sys.executable,str(Path(__file__).with_name("windows_desktop_smoke.py")),
            "--gui",str(extracted/"ContextArchive.exe"),"--engine",str(extracted/"acompress.exe"),"--out",str(ui_tmp)],
            cwd=work,check=False,capture_output=True,timeout=180)
        ui_receipt=json.loads((ui_tmp/"v9-rc1-ui-smoke.json").read_text("utf8"))
        if r.returncode or ui_receipt.get("window_title_exact") is not True or ui_receipt.get("window_title")!="Context Archive" or not ui_receipt.get("gui_task",{}).get("both_restored") or not ui_receipt.get("settings_roundtrip") or ui_receipt.get("archive_version")!=9 or not ui_receipt.get("strict_default") or not ui_receipt.get("bundled_engine_default") or not ui_receipt.get("open_with_command_verified"):
            # Do not leak synthetic archives or the user's tree. Preserve only
            # the UIA failure receipt and safe crops in a new desktop build folder.
            faildir=Path(__file__).resolve().parents[1]/"target"/("v9-rc1-ui-failure-"+a.gui_sha[:10].lower()+"-"+os.urandom(3).hex())
            faildir.mkdir()
            emit(faildir/"v9-rc1-ui-smoke.json",ui_receipt)
            for image in ui_receipt.get("images",[]):
                if Path(image).name==image and (ui_tmp/image).is_file():shutil.copy2(ui_tmp/image,faildir/image)
            raise RuntimeError("UIA smoke failed: "+str(ui_receipt.get("interaction_error"))+"; "+str(faildir)+"; "+r.stderr.decode("utf8","replace")[-1200:])
        if ui_receipt["gui_sha256"]!=a.gui_sha.lower() or ui_receipt["engine_sha256"]!=a.engine_sha.lower():
            raise RuntimeError("UIA executable hash mismatch")
        emit(evidence/"v9-rc1-ui-smoke.json",ui_receipt)
        for image in ui_receipt["images"]:
            if Path(image).name!=image:raise ValueError("invalid evidence filename")
            shutil.copy2(ui_tmp/image,evidence/image)
        setup=None;installer_error=None
        if a.with_installer:
            try:
                short_name="ContextArchive-V9-"+a.engine_sha[:8].lower()+"-"+a.gui_sha[:8].lower()
                ins=work/"ins";ins.mkdir();insout=ins/"out";insout.mkdir()
                built,setup_icon,installed_engine=make_installer(insout,ins,folder,zip_path,checks,short_name,version,ico)
                setup=out/built.name;shutil.copy2(built,setup)
                for shot in ("setup-start.png","setup-done.png","shell-qa.txt"):shutil.copy2(insout/"evidence"/shot,evidence/shot)
            except Exception as ex:
                installer_error=str(ex)
                raise RuntimeError("V9 installer verification failed: "+installer_error) from ex
        verified(cli,a.engine_sha);verified(gui,a.gui_sha)
        verified(ctest,a.ctest_sha)
        manifest={"desktop_rust_receipt":{"tests_passed":int(passed_rust[-1]),"tests_failed":0,"tests_ignored":0,"test_log_sha256":sha(rust_test),"build_log_sha256":sha(rust_build)},"engine_ctest_receipt":{"tests_passed":int(totals[-1]),"tests_failed":0,"log_sha256":a.ctest_sha.lower()},"name":name,"version":version,"scope":"V9 RC1 frozen engine / improved Windows desktop candidate, local unsigned release","cli_sha256":a.engine_sha.lower(),"gui_sha256":a.gui_sha.lower(),"zip_sha256":sha(zip_path),"installer_sha256":sha(setup) if setup else None,"installer_error":installer_error,"installer_filename":setup.name,"icons":{"desktop":ico_evidence,"setup":setup_icon,"design":icon_design},"engine_discovery":{"portable":gui_engine,"installed":installed_engine},"installer_qa":{"windows_integration_isolated":True,"desktop_shortcut":True,"start_menu":True,"open_with_non_default":True,"installed_apps_registration":True,"wizard_success":True,"installed_hashes_match":True,"existing_path_refused":True,"exact_uninstall_preserved_user_file":True,"isolated_test_only":True},"imports":imports,"rust_notices":rust_notices,"files":checks,"cli_smoke":cli_receipt,"three_profiles_clean_PATH":modes,"gui_smoke":ui_receipt,"queue_ui_acceptance":{"report_sha256":sha(queue_path),"report":queue_qa,"screenshots":{shot:sha(queue_path.parent/shot) for shot in queue_shots}}}
        manifest["single_instance_acceptance"]={"report_sha256":sha(single_path),"report":single_qa}
        emit(out/"candidate-manifest.json",manifest)
        lines=[sha(zip_path)+"  "+zip_path.name]
        if setup:lines.append(sha(setup)+"  "+setup.name)
        lines.append(sha(out/"candidate-manifest.json")+"  candidate-manifest.json")
        (out/"SHA256SUMS.txt").write_text("\n".join(lines)+"\n","ascii")
        out.rename(dst)
    print(json.dumps({"output":str(dst),"manifest":manifest},ensure_ascii=False))

if __name__=="__main__":main()
