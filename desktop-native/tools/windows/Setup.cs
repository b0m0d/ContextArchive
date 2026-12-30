using System;
using System.IO;
using System.Security.Cryptography;
using System.Collections.Generic;
using System.Drawing.Imaging;
using System.IO.Compression;
using System.Reflection;
using System.Threading.Tasks;
using System.Text;
using System.Drawing;
using System.Windows.Forms;
[assembly:AssemblyTitle("Context Archive Setup")]
[assembly:AssemblyProduct("Context Archive")]
[assembly:AssemblyVersion("1.0.0.0")]
sealed class InstallWindow : Form {
#if ACP_RUST_DESKTOP
    const string RuntimeNote="Rust + Slint 原生桌面，不需要 WebView2。";
#else
    const string RuntimeNote="需要 Edge WebView2 运行时。";
#endif
    static readonly string NameExe="ContextArchive.exe";
    readonly Label title=new Label(),body=new Label(),foot=new Label();
    readonly TextBox path=new TextBox();readonly Button browse=new Button(),next=new Button(),cancel=new Button();
    readonly CheckBox shortcut=new CheckBox(),startMenu=new CheckBox(),openWith=new CheckBox(),launch=new CheckBox();
    readonly ProgressBar progress=new ProgressBar();
    bool installing,installed; string dest; bool qaWizard;
    static bool EmptyTarget(string target){return !Directory.Exists(target)&&!File.Exists(target);}
    internal static void Extract(string target,Action<int> report){
        if(!Path.IsPathRooted(target))throw new IOException("安装路径必须使用绝对路径。");
        target=Path.GetFullPath(target).TrimEnd(Path.DirectorySeparatorChar);
        if(!EmptyTarget(target))throw new IOException("目标目录已存在。为保留旧版本，请选一个新的文件夹。");
        string parent=Path.GetDirectoryName(target);
        if(string.IsNullOrEmpty(parent))throw new IOException("请选择子文件夹。");
        if(!NoLinkPath(parent))throw new IOException("Installation parent contains a reparse point.");
        Directory.CreateDirectory(parent);string stage=Path.Combine(parent,".ac-stage-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(stage);
        string prefix=stage+Path.DirectorySeparatorChar;
        var filesMade=new List<string>();var dirsMade=new HashSet<string>(StringComparer.OrdinalIgnoreCase);dirsMade.Add(stage);
        try{
        using(Stream data=Assembly.GetExecutingAssembly().GetManifestResourceStream("app.zip"))
        using(ZipArchive zip=new ZipArchive(data)){
            int count=0;foreach(var entry in zip.Entries){string file=Path.GetFullPath(Path.Combine(stage,entry.FullName.Replace('/',Path.DirectorySeparatorChar)));
                if(!file.StartsWith(prefix,StringComparison.OrdinalIgnoreCase))throw new InvalidDataException("安装包内的路径无效。");
                if(!String.IsNullOrEmpty(entry.Name)){
                    string parentDir=Path.GetDirectoryName(file);
                    if(!NoLinkPath(parentDir))throw new IOException("暂存路径包含链接，安装已停止。");
                    for(string d=parentDir;d.StartsWith(prefix,StringComparison.OrdinalIgnoreCase)&&!Directory.Exists(d);d=Path.GetDirectoryName(d))dirsMade.Add(d);
                    Directory.CreateDirectory(parentDir);
                    using(var input=entry.Open())using(var output=new FileStream(file,FileMode.CreateNew,FileAccess.Write)){filesMade.Add(file);input.CopyTo(output);}}
                if(++count%64==0&&report!=null)report(count*95/zip.Entries.Count);
            }}
        if(!File.Exists(Path.Combine(stage,NameExe)) || !File.Exists(Path.Combine(stage,"MANIFEST.json")))throw new InvalidDataException("安装包缺少工作台文件。");
        Directory.Move(stage,target);if(report!=null)report(100);
        }catch{
            // Only undo files created by this attempt. Never recurse through a directory supplied by a user.
            foreach(string f in filesMade){try{if(f.StartsWith(prefix,StringComparison.OrdinalIgnoreCase)&&NoLinkPath(f)&&File.Exists(f))File.Delete(f);}catch{}}
            var ordered=new List<string>(dirsMade);ordered.Sort((a,b)=>b.Length.CompareTo(a.Length));
            foreach(string d in ordered){try{if((d==stage||d.StartsWith(prefix,StringComparison.OrdinalIgnoreCase))&&NoLinkPath(d)&&Directory.Exists(d)&&Directory.GetFileSystemEntries(d).Length==0)Directory.Delete(d,false);}catch{}}
            throw;
        }
    }
    static bool SameContent(ZipArchiveEntry entry,Stream local) {
        if(local.Length!=entry.Length)return false;
        using(var ha=SHA256.Create())using(var hb=SHA256.Create())using(var z=entry.Open())
            return Convert.ToBase64String(ha.ComputeHash(z))==Convert.ToBase64String(hb.ComputeHash(local));
    }
    static FileStream HoldBeforeRemove(string path){
        try{return new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Delete);}
        catch(IOException){throw new IOException("本版本正在使用，或文件暂不可访问。请关闭工作台和诊断工具后重试；未开始删除程序文件。");}
    }
    static bool NoLinkPath(string path){
        for(string cur=Path.GetFullPath(path);!String.IsNullOrEmpty(cur);){
            if((Directory.Exists(cur)||File.Exists(cur))&&(File.GetAttributes(cur)&FileAttributes.ReparsePoint)!=0)return false;
            string parent=Path.GetDirectoryName(cur);if(parent==cur)break;cur=parent;
        }return true;
    }
    // Use the embedded release's manifest and ZIP file list, NEVER a list supplied by a writable installation.
    // Non-recursive deletion only. Unknown/changed files, .acp, user workspace and any reparse points are kept.
    internal static int RemoveExactRelease(string target){return RemoveExactReleaseForDesktop(target,null);}
    internal static int RemoveExactReleaseForDesktop(string target,string qaDesktopOverride){
        if(!Path.IsPathRooted(target))throw new IOException("请使用完整安装目录。");
        target=Path.GetFullPath(target).TrimEnd(Path.DirectorySeparatorChar);
        if(!Directory.Exists(target)||Path.GetPathRoot(target).TrimEnd(Path.DirectorySeparatorChar)==target||!NoLinkPath(target))throw new IOException("不是可卸载的独立安装目录。");
        string prefix=target+Path.DirectorySeparatorChar;int deleted=0;var dirs=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var reserved=new List<KeyValuePair<string,FileStream>>();
        using(Stream data=Assembly.GetExecutingAssembly().GetManifestResourceStream("app.zip"))
        using(ZipArchive zip=new ZipArchive(data)){
            string manifest=Path.Combine(target,"MANIFEST.json");var id=zip.GetEntry("MANIFEST.json");
            if(id==null||!NoLinkPath(manifest)||!File.Exists(manifest))throw new IOException("目录不是此发行版的安装。未执行卸载。");
            if((File.GetAttributes(manifest)&FileAttributes.ReadOnly)!=0)throw new IOException("安装清单标记为只读，未执行卸载。");
            using(var lease=HoldBeforeRemove(manifest)){
                if(!SameContent(id,lease))throw new IOException("安装清单与本安装包不一致，未执行卸载。请选用对应版本的安装包。");
                try{
                    // Reserve every eligible program file before removing the first one.
                    foreach(var entry in zip.Entries){
                        if(String.IsNullOrEmpty(entry.Name)||entry.FullName=="MANIFEST.json")continue;
                        string file=Path.GetFullPath(Path.Combine(target,entry.FullName.Replace('/',Path.DirectorySeparatorChar)));
                        if(!file.StartsWith(prefix,StringComparison.OrdinalIgnoreCase)||file.EndsWith(".acp",StringComparison.OrdinalIgnoreCase)||!NoLinkPath(file))continue;
                        if(File.Exists(file)&&(File.GetAttributes(file)&FileAttributes.ReadOnly)==0){
                            FileStream f=HoldBeforeRemove(file);try{
                                if(SameContent(entry,f)){reserved.Add(new KeyValuePair<string,FileStream>(file,f));f=null;}
                            }finally{if(f!=null)f.Dispose();}
                        }
                        for(string cur=Path.GetDirectoryName(file);cur.StartsWith(prefix,StringComparison.OrdinalIgnoreCase);cur=Path.GetDirectoryName(cur))dirs.Add(cur);
                    }
                    foreach(var pair in reserved){File.Delete(pair.Key);deleted++;}
                    File.Delete(manifest);deleted++;
                }finally{foreach(var pair in reserved)pair.Value.Dispose();}
            }
        }
        WindowsIntegration.Remove(target,qaDesktopOverride);
        var sorted=new List<string>(dirs);sorted.Sort((a,b)=>b.Length.CompareTo(a.Length));
        foreach(string dir in sorted)if(Directory.Exists(dir)&&NoLinkPath(dir)&&Directory.GetFileSystemEntries(dir).Length==0)Directory.Delete(dir,false);
        if(Directory.Exists(target)&&NoLinkPath(target)&&Directory.GetFileSystemEntries(target).Length==0)Directory.Delete(target,false);
        return deleted;
    }
    void SaveVisibleWizard(string filename){
        using(var bmp=new Bitmap(Width,Height)){
            DrawToBitmap(bmp,new Rectangle(0,0,Width,Height));
            using(var output=new FileStream(filename,FileMode.CreateNew,FileAccess.Write))bmp.Save(output,ImageFormat.Png);}
    }
    InstallWindow(){
        AutoScaleMode=AutoScaleMode.Dpi;Text="Context Archive 安装向导";ClientSize=new Size(550,426);FormBorderStyle=FormBorderStyle.FixedDialog;
        StartPosition=FormStartPosition.CenterScreen;MaximizeBox=false;MinimizeBox=true;BackColor=Color.White;
        Font=new Font("Microsoft YaHei UI",9);Icon=Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        title.SetBounds(30,23,490,40);title.Font=new Font(Font.FontFamily,16,FontStyle.Bold);title.Text="安装压缩工作台";
        body.SetBounds(32,73,490,50);body.Text="Windows x64 · "+ReleaseStamp.Id+" · 本机运行\n独立安装，不更改旧版本或已有归档。"+RuntimeNote+"";
        path.SetBounds(32,139,395,32);path.Text=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Programs","Context Archive",ReleaseStamp.Id);
        browse.SetBounds(435,136,80,29);browse.Text="浏览…";browse.Click+=(s,e)=>{using(var d=new FolderBrowserDialog()){d.Description="选择父目录，将新建此版本独立的工作台目录";if(d.ShowDialog(this)==DialogResult.OK)path.Text=Path.Combine(d.SelectedPath,"Context Archive",ReleaseStamp.Id);}};
        shortcut.SetBounds(32,188,240,28);shortcut.Text="创建桌面快捷方式";shortcut.Checked=true;
        startMenu.SetBounds(32,220,480,28);startMenu.Text="\u6dfb\u52a0\u5230\u5f00\u59cb\u83dc\u5355";startMenu.Checked=true;
        openWith.SetBounds(32,252,480,28);openWith.Text="\u5c06 .acp \u52a0\u5165\u201c\u6253\u5f00\u65b9\u5f0f\u201d\uff08\u4e0d\u6539\u9ed8\u8ba4\u7a0b\u5e8f\uff09";openWith.Checked=false;
        launch.SetBounds(32,284,480,28);launch.Text="完成后打开工作台";launch.Checked=true;
        foot.SetBounds(32,327,480,38);foot.ForeColor=Color.DimGray;foot.Text="无需管理员权限；不安装开机启动项。";
        next.SetBounds(418,386,96,30);next.Text="安装";next.BackColor=Color.FromArgb(30,30,30);next.ForeColor=Color.White;next.FlatStyle=FlatStyle.Flat;
        cancel.SetBounds(324,386,85,30);cancel.Text="取消";cancel.Click+=(s,e)=>Close();
        progress.SetBounds(32,166,482,16);progress.Visible=false;Controls.AddRange(new Control[]{title,body,path,browse,shortcut,startMenu,openWith,launch,foot,next,cancel,progress});
        var remove=new Button(){Text="卸载已有版本…",FlatStyle=FlatStyle.Flat,BackColor=Color.White,ForeColor=Color.FromArgb(45,45,45)};
        remove.FlatAppearance.BorderSize=0;remove.SetBounds(27,385,143,30);Controls.Add(remove);
        remove.Click+=async delegate{
            using(var select=new FolderBrowserDialog()){
                select.Description="选择与此安装包完全对应的工作台安装目录";if(select.ShowDialog(this)!=DialogResult.OK)return;
                string where=select.SelectedPath;if(MessageBox.Show(this,"只删除本版本可核对、且内容未改动的程序文件。会同时移除未改动且指向本安装的版本快捷方式。其他文件、改过的链接及工作区保留。\n\n"+where,"卸载工作台",MessageBoxButtons.YesNo,MessageBoxIcon.Question)!=DialogResult.Yes)return;
                installing=true;remove.Enabled=next.Enabled=cancel.Enabled=false;
                try{int n=await Task.Run(()=>RemoveExactRelease(where));MessageBox.Show(this,"已删除 "+n+" 个本版本程序文件。工作区与用户文件未动。","卸载完成");}
                catch(Exception err){MessageBox.Show(this,err.Message,"卸载没有完成",MessageBoxButtons.OK,MessageBoxIcon.Warning);}
                finally{installing=false;remove.Enabled=next.Enabled=cancel.Enabled=true;}
            }
        };
        AcceptButton=next;CancelButton=cancel;
        FormClosing+=(s,e)=>{if(installing)e.Cancel=true;};
        next.Click+=async delegate{
            if(installed){if(launch.Checked)System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Path.Combine(dest,NameExe)){WorkingDirectory=dest,UseShellExecute=true});Close();return;}
            dest=path.Text.Trim();if(!EmptyTarget(dest)){MessageBox.Show(this,"为保留现有文件，请使用尚不存在的目标目录。");return;}
            installing=true;remove.Enabled=next.Enabled=cancel.Enabled=browse.Enabled=path.Enabled=shortcut.Enabled=startMenu.Enabled=openWith.Enabled=false;progress.Visible=true;
            try{
                await Task.Run(()=>Extract(dest,n=>BeginInvoke(new Action(()=>progress.Value=n))));
                string note="";
                if(!qaWizard){
                    try { note=WindowsIntegration.Create(dest, shortcut.Checked,startMenu.Checked,openWith.Checked,null); }
                    catch(Exception ex) { note="Installed; Windows integration incomplete: "+ex.Message; }
                }
                installed=true;title.Text="安装完成";body.Text="工作台已安装到：\n"+dest;
                path.Visible=browse.Visible=shortcut.Visible=startMenu.Visible=openWith.Visible=progress.Visible=false;next.Text="完成";cancel.Visible=false;foot.Text=note==""?"程序与工作区独立保存。":note;
            } catch(Exception err){MessageBox.Show(this,err.Message,"安装未完成",MessageBoxButtons.OK,MessageBoxIcon.Warning);path.Enabled=browse.Enabled=shortcut.Enabled=startMenu.Enabled=openWith.Enabled=cancel.Enabled=true;progress.Visible=false;}
            finally{installing=false;next.Enabled=true;remove.Visible=!installed;remove.Enabled=true;}
        };
    }
    [STAThread] static int Main(string[] args){
        if(args.Length==2&&args[0]=="--extract"){try{Extract(args[1],null);return 0;}catch{return 1;}}
        if(args.Length==2&&args[0]=="--remove-exact-release"){try{RemoveExactRelease(args[1]);return 0;}catch{return 1;}}
        if(args.Length==3 && args[0]=="--integration-smoke"){
            try { WindowsIntegration.Smoke(args[1],args[2]); return 0; } catch(Exception ex) { Console.Error.WriteLine(ex); return 1; }
        }
        if(args.Length==1&&args[0]=="--uninstall-here"){
            try {
                string original=Application.ExecutablePath;
                string target=Path.GetDirectoryName(original);
                if(!String.Equals(Path.GetFileName(original),WindowsIntegration.UninstallerName,StringComparison.OrdinalIgnoreCase))return 1;
                string helper=Path.Combine(Path.GetTempPath(),"ContextArchive-Uninstall-"+Guid.NewGuid().ToString("N")+".exe");
                File.Copy(original,helper,false);
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(helper,"--uninstall-target \""+target+"\""){UseShellExecute=true});
                return 0;
            } catch { return 1; }
        }
        if(args.Length==2&&args[0]=="--uninstall-target"){
            if(MessageBox.Show("Remove this version of Context Archive? Archives, settings and user files are preserved.","Context Archive",MessageBoxButtons.YesNo,MessageBoxIcon.Question)!=DialogResult.Yes)return 0;
            try { RemoveExactRelease(args[1]); MessageBox.Show("Uninstall completed. Modified and unrelated files were preserved.");return 0; }
            catch(Exception ex) { MessageBox.Show(ex.Message,"Uninstall incomplete",MessageBoxButtons.OK,MessageBoxIcon.Warning);return 1; }
        }
        Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);
        if(args.Length==3&&args[0]=="--wizard-smoke"){
            string target=Path.GetFullPath(args[1]),evidence=Path.GetFullPath(args[2]);if(!EmptyTarget(target)||!Directory.Exists(evidence))return 2;
            int status=1;using(var window=new InstallWindow()){
                // Isolated visual test: draw the real form without interrupting the active desktop.
                window.ShowInTaskbar=false;window.StartPosition=FormStartPosition.Manual;window.Location=new Point(-30000,-30000);
                window.Shown+=async delegate{
                    try{window.qaWizard=true;window.path.Text=target;window.shortcut.Checked=false;window.startMenu.Checked=false;window.openWith.Checked=false;window.launch.Checked=false;
                        await Task.Delay(350);window.SaveVisibleWizard(Path.Combine(evidence,"setup-start.png"));
                        window.next.PerformClick();for(int i=0;i<300&&!window.installed;i++)await Task.Delay(250);
                        if(!window.installed)throw new IOException("安装向导未完成");
                        window.SaveVisibleWizard(Path.Combine(evidence,"setup-done.png"));status=0;
                    }catch{status=1;}finally{window.Close();}
                };Application.Run(window);
            }return status;
        }
        Application.Run(new InstallWindow());return 0;
    }
}
