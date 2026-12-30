using System;
using System.IO;
using System.Reflection;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;

// All shell integration is per user, opt-in for Open With, version scoped, and
// removed only if still equal to the values this installer created.
internal static class WindowsIntegration {
    internal const string UninstallerName="Uninstall-ContextArchive.exe";
    const string Receipt=".acp-shell-v1.txt";
    static string LinkName { get { return "Context Archive "+ReleaseStamp.Id+".lnk"; } }
    static string ProgId { get { return "ContextArchive.V9."+ReleaseStamp.Id; } }
    static string Hash(string f){using(var h=SHA256.Create())using(var s=File.OpenRead(f))return BitConverter.ToString(h.ComputeHash(s)).Replace("-","").ToLowerInvariant();}
    static string Quote(string s){return "\""+s+"\"";}
    static string Exe(string target){return Path.GetFullPath(Path.Combine(target,"ContextArchive.exe"));}
    static string Scope(string qa){ return qa==null ? @"Software\" : @"Software\ContextArchive\QA\"+Path.GetFileName(qa)+@"\"; }
    static string UninstallKey(string qa){return Scope(qa)+@"Microsoft\Windows\CurrentVersion\Uninstall\"+ReleaseStamp.Id;}
    static string ClassKey(string qa){return Scope(qa)+@"Classes\"+ProgId;}
    static string WithKey(string qa){return Scope(qa)+@"Classes\.acp\OpenWithProgids";}
    static string ShellFolder(string qa,bool start){return qa!=null?Path.Combine(qa,start?"Programs":"Desktop"):Environment.GetFolderPath(start?Environment.SpecialFolder.Programs:Environment.SpecialFolder.DesktopDirectory);}
    static bool Plain(string path){if(String.IsNullOrEmpty(path)||path.StartsWith(@"\\",StringComparison.Ordinal))return false;for(string p=Path.GetFullPath(path);!String.IsNullOrEmpty(p);p=Path.GetDirectoryName(p)){if((File.Exists(p)||Directory.Exists(p))&&(File.GetAttributes(p)&FileAttributes.ReparsePoint)!=0)return false;}return true;}
    static void Release(object obj){if(obj!=null&&Marshal.IsComObject(obj))Marshal.FinalReleaseComObject(obj);}
    static string NewLink(string target,bool start,string qa){
        string dir=ShellFolder(qa,start); if(!Directory.Exists(dir)||!Plain(dir))return "-";
        string p=Path.Combine(dir,LinkName);if(File.Exists(p)||Directory.Exists(p))return "-";
        string tmp=Path.Combine(dir,".acp-link-"+Guid.NewGuid().ToString("N")+".lnk");object shell=null,item=null;
        try{
            shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));dynamic w=shell;item=w.CreateShortcut(tmp);dynamic l=item;
            l.TargetPath=Exe(target);l.WorkingDirectory=target;l.IconLocation=Exe(target)+",0";l.Description="Context Archive "+ReleaseStamp.Id;l.Save();
            Release(item);item=null;Release(shell);shell=null;string sha=Hash(tmp);File.Move(tmp,p);return sha;
        }finally{Release(item);Release(shell);if(File.Exists(tmp)&&Plain(tmp))File.Delete(tmp);}
    }
    static void DeleteLink(string target,bool start,string qa,string expected){
        if(expected=="-"||expected.Length!=64)return;string dir=ShellFolder(qa,start);
        if(!Directory.Exists(dir)||!Plain(dir))return;string p=Path.Combine(dir,LinkName);if(!File.Exists(p)||!Plain(p)||Hash(p)!=expected)return;
        if((File.GetAttributes(p)&FileAttributes.ReadOnly)!=0)return;
        object shell=null,item=null;string actual,args;
        try{shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));dynamic w=shell;item=w.CreateShortcut(p);dynamic l=item;actual=(string)l.TargetPath;args=(string)l.Arguments;}
        finally{Release(item);Release(shell);}
        if(!String.Equals(actual,Exe(target),StringComparison.OrdinalIgnoreCase)||!String.IsNullOrEmpty(args))return;
        using(var f=new FileStream(p,FileMode.Open,FileAccess.Read,FileShare.Delete))using(var h=SHA256.Create()){
            if(BitConverter.ToString(h.ComputeHash(f)).Replace("-","").ToLowerInvariant()==expected)File.Delete(p);
        }
    }
    static Dictionary<string,object> AppValues(string target){return new Dictionary<string,object>{
        {"DisplayName","Context Archive ("+ReleaseStamp.Id+")"},{"DisplayVersion","0.6.0"},{"Publisher","Context Archive"},
        {"DisplayIcon",Exe(target)+",0"},{"InstallLocation",target},{"UninstallString",Quote(Path.Combine(target,UninstallerName))+" --uninstall-here"},{"NoModify",1},{"NoRepair",1}};}
    static Dictionary<string,object> Default(string value){return new Dictionary<string,object>{{"",value}};}
    static Dictionary<string,object> OpenValue(){return new Dictionary<string,object>{{"", ""}};}
    static bool Exact(string key,Dictionary<string,object> expected,string[] children){
        using(var k=Registry.CurrentUser.OpenSubKey(key,false)){
            if(k==null||k.GetValueNames().Length!=expected.Count||k.GetSubKeyNames().Length!=children.Length)return false;
            foreach(var x in expected)if(!Object.Equals(k.GetValue(x.Key),x.Value))return false;
            foreach(string c in children)if(Array.IndexOf(k.GetSubKeyNames(),c)<0)return false;return true;
        }
    }
    static void NewKey(string path,Dictionary<string,object> values){using(var old=Registry.CurrentUser.OpenSubKey(path,false)){if(old!=null)throw new IOException("Existing registry entry retained.");}using(var k=Registry.CurrentUser.CreateSubKey(path)){foreach(var x in values)k.SetValue(x.Key,x.Value);}}
    static void RemoveKey(string path,Dictionary<string,object> expected){if(Exact(path,expected,new string[0]))Registry.CurrentUser.DeleteSubKey(path,false);}
    static void AddWith(string target,string qa){
        string p=ClassKey(qa);using(var old=Registry.CurrentUser.OpenSubKey(p,false)){if(old!=null)return;}
        using(var k=Registry.CurrentUser.OpenSubKey(WithKey(qa),false)){if(k!=null&&Array.IndexOf(k.GetValueNames(),ProgId)>=0)return;}
        NewKey(p,Default("Context Archive archive"));NewKey(p+@"\DefaultIcon",Default(Exe(target)+",0"));
        NewKey(p+@"\shell\open\command",Default(Quote(Exe(target))+" --open \"%1\""));
        using(var k=Registry.CurrentUser.CreateSubKey(WithKey(qa)))k.SetValue(ProgId,new byte[0],RegistryValueKind.None);
    }
    static bool WithOwned(string target,string qa){string p=ClassKey(qa);var empty=new Dictionary<string,object>();return Exact(p,Default("Context Archive archive"),new[]{"DefaultIcon","shell"})&&Exact(p+@"\DefaultIcon",Default(Exe(target)+",0"),new string[0])&&Exact(p+@"\shell",empty,new[]{"open"})&&Exact(p+@"\shell\open",empty,new[]{"command"})&&Exact(p+@"\shell\open\command",Default(Quote(Exe(target))+" --open \"%1\""),new string[0]);}
    static void RemoveWith(string target,string qa){
        if(!WithOwned(target,qa))return;
        using(var k=Registry.CurrentUser.OpenSubKey(WithKey(qa),true))if(k!=null&&Array.IndexOf(k.GetValueNames(),ProgId)>=0){var b=k.GetValue(ProgId) as byte[];if(b!=null&&b.Length==0&&k.GetValueKind(ProgId)==RegistryValueKind.None)k.DeleteValue(ProgId,false);else return;}
        string p=ClassKey(qa);Registry.CurrentUser.DeleteSubKey(p+@"\shell\open\command",false);Registry.CurrentUser.DeleteSubKey(p+@"\shell\open",false);Registry.CurrentUser.DeleteSubKey(p+@"\shell",false);Registry.CurrentUser.DeleteSubKey(p+@"\DefaultIcon",false);Registry.CurrentUser.DeleteSubKey(p,false);
    }
    [DllImport("shell32.dll")] static extern void SHChangeNotify(uint eventId,uint flags,IntPtr a,IntPtr b);
    static void Notify(string qa){if(qa==null)SHChangeNotify(0x08000000,0,IntPtr.Zero,IntPtr.Zero);}
    internal static string Create(string target,bool desktop,bool start,bool fileType,string qa){
        target=Path.GetFullPath(target);if(!Plain(target)||!File.Exists(Exe(target)))throw new IOException("Unrecognized installation.");
        string receipt=Path.Combine(target,Receipt);if(File.Exists(receipt)||Directory.Exists(receipt))throw new IOException("Existing shell receipt retained.");
        string d="-",s="-";var fail=new List<string>();
        // Each integration is independent; setup must remain usable if shell integration is unavailable.
        try{if(desktop)d=NewLink(target,false,qa);}catch{fail.Add("desktop shortcut");}
        try{if(start)s=NewLink(target,true,qa);}catch{fail.Add("Start menu");}
        using(var f=new FileStream(receipt,FileMode.CreateNew,FileAccess.Write,FileShare.None))using(var w=new StreamWriter(f,new UTF8Encoding(false))){w.WriteLine(ReleaseStamp.Id);w.WriteLine(d);w.WriteLine(s);}
        try{
            File.Copy(Assembly.GetExecutingAssembly().Location,Path.Combine(target,UninstallerName),false);NewKey(UninstallKey(qa),AppValues(target));
        }catch{fail.Add("Installed apps entry");}
        try{if(fileType){AddWith(target,qa);Notify(qa);}}catch{fail.Add("Open With");}
        return fail.Count==0?"":"Optional integration incomplete: "+String.Join(", ",fail);
    }
    internal static void Remove(string target,string qa){
        target=Path.GetFullPath(target);if(!Plain(target))return;string receipt=Path.Combine(target,Receipt);
        try{if(File.Exists(receipt)&&Plain(receipt)&&new FileInfo(receipt).Length<4096){string[] r=File.ReadAllLines(receipt);if(r.Length==3&&r[0]==ReleaseStamp.Id){DeleteLink(target,false,qa,r[1]);DeleteLink(target,true,qa,r[2]);File.Delete(receipt);}}}catch{}
        try{RemoveWith(target,qa);Notify(qa);}catch{}
        try{RemoveKey(UninstallKey(qa),AppValues(target));}catch{}
        try{string exe=Path.Combine(target,UninstallerName);if(File.Exists(exe)&&Plain(exe)&&Hash(exe)==Hash(Assembly.GetExecutingAssembly().Location))File.Delete(exe);}catch{}
    }
    internal static void Smoke(string target,string qa){
        qa=Path.GetFullPath(qa); if(!Directory.Exists(qa)||!Path.GetFileName(qa).StartsWith("acp-qa-",StringComparison.Ordinal))throw new IOException("Invalid smoke fixture root.");
        if(!Path.GetFullPath(target).StartsWith(qa+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase))throw new IOException("Invalid smoke fixture target.");
        Directory.CreateDirectory(ShellFolder(qa,false));Directory.CreateDirectory(ShellFolder(qa,true));
        // Seed an existing default association before creation; neither install nor removal may change it.
        using(var k=Registry.CurrentUser.CreateSubKey(Scope(qa)+@"Classes\.acp"))k.SetValue("","test-existing-default");
        string note=Create(target,true,true,true,qa);if(note!="")throw new IOException(note);
        using(var k=Registry.CurrentUser.OpenSubKey(Scope(qa)+@"Classes\.acp",false))if(k==null||!Object.Equals(k.GetValue(""),"test-existing-default"))throw new IOException("Existing default changed by install.");
        if(!File.Exists(Path.Combine(ShellFolder(qa,false),LinkName))||!File.Exists(Path.Combine(ShellFolder(qa,true),LinkName))||!WithOwned(target,qa)||!Exact(UninstallKey(qa),AppValues(target),new string[0]))throw new IOException("Shell create mismatch.");
        // Only this isolated QA registry branch is affected. The real .acp default stays untouched.
        string extra=Path.Combine(target,"user-notes.txt");File.WriteAllText(extra,"retain");
        InstallWindow.RemoveExactReleaseForDesktop(target,qa);
        if(!File.Exists(extra)||File.Exists(Path.Combine(target,"ContextArchive.exe"))||File.Exists(Path.Combine(target,UninstallerName))||File.Exists(Path.Combine(ShellFolder(qa,false),LinkName))||File.Exists(Path.Combine(ShellFolder(qa,true),LinkName)))throw new IOException("Shell remove mismatch.");
        using(var k=Registry.CurrentUser.OpenSubKey(Scope(qa)+@"Classes\.acp",false))if(k==null||!Object.Equals(k.GetValue(""),"test-existing-default"))throw new IOException("Existing default modified.");
        using(var k=Registry.CurrentUser.OpenSubKey(UninstallKey(qa),false))if(k!=null)throw new IOException("Installed apps entry not removed.");
        using(var k=Registry.CurrentUser.OpenSubKey(ClassKey(qa),false))if(k!=null)throw new IOException("Owned ProgID not removed.");
        // QA key was created below a unique dedicated branch, never the actual shell keys.
        Registry.CurrentUser.DeleteSubKeyTree(Scope(qa).TrimEnd('\\'),false);
        File.WriteAllText(Path.Combine(qa,"shell-qa.txt"),"desktop, start menu, open-with, uninstall registration, default preserved, user file preserved");
    }
}
