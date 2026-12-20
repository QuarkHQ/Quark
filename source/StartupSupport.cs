using System;
using System.IO;
using System.Text;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32;

// Opt-in, per-user startup registration. No elevation or automatic repair.
static class StartupSupport {
    const string RunKey=@"Software\Microsoft\Windows\CurrentVersion\Run";
    const string Entry="Quark Security Companion";
    const string AppComponent="{77836CB1-B5C1-48AF-A50C-FE47C8B0A72F}";
    [DllImport("msi.dll",CharSet=CharSet.Unicode)] static extern int MsiQueryProductState(string product);
    [DllImport("msi.dll",CharSet=CharSet.Unicode)] static extern int MsiGetComponentPath(string product,string component,StringBuilder path,ref uint length);
    internal static string Command(string path) {
        if(String.IsNullOrWhiteSpace(path) || path.IndexOf('"')>=0 || !Path.IsPathRooted(path)) throw new ArgumentException("Invalid app path");
        return "\""+Path.GetFullPath(path)+"\" --startup";
    }
    static string CurrentPath { get { return Assembly.GetExecutingAssembly().Location; } }
    public static bool Installed() {
        try {
            string product;
            using(var sha=SHA256.Create()) {
                var bytes=sha.ComputeHash(Encoding.UTF8.GetBytes("PRAG Secure x64 MSI "+Assembly.GetExecutingAssembly().GetName().Version.ToString(3)));
                var code=new byte[16]; Array.Copy(bytes,code,16); product=new Guid(code).ToString("B").ToUpperInvariant();
            }
            if(MsiQueryProductState(product)!=5) return false;
            uint size=32768; var path=new StringBuilder((int)size);
            return MsiGetComponentPath(product,AppComponent,path,ref size)==3 &&
                String.Equals(Path.GetFullPath(path.ToString()),Path.GetFullPath(CurrentPath),StringComparison.OrdinalIgnoreCase);
        } catch { return false; }
    }
    public static string Registration() {
        using(var key=Registry.CurrentUser.OpenSubKey(RunKey,false)) {
            object value=key==null?null:key.GetValue(Entry,null,RegistryValueOptions.DoNotExpandEnvironmentNames);
            return value==null?null:(value as string ?? "");
        }
    }
    public static bool Matches(string value,string path) {
        return value!=null && String.Equals(value,Command(path),StringComparison.OrdinalIgnoreCase);
    }
    public static bool Registered() { return Matches(Registration(),CurrentPath); }
    public static void Enable() {
        if(!Installed()) throw new InvalidOperationException("Install Quark before enabling startup.");
        using(var key=Registry.CurrentUser.CreateSubKey(RunKey)) {
            if(key==null) throw new IOException("Startup registration unavailable.");
            key.SetValue(Entry,Command(CurrentPath),RegistryValueKind.String);
        }
        if(!Registered()) throw new IOException("Startup registration was not confirmed.");
    }
    public static void Disable() {
        using(var key=Registry.CurrentUser.OpenSubKey(RunKey,true)) { if(key!=null) key.DeleteValue(Entry,false); }
        if(Registration()!=null) throw new IOException("Startup registration still present.");
    }
    public static bool ShouldHide(bool startup,bool preference,bool registered,bool canHide) {
        return startup && preference && registered && canHide;
    }
    public static bool SelfTest() {
        string path=@"C:\Program Files\Quark\Quark.exe";
        return Command(path)=="\"C:\\Program Files\\Quark\\Quark.exe\" --startup" &&
            Matches(Command(path),path) && !Matches(null,path) && !Matches(Command(path)+" extra",path) &&
            ShouldHide(true,true,true,true) && !ShouldHide(false,true,true,true) && !ShouldHide(true,false,true,true) &&
            !ShouldHide(true,true,false,true) && !ShouldHide(true,true,true,false);
    }
}
