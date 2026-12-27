using System;
using System.IO;
using System.Text;
using System.Reflection;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.ComponentModel;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;

[assembly: AssemblyTitle("Quark Setup")]
[assembly: AssemblyProduct("Quark")]
[assembly: AssemblyVersion("4.2.0.0")]
[assembly: AssemblyFileVersion("4.2.0.0")]

static class QuarkSetup {
    const string UpgradeCode="{9F34DCA2-9C99-43FE-AEC3-0840D6DE6F64}";
    const string AppComponent="{77836CB1-B5C1-48AF-A50C-FE47C8B0A72F}";
    static readonly Version target=new Version(Assembly.GetExecutingAssembly().GetName().Version.ToString(3));
    static Window window;
    static bool busy,finished,success;
    static string launchPath,logPath;
    static Version installed;
    static string installedFolder;
    static bool detectingError;
    [DllImport("msi.dll",CharSet=CharSet.Unicode)] static extern uint MsiEnumRelatedProducts(string upgrade,uint reserved,uint index,StringBuilder product);
    [DllImport("msi.dll",CharSet=CharSet.Unicode)] static extern int MsiQueryProductState(string product);
    [DllImport("msi.dll",CharSet=CharSet.Unicode)] static extern uint MsiGetProductInfo(string product,string property,StringBuilder value,ref uint length);
    [DllImport("msi.dll",CharSet=CharSet.Unicode)] static extern int MsiGetComponentPath(string product,string component,StringBuilder path,ref uint length);
    static T Get<T>(string name) where T:class { return (T)window.FindName(name); }
    static string ProductCode() {return ProductCode(target);}
    static string ProductCode(Version version) {
        using(var sha=SHA256.Create()) {
            byte[] hash=sha.ComputeHash(Encoding.UTF8.GetBytes("PRAG Secure x64 MSI "+version.ToString(3)));
            byte[] code=new byte[16]; Array.Copy(hash,code,16); return new Guid(code).ToString("B").ToUpperInvariant();
        }
    }
    static string ProductInfo(string product,string property) {
        uint size=32768;var buffer=new StringBuilder((int)size);
        return MsiGetProductInfo(product,property,buffer,ref size)==0?buffer.ToString():null;
    }
    static string DefaultFolder() { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"Quark"); }
    static string NormalizeFolder(string text) {
        if(String.IsNullOrWhiteSpace(text) || text.Length>240 || text.IndexOfAny(new[]{'"','\r','\n','\t','*','?','<','>','|'})>=0 ||
            text.StartsWith(@"\\") || text.Length<3 || text[1]!=':' || (text[2]!='\\' && text[2]!='/'))
            throw new ArgumentException("Choose an absolute folder on a local fixed drive.");
        foreach(char c in text) if(Char.IsControl(c)) throw new ArgumentException("The folder contains an invalid character.");
        if(text.IndexOf(':',2)>=0) throw new ArgumentException("The folder contains an invalid character.");
        string path=Path.GetFullPath(text.Trim()).TrimEnd('\\','/');
        string root=Path.GetPathRoot(Path.GetFullPath(text.Trim()));
        if(path.Length<=2 || new DriveInfo(root).DriveType!=DriveType.Fixed) throw new ArgumentException("Choose a folder on a local fixed drive, not the drive root.");
        string windows=Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\');
        string pf=Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles).TrimEnd('\\');
        string pf86=Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86).TrimEnd('\\');
        if(path.Equals(windows,StringComparison.OrdinalIgnoreCase) || path.StartsWith(windows+"\\",StringComparison.OrdinalIgnoreCase) ||
           path.Equals(pf,StringComparison.OrdinalIgnoreCase) || path.Equals(pf86,StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Choose a separate Quark folder, not a Windows or Program Files root.");
        if(File.Exists(path)) throw new ArgumentException("That location is a file, not a folder.");
        for(var dir=new DirectoryInfo(path);dir!=null;dir=dir.Parent) {
            if(dir.Exists && (dir.Attributes & FileAttributes.ReparsePoint)!=0) throw new ArgumentException("Choose a folder without directory links.");
        }
        return path;
    }
    static string SavedFolder() {
        try {
            using(var key=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64))
            using(var sub=key.OpenSubKey(@"Software\PRAG Secure\Installer")) {
                return sub==null?null:sub.GetValue("InstallPath") as string;
            }
        } catch {return null;}
    }
    static string PreferredFolder(string found) {
        string legacy=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"PRAG Secure");
        try {
            string chosen=NormalizeFolder(found);
            if(chosen.Equals(legacy,StringComparison.OrdinalIgnoreCase)) return DefaultFolder();
            return chosen;
        } catch {return DefaultFolder();}
    }
    static bool RegisteredInstall(out Version version,out string folder){
        version=null;folder=null;
        try{
            string saved=SavedFolder();
            if(String.IsNullOrWhiteSpace(saved))return false;
            string normalized=NormalizeFolder(saved);
            string exe=Path.Combine(normalized,"Quark.exe");
            if(!File.Exists(exe) || (File.GetAttributes(exe)&FileAttributes.ReparsePoint)!=0)return false;
            var identity=AssemblyName.GetAssemblyName(exe);
            if(identity.Name!="Quark" || identity.Version==null || identity.Version.Build<0)return false;
            var candidate=new Version(identity.Version.ToString(3));
            uint n=32768;var component=new StringBuilder((int)n);
            if(MsiGetComponentPath(ProductCode(candidate),AppComponent,component,ref n)!=3)return false;
            if(!String.Equals(Path.GetFullPath(component.ToString()),exe,StringComparison.OrdinalIgnoreCase))return false;
            version=candidate;folder=normalized;return true;
        }catch{return false;}
    }
    static void Detect() {
        installed=null; installedFolder=null; detectingError=false;
        try {
            for(uint i=0;i<100;i++) {
                var code=new StringBuilder(39); uint result=MsiEnumRelatedProducts(UpgradeCode,0,i,code);
                if(result==259) break;
                if(result!=0) {if(result==5 && i==0 && RegisteredInstall(out installed,out installedFolder))return;detectingError=true;break;}
                string product=code.ToString();
                if(MsiQueryProductState(product)!=5) continue;
                Version version;
                if(!Version.TryParse(ProductInfo(product,"VersionString"),out version)) {detectingError=true;continue;}
                if(installed==null || version>installed) { installed=version; installedFolder=ProductInfo(product,"InstallLocation"); if(String.IsNullOrWhiteSpace(installedFolder)) { uint n=32768; var appPath=new StringBuilder((int)n); if(MsiGetComponentPath(product,AppComponent,appPath,ref n)==3) installedFolder=Path.GetDirectoryName(appPath.ToString()); } }
            }
            if(installed!=null && String.IsNullOrWhiteSpace(installedFolder)) installedFolder=SavedFolder();
            if(installed!=null && installed<target && String.IsNullOrWhiteSpace(installedFolder)) detectingError=true;
        } catch {detectingError=true;}
    }
    static void ShowWelcome(bool detect) {
        if(detect) Detect();
        finished=false;success=false;
        Get<StackPanel>("WelcomePane").Visibility=Visibility.Visible;Get<StackPanel>("ProgressPane").Visibility=Visibility.Collapsed;Get<StackPanel>("FinishPane").Visibility=Visibility.Collapsed;
        Get<TextBox>("Folder").Text=PreferredFolder(installedFolder);
        bool updating=installed!=null && installed<target;
        bool blocked=installed!=null && installed>=target;
        Get<TextBlock>("Heading").Text=updating?"Update Quark":blocked?"Quark is installed":"Welcome to Quark";
        Get<TextBlock>("InstallMode").Text=blocked?"Already up to date":updating?"Existing installation detected":"New installation";
        Get<TextBlock>("DetectedVersion").Text=blocked?"Version "+installed+" is installed. This setup will not downgrade or reinstall it.":updating?"Version "+installed+" will be upgraded to "+target.ToString(3)+". Your existing preferences are retained.":"Quark uses Windows Security for protection. It does not replace your antivirus.";
        Get<Button>("ActionButton").Content=blocked?"Close":updating?"Update Quark":"Install Quark";
        Get<Button>("ActionButton").IsEnabled=!detectingError && Environment.Is64BitOperatingSystem;
        Get<Button>("CancelSetup").Content="Cancel";Get<Button>("CancelSetup").IsEnabled=true;
        Get<TextBox>("Folder").IsEnabled=!blocked;
        Get<Button>("BrowseFolder").IsEnabled=!blocked;
        Get<TextBlock>("SetupStatus").Text=!Environment.Is64BitOperatingSystem?"64-bit Windows is required.":detectingError?"Could not verify the installed version. Use the MSI directly or try again.":"";
    }
    static void Browse() {
        using(var picker=new System.Windows.Forms.FolderBrowserDialog()) {
            picker.Description="Choose the Quark installation folder";
            try { picker.SelectedPath=NormalizeFolder(Get<TextBox>("Folder").Text); } catch {}
            if(picker.ShowDialog()==System.Windows.Forms.DialogResult.OK) Get<TextBox>("Folder").Text=picker.SelectedPath;
        }
    }
    static bool RunningQuark() {
        var processes=Process.GetProcessesByName("Quark");
        try { return processes.Length>0; } finally {foreach(var process in processes) process.Dispose();}
    }
    static string Arguments(string msi,string folder,string log) {
        if(msi.IndexOf('"')>=0 || folder.IndexOf('"')>=0 || log.IndexOf('"')>=0) throw new ArgumentException("Invalid path.");
        return "/i \""+msi+"\" /qn /norestart INSTALLFOLDER=\""+folder+"\" /l*v \""+log+"\"";
    }
    static byte[] PayloadHash() {
        using(var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("Quark.msi"))
        using(var sha=SHA256.Create()) { if(stream==null) throw new IOException("Installer payload missing."); return sha.ComputeHash(stream); }
    }
    static string Extract(string dir) {
        string path=Path.Combine(dir,"Quark.msi");
        using(var source=Assembly.GetExecutingAssembly().GetManifestResourceStream("Quark.msi"))
        using(var dest=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
            if(source==null) throw new IOException("Installer payload missing.");source.CopyTo(dest);
        }
        return path;
    }
    static bool Verify(Stream file) {
        byte[] expected=PayloadHash(),actual;
        using(var sha=SHA256.Create()) actual=sha.ComputeHash(file);
        if(expected.Length!=actual.Length) return false;
        int diff=0;for(int i=0;i<actual.Length;i++) diff|=actual[i]^expected[i];return diff==0;
    }
    static int Install(string folder) {
        string dir=Path.Combine(Path.GetTempPath(),"QuarkSetup-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir); string msi=Path.Combine(dir,"Quark.msi");
        logPath=Path.Combine(Path.GetTempPath(),"QuarkSetup-"+Guid.NewGuid().ToString("N")+".log");
        try {
            Extract(dir);
            using(var guard=new FileStream(msi,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                if(!Verify(guard)) throw new IOException("Installer payload integrity check failed.");
                var start=new ProcessStartInfo { FileName=Path.Combine(Environment.SystemDirectory,"msiexec.exe"), Arguments=Arguments(msi,folder,logPath),WorkingDirectory=Environment.SystemDirectory,UseShellExecute=true,Verb="runas" };
                using(var process=Process.Start(start)) { if(process==null) throw new IOException("Windows Installer did not start.");process.WaitForExit();return process.ExitCode; }
            }
        } finally {
            try { if(File.Exists(msi)) File.Delete(msi); if(Directory.Exists(dir)) Directory.Delete(dir); } catch {}
        }
    }
    static string InstalledExecutable() {
        try {
            string product=ProductCode();if(MsiQueryProductState(product)!=5){Version version;string folder;return RegisteredInstall(out version,out folder) && version==target?Path.Combine(folder,"Quark.exe"):null;}
            uint length=32768;var path=new StringBuilder((int)length);
            if(MsiGetComponentPath(product,AppComponent,path,ref length)!=3) return null;
            string exe=path.ToString();
            if(Path.GetFileName(exe).Equals("Quark.exe",StringComparison.OrdinalIgnoreCase) && File.Exists(exe)) return exe;
        } catch {}
        return null;
    }
    static bool IsElevated() {
        using(var identity=System.Security.Principal.WindowsIdentity.GetCurrent())
            return new System.Security.Principal.WindowsPrincipal(identity).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
    }
    static string ResultMessage(int result) {
        switch(result) {
            case 0:return "Quark "+target.ToString(3)+" is installed. Windows Security remains in control of your protection.";
            case 3010:case 1641:return "Installation completed. Restart Windows before launching Quark.";
            case 1602:case 1223:return "Installation was cancelled. You can retry when ready.";
            case 1618:return "Another Windows installation is in progress. Wait for it to finish, then retry.";
            case 1638:return "A matching or newer version is already installed.";
            default:return "Windows Installer returned error "+result+". Review the setup log if available.";
        }
    }
    static void ShowProgress() {
        busy=true;Get<StackPanel>("WelcomePane").Visibility=Visibility.Collapsed;Get<StackPanel>("ProgressPane").Visibility=Visibility.Visible;Get<StackPanel>("FinishPane").Visibility=Visibility.Collapsed;
        Get<Button>("CancelSetup").IsEnabled=false;Get<Button>("ActionButton").IsEnabled=false;Get<Button>("ActionButton").Content="Installing...";
    }
    static void ShowResult(int result,string error=null,bool preview=false) {
        busy=false;finished=true;success=error==null&&(result==0||result==3010||result==1641);
        Get<StackPanel>("WelcomePane").Visibility=Visibility.Collapsed;Get<StackPanel>("ProgressPane").Visibility=Visibility.Collapsed;Get<StackPanel>("FinishPane").Visibility=Visibility.Visible;
        launchPath=success&&result==0&&!preview&&!IsElevated()?InstalledExecutable():null;
        Get<TextBlock>("ResultHeading").Text=success?"Quark is ready":result==1602||result==1223?"Installation cancelled":"Installation incomplete";
        Get<TextBlock>("ResultDetail").Text=error??ResultMessage(result);
        Get<CheckBox>("LaunchQuark").Visibility=(launchPath!=null||preview&&success)?Visibility.Visible:Visibility.Collapsed;
        Get<CheckBox>("LaunchQuark").IsChecked=false;
        Get<TextBlock>("LogInfo").Text=!success&&logPath!=null&&File.Exists(logPath)?"Setup log: "+logPath:"";
        if(success&&logPath!=null) try { if(File.Exists(logPath)) File.Delete(logPath); } catch {}
        Get<Button>("ActionButton").Content=success?"Finish":"Try again";Get<Button>("ActionButton").IsEnabled=true;
        Get<Button>("CancelSetup").Content="Close";Get<Button>("CancelSetup").IsEnabled=!success;
    }
    static async void Action() {
        if(busy)return;
        if(finished) {
            if(!success){ShowWelcome(true);return;}
            if(Get<CheckBox>("LaunchQuark").IsChecked==true&&launchPath!=null) {
                try {Process.Start(new ProcessStartInfo(launchPath){UseShellExecute=true,WorkingDirectory=Path.GetDirectoryName(launchPath)});}
                catch {MessageBox.Show(window,"Quark could not be launched. Open it from the Start menu.","Quark Setup");}
            }
            window.Close();return;
        }
        Detect();
        if(installed!=null&&installed>=target) {ShowWelcome(false);window.Close();return;}
        if(detectingError) {ShowWelcome(false);return;}
        string folder;
        try {folder=NormalizeFolder(Get<TextBox>("Folder").Text);}
        catch(Exception ex){Get<TextBlock>("SetupStatus").Text=ex.Message;return;}
        try {if(RunningQuark()) {Get<TextBlock>("SetupStatus").Text="Please exit Quark, including its system tray icon, then try again.";return;}}
        catch {Get<TextBlock>("SetupStatus").Text="Could not check for running Quark instances. Close Quark and retry.";return;}
        ShowProgress();
        try {int result=await Task.Run(()=>Install(folder));ShowResult(result);}
        catch(Win32Exception ex) {ShowResult(ex.NativeErrorCode);}
        catch(Exception ex) {ShowResult(-1,"Setup could not complete: "+ex.Message);}
    }
    static void LoadWindow() {
        using(var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("Setup.xaml")) window=(Window)XamlReader.Load(stream);
        Get<TextBlock>("SetupVersion").Text="Version "+target.ToString(3);
        using(var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("QuarkMark.png")) {
            var bitmap=new BitmapImage();bitmap.BeginInit();bitmap.StreamSource=stream;bitmap.CacheOption=BitmapCacheOption.OnLoad;bitmap.EndInit();bitmap.Freeze();
            Get<Image>("BrandIcon").Source=bitmap;
        }
        using(var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("Quark.ico")) {
            var decoder=new IconBitmapDecoder(stream,BitmapCreateOptions.PreservePixelFormat,BitmapCacheOption.OnLoad);window.Icon=decoder.Frames[decoder.Frames.Count-1];
        }
    }
    static int SelfTest(string[] args) {
        string folder=DefaultFolder();
        if(NormalizeFolder(folder)!=folder || PreferredFolder(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"PRAG Secure"))!=folder) return 2;
        foreach(string invalid in new[]{"C:\\","relative",@"\\server\share\Quark","C:\\test\" /x","C:\\test:abc"}) {
            bool reject=false;try{NormalizeFolder(invalid);}catch{reject=true;}if(!reject)return 3;
        }
        string command=Arguments(@"C:\Temp\Quark.msi",folder,@"C:\Temp\setup.log");
        if(!command.Contains("/qn /norestart")||!command.Contains("INSTALLFOLDER=\""+folder+"\""))return 4;
        string dir=Path.Combine(Path.GetTempPath(),"QuarkSetupTest-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(dir);
        string path=Path.Combine(dir,"Quark.msi");
        try {Extract(dir);using(var s=File.OpenRead(path))if(!Verify(s))return 5;}
        finally {if(File.Exists(path))File.Delete(path);Directory.Delete(dir);}
        LoadWindow();
        ShowWelcome(false);
        if(Get<Button>("ActionButton").Content.ToString()!="Install Quark")return 6;
        installed=new Version(2,9,0);installedFolder=Path.Combine(Path.GetDirectoryName(folder),"Quark Custom");ShowWelcome(false);
        if(Get<TextBox>("Folder").Text!=installedFolder)return 12;
        if(Get<Button>("ActionButton").Content.ToString()!="Update Quark")return 7;
        // Verify the upgrade path that previously rejected existing 3.0.2 users.
        foreach(var prior in new[]{new Version(2,4,3),new Version(2,8,0),new Version(2,9,0),new Version(3,0,0),new Version(3,0,1),new Version(3,0,2),new Version(3,0,3),new Version(3,1,0),new Version(3,1,1),new Version(4,0,0),new Version(4,1,0)}) {
            installed=prior;ShowWelcome(false);
            if(Get<Button>("ActionButton").Content.ToString()!="Update Quark" ||
                !Get<TextBox>("Folder").IsEnabled || Get<TextBox>("Folder").Text!=installedFolder ||
                !Get<TextBlock>("DetectedVersion").Text.Contains(target.ToString(3)))return 8;
        }
        foreach(var sameOrNewer in new[]{target,new Version(target.Major,target.Minor,target.Build+1),new Version(target.Major+1,0,0)}) {
            installed=sameOrNewer;ShowWelcome(false);
            if(Get<Button>("ActionButton").Content.ToString()!="Close" || Get<TextBox>("Folder").IsEnabled)return 13;
        }
        if(Get<TextBlock>("SetupVersion").Text!="Version "+target.ToString(3) || !ResultMessage(0).Contains(target.ToString(3)))return 14;
        ShowProgress();if(!busy||Get<Button>("ActionButton").IsEnabled)return 9;
        ShowResult(0,null,true);if(!success||busy)return 10;
        ShowResult(1602,null,true);if(success||!finished)return 11;
        if(args.Length>=3) {
            installed=args[2]=="upgrade"?new Version(4,1,0):null;ShowWelcome(false);
            if(args[2]=="progress")ShowProgress();else if(args[2]=="complete")ShowResult(0,null,true);
            var root=(FrameworkElement)window.Content; root.Measure(new Size(774,516));root.Arrange(new Rect(0,0,774,516));root.UpdateLayout();
            var render=new RenderTargetBitmap(774,516,96,96,PixelFormats.Pbgra32);render.Render(root);
            var encoder=new PngBitmapEncoder();encoder.Frames.Add(BitmapFrame.Create(render));using(var file=File.Create(args[1]))encoder.Save(file);
        }
        return 0;
    }
    [STAThread] static int Main(string[] args) {
        try {
            if(args.Length==1 && args[0]=="--detect-installed"){Detect();return !detectingError && installed!=null && installed<target?0:15;}
            if(args.Length>0) return args[0]=="--selftest"?SelfTest(args):2;
            LoadWindow();ShowWelcome(true);
            Get<Button>("BrowseFolder").Click+=(s,e)=>Browse();
            Get<Button>("ActionButton").Click+=(s,e)=>Action();
            Get<Button>("CancelSetup").Click+=(s,e)=>window.Close();
            window.Closing+=(s,e)=>{if(busy)e.Cancel=true;};
            new Application().Run(window);return 0;
        } catch(Exception ex) {
            if(args.Length>0){Console.Error.WriteLine(ex);return 1;}
            MessageBox.Show("Quark Setup could not start: "+ex.Message,"Quark Setup");return 1;
        }
    }
}
