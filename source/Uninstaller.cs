using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Forms;

[assembly: AssemblyTitle("Quark Uninstaller")]
[assembly: AssemblyProduct("Quark")]
[assembly: AssemblyVersion("3.0.2.0")]
[assembly: AssemblyFileVersion("3.0.2.0")]

static class QuarkUninstaller {
    const string Component = "{0BB76140-5959-4409-A6BC-3EE5207CA141}";
    [DllImport("msi.dll", CharSet=CharSet.Unicode)]
    static extern int MsiQueryProductState(string product);
    [DllImport("msi.dll", CharSet=CharSet.Unicode)]
    static extern int MsiGetComponentPath(string product,string component,StringBuilder path,ref uint length);

    static string ProductCode() {
        var version=Assembly.GetExecutingAssembly().GetName().Version;
        using(var sha=SHA256.Create()) {
            byte[] hash=sha.ComputeHash(Encoding.UTF8.GetBytes("PRAG Secure x64 MSI "+version.ToString(3)));
            byte[] code=new byte[16]; Array.Copy(hash,code,16);
            return new Guid(code).ToString("B").ToUpperInvariant();
        }
    }
    static string Arguments(string product) { return "/x "+product+" /norestart"; }
    static bool IsInstalledLauncher(string product) {
        if(MsiQueryProductState(product)!=5) return false;
        uint size=32768; var path=new StringBuilder((int)size);
        if(MsiGetComponentPath(product,Component,path,ref size)!=3) return false;
        return String.Equals(Path.GetFullPath(Application.ExecutablePath),Path.GetFullPath(path.ToString()),StringComparison.OrdinalIgnoreCase);
    }
    [STAThread]
    static int Main(string[] args) {
        string product=ProductCode();
        if(args.Length==2 && args[0]=="--verify-product-code") {
            return product==args[1] && Arguments(product)=="/x "+args[1]+" /norestart" ? 0 : 2;
        }
        if(args.Length>0) return 2;
        try {
            if(!IsInstalledLauncher(product)) {
                MessageBox.Show("This copy is not part of the matching installed Quark version. Use Settings > Apps > Installed apps to uninstall Quark.","Quark Uninstaller",MessageBoxButtons.OK,MessageBoxIcon.Information);
                return 1;
            }
            if(MessageBox.Show("Uninstall Quark? Disable Windows startup in Quark and close Quark before continuing. Existing app firewall rules and reputation cache will be preserved. If you no longer want a firewall block, restore it in Quark before uninstalling.","Quark Uninstaller",MessageBoxButtons.OKCancel,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.OK) return 0;
            Process.Start(new ProcessStartInfo {
                FileName=Path.Combine(Environment.SystemDirectory,"msiexec.exe"),
                Arguments=Arguments(product),
                WorkingDirectory=Environment.SystemDirectory,
                UseShellExecute=true
            });
            // Exit immediately so Windows Installer can remove this launcher.
            return 0;
        } catch(Exception ex) {
            MessageBox.Show("Could not start Windows Installer. Use Settings > Apps > Installed apps, or try again.\n"+ex.Message,"Quark Uninstaller",MessageBoxButtons.OK,MessageBoxIcon.Error);
            return 1;
        }
    }
}