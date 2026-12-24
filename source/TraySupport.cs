using System;
using System.Threading;
using System.Security.Principal;

sealed class QuarkInstance : IDisposable {
    Mutex mutex;
    EventWaitHandle signal;
    RegisteredWaitHandle wait;
    bool owns;
    public bool Acquire(bool elevated,string testSuffix=null) {
        string sid; using(var identity=WindowsIdentity.GetCurrent()) sid=identity.User.Value;
        string name=@"Local\Quark.Desktop."+sid+(elevated?".Admin":".Standard")+(testSuffix==null?"":"."+testSuffix);
        signal=new EventWaitHandle(false,EventResetMode.AutoReset,name+".Show");
        mutex=new Mutex(false,name+".Instance");
        try { owns=mutex.WaitOne(0); }
        catch(AbandonedMutexException) { owns=true; }
        if(!owns) signal.Set();
        return owns;
    }
    public void Listen(Action show) {
        if(owns) wait=ThreadPool.RegisterWaitForSingleObject(signal,(s,t)=>{try {show();}catch {}},null,Timeout.Infinite,false);
    }
    public void Dispose() {
        if(wait!=null) { wait.Unregister(null); wait=null; }
        if(owns && mutex!=null) { mutex.ReleaseMutex(); owns=false; }
        if(mutex!=null) { mutex.Dispose(); mutex=null; }
        if(signal!=null) { signal.Dispose(); signal=null; }
    }
}
static class TrayPolicy {
    public static bool CanHide(bool enabled,bool iconAvailable,bool elevated,bool exiting) {
        return enabled && iconAvailable && !elevated && !exiting;
    }
    public static bool SelfTest() {
        return CanHide(true,true,false,false) && !CanHide(false,true,false,false) &&
            !CanHide(true,false,false,false) && !CanHide(true,true,true,false) && !CanHide(true,true,false,true);
    }
}

// Read-only Windows shell notification state; never override user notification settings.
static class NotificationReadiness {
    [System.Runtime.InteropServices.DllImport("shell32.dll")]
    static extern int SHQueryUserNotificationState(out int state);
    public static int Query() {
        try { int state; return SHQueryUserNotificationState(out state)==0?state:0; }
        catch { return 0; }
    }
    public static string InterruptionHint(int state) {
        switch(state) {
            case 1:return "Windows reports the desktop is not currently active. Return to the desktop and retry.";
            case 2:return "Windows reports Busy (a fullscreen app or presentation may be active). Leave fullscreen and retry.";
            case 3:return "Windows reports a fullscreen graphics application. Leave fullscreen and retry.";
            case 4:return "Windows reports presentation mode. Retry when presentation mode has ended.";
            case 6:return "Windows reports quiet time and may suppress notifications. Retry later.";
            default:return null;
        }
    }
    public static bool SelfTest() {
        return InterruptionHint(0)==null && InterruptionHint(5)==null && InterruptionHint(7)==null &&
            InterruptionHint(1)!=null && InterruptionHint(2).Contains("Busy") && InterruptionHint(3)!=null &&
            InterruptionHint(4)!=null && InterruptionHint(6)!=null;
    }
}
static class StandardModePolicy {
    public static bool CanReturn(bool admin,bool firewallBusy,bool exiting) {
        return admin && !firewallBusy && !exiting;
    }
    public static bool SelfTest() {
        return CanReturn(true,false,false) && !CanReturn(false,false,false) &&
            !CanReturn(true,true,false) && !CanReturn(true,false,true);
    }
}

// Ask the existing desktop Shell to launch only this application, under the desktop user.
// No token manipulation, scheduled tasks, elevation request, or security-setting changes.
static class StandardModeLauncher {
    public static void Request(string executable) {
        if(String.IsNullOrWhiteSpace(executable) || !System.IO.Path.IsPathRooted(executable) ||
           !System.IO.File.Exists(executable)) throw new InvalidOperationException("Quark executable unavailable.");
        dynamic automation=Activator.CreateInstance(Type.GetTypeFromProgID("Shell.Application",true));
        dynamic windows=automation.Windows();
        object location=0, root=null;
        int hwnd;
        dynamic desktop=windows.FindWindowSW(ref location,ref root,8,out hwnd,1);
        if(desktop==null || hwnd==0) throw new InvalidOperationException("Desktop shell unavailable.");
        dynamic document=desktop.Document;
        dynamic shell=document.Application;
        shell.ShellExecute(executable,"--standard-mode",System.IO.Path.GetDirectoryName(executable),"open",1);
    }
}

// Shell notification icon with explicit per-balloon sound policy.
// Uses the same icon for tray actions and alerts; no global settings are changed.
sealed class QuarkNotificationIcon : System.Windows.Forms.NativeWindow, IDisposable {
    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential, CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
    struct IconData {
        public uint Size; public IntPtr Window; public uint Id, Flags, Callback; public IntPtr Icon;
        [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.ByValTStr,SizeConst=128)] public string Tip;
        public uint State, StateMask;
        [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.ByValTStr,SizeConst=256)] public string Info;
        public uint Timeout;
        [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.ByValTStr,SizeConst=64)] public string Title;
        public uint InfoFlags; public Guid Guid; public IntPtr BalloonIcon;
    }
    [System.Runtime.InteropServices.DllImport("shell32.dll",CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
    static extern bool Shell_NotifyIcon(uint message, ref IconData data);
    [System.Runtime.InteropServices.DllImport("user32.dll",CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
    static extern uint RegisterWindowMessage(string text);
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    static extern bool SetForegroundWindow(IntPtr hwnd);
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    static extern bool PostMessage(IntPtr hwnd,uint msg,IntPtr w,IntPtr l);
    const uint Callback=0x8001;
    readonly uint taskbarCreated=RegisterWindowMessage("TaskbarCreated");
    bool visible,disposed;
    readonly Func<uint,bool> shellTest;
    string text="Quark";
    public System.Drawing.Icon Icon;
    public System.Windows.Forms.ContextMenuStrip ContextMenuStrip;
    public event EventHandler DoubleClick,BalloonTipShown,BalloonTipClicked;
    public QuarkNotificationIcon(Func<uint,bool> shellTest=null) { this.shellTest=shellTest; CreateHandle(new System.Windows.Forms.CreateParams()); }
    bool Send(uint command,ref IconData data){return shellTest==null?Shell_NotifyIcon(command,ref data):shellTest(command);}
    static string Limit(string s,int length) { return String.IsNullOrEmpty(s)?"":s.Length<=length?s:s.Substring(0,length); }
    IconData Data(uint flags) {
        return new IconData{Size=(uint)System.Runtime.InteropServices.Marshal.SizeOf(typeof(IconData)),Window=Handle,Id=1,Flags=flags,Callback=Callback,Icon=Icon==null?IntPtr.Zero:Icon.Handle,Tip=Limit(text,127),Info="",Title=""};
    }
    bool Add(){ var d=Data(1|2|4);return Send(0,ref d); }
    public string Text { get{return text;} set {text=value; if(visible){var d=Data(4);Send(1,ref d);}} }
    public bool Visible {
        get{return visible;}
        set {
            if(disposed || value==visible)return;
            if(value){if(!Add())throw new InvalidOperationException("Windows tray icon unavailable.");visible=true;}
            else {var d=Data(0);Send(2,ref d);visible=false;}
        }
    }
    public static uint AlertFlags(bool warning,bool quiet=false){return (warning?2u:1u) | ((!warning || quiet)?0x10u:0u);}
    public bool ShowAlert(string title,string message,bool warning,bool quiet=false){
        if(!visible || disposed)return false;
        var d=Data(0x10);d.Title=Limit(title,63);d.Info=Limit(message,255);d.InfoFlags=AlertFlags(warning,quiet);d.Timeout=5000;
        return Send(1,ref d);
    }
    protected override void WndProc(ref System.Windows.Forms.Message m){
        if(taskbarCreated!=0 && (uint)m.Msg==taskbarCreated && visible){Add();}
        if((uint)m.Msg==Callback){
            EventHandler handler=null;
            switch(m.LParam.ToInt64()){
                case 0x203:handler=DoubleClick;break;
                case 0x402:handler=BalloonTipShown;break;
                case 0x405:handler=BalloonTipClicked;break;
                case 0x205:
                    if(ContextMenuStrip!=null){SetForegroundWindow(Handle);ContextMenuStrip.Show(System.Windows.Forms.Cursor.Position);PostMessage(Handle,0,IntPtr.Zero,IntPtr.Zero);}
                    break;
            }
            if(handler!=null)handler(this,EventArgs.Empty);
        }
        base.WndProc(ref m);
    }
    public void Dispose(){if(disposed)return;Visible=false;disposed=true;DestroyHandle();}
}
