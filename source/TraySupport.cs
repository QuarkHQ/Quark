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
