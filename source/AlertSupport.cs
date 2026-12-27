using System;
using System.Collections.Generic;
using System.IO;
using System.Web.Script.Serialization;

sealed class QuarkAlert {
    public string Id {get;set;}
    public long Ticks {get;set;}
    public string Category {get;set;}
    public string Severity {get;set;}
    public string Title {get;set;}
    public string Detail {get;set;}
    public bool Read {get;set;}
    public string When {get{return new DateTime(Ticks,DateTimeKind.Utc).ToLocalTime().ToString("dd MMM yyyy, HH:mm");}}
    public string ReadLabel {get{return Read?"Read":"New";}}
    public string Recommendation {get{
        if(Category=="Updates")return "Review the official update and release notes in Settings before approving installation.";
        if(Category=="Scans")return Severity=="Warning"?"Check Defender scan status. A missing completion report does not establish that the scan failed or that the device is unsafe.":"Review the recorded scan result and current threat status; a completed scan does not guarantee safety.";
        if(Title=="Quark security alert")return "Review the active threat entries in Windows Security and follow Defender's recommended actions.";
        if(Title=="Quark protection warning")return "Review the reported protection setting in Windows Security. Another security provider or policy may explain the result.";
        if(Title=="Quark protection status unavailable" || Title=="Quark threat status incomplete")return "Refresh the read-only status check or review Windows Security. Missing information is not proof of a threat.";
        return "Review current protection and threat status in Quark; this alert reflects a reported change, not a guarantee of safety.";
    }}
    public static QuarkAlert Create(string category,string severity,string title,string detail,DateTime now){
        return new QuarkAlert{Id=Guid.NewGuid().ToString("N"),Ticks=now.Ticks,Category=category,Severity=severity,Title=title,Detail=detail,Read=false};
    }
}
sealed class AlertStore {
    const int MaxBytes=524288,Limit=200;
    readonly string path;
    public AlertStore(string path){this.path=path;}
    public static AlertStore Default(){return new AlertStore(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"PRAG Secure","alerts.json"));}
    static JavaScriptSerializer Serializer(){return new JavaScriptSerializer{MaxJsonLength=MaxBytes};}
    static bool Valid(QuarkAlert a){
        Guid id;
        return a!=null && Guid.TryParseExact(a.Id,"N",out id) && a.Ticks>0 && a.Ticks<=DateTime.MaxValue.Ticks &&
            (a.Category=="Protection" || a.Category=="Scans" || a.Category=="Updates") &&
            (a.Severity=="Critical" || a.Severity=="Warning" || a.Severity=="Info") &&
            !String.IsNullOrEmpty(a.Title) && a.Title.Length<=120 && a.Detail!=null && a.Detail.Length<=260;
    }
    public static void Trim(List<QuarkAlert> list,DateTime now){
        long cutoff=Math.Max(0,now.Ticks-TimeSpan.FromDays(30).Ticks);
        list.RemoveAll(a=>!Valid(a) || a.Ticks<cutoff);
        foreach(var a in list)if(a.Ticks>now.Ticks)a.Ticks=now.Ticks;
        list.Sort((a,b)=>b.Ticks.CompareTo(a.Ticks));
        if(list.Count>Limit)list.RemoveRange(Limit,list.Count-Limit);
    }
    FileStream Lock(){Directory.CreateDirectory(Path.GetDirectoryName(path));return new FileStream(path+".lock",FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);}
    List<QuarkAlert> Read(){
        if(!File.Exists(path))return new List<QuarkAlert>();
        if(new FileInfo(path).Length>MaxBytes)throw new IOException("Alert history exceeds its size limit.");
        var list=Serializer().Deserialize<List<QuarkAlert>>(File.ReadAllText(path));
        if(list==null)throw new IOException("Alert history is invalid.");
        return list;
    }
    void Save(List<QuarkAlert> list){
        string temp=path+"."+Guid.NewGuid().ToString("N")+".tmp";
        try{File.WriteAllText(temp,Serializer().Serialize(list));if(File.Exists(path))File.Replace(temp,path,null);else File.Move(temp,path);}
        finally{if(File.Exists(temp))File.Delete(temp);}
    }
    public List<QuarkAlert> Load(DateTime now){using(Lock()){var list=Read();int count=list.Count;bool future=list.Exists(a=>Valid(a)&&a.Ticks>now.Ticks);Trim(list,now);if(count!=list.Count||future)Save(list);return list;}}
    public List<QuarkAlert> Add(QuarkAlert alert,DateTime now){if(!Valid(alert))throw new ArgumentException("Invalid alert");using(Lock()){var list=Read();list.Add(alert);Trim(list,now);Save(list);return list;}}
    public List<QuarkAlert> MarkRead(HashSet<string> ids,DateTime now){using(Lock()){var list=Read();Trim(list,now);foreach(var a in list)if(ids.Contains(a.Id))a.Read=true;Save(list);return list;}}
    public static bool SelfTest(){
        string dir=Path.Combine(Path.GetTempPath(),"Quark-alert-test-"+Guid.NewGuid().ToString("N"));
        string file=Path.Combine(dir,"alerts.json");
        try{
            var now=DateTime.UtcNow;var store=new AlertStore(file);
            var one=QuarkAlert.Create("Protection","Critical","Fixture","Fixture detail",now);
            var two=QuarkAlert.Create("Scans","Info","Fixture scan","Fixture detail",now.AddSeconds(-1));
            store.Add(one,now);store.Add(two,now);
            var result=store.Load(now);if(result.Count!=2 || result[0].Id!=one.Id || result[0].Read)return false;
            result=store.MarkRead(new HashSet<string>{one.Id},now);
            if(!store.Load(now)[0].Read || result[1].Read)return false;
            if(store.Load(now.AddDays(31)).Count!=0)return false;
            var many=new List<QuarkAlert>();for(int i=0;i<220;i++)many.Add(QuarkAlert.Create("Updates","Info","Test","Detail",now.AddSeconds(-i)));
            Trim(many,now);return many.Count==200;
        }catch{return false;}
        finally{try{if(File.Exists(file))File.Delete(file);if(File.Exists(file+".lock"))File.Delete(file+".lock");if(Directory.Exists(dir))Directory.Delete(dir,false);}catch{}}
    }
}
