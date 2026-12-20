using System;
using System.IO;
using System.Collections.Generic;
using System.Globalization;
using System.Web.Script.Serialization;

sealed class ActivityEntry {
    public long Ticks {get;set;}
    public string Category {get;set;}
    public string Key {get;set;}
    public string Severity {get;set;}
    public string Title {get;set;}
    public string Detail {get;set;}
    public string LocalTime {get { return new DateTime(Ticks,DateTimeKind.Utc).ToLocalTime().ToString("dd MMM yyyy, HH:mm:ss"); }}
}

sealed class ActivityStore {
    public const int Limit=500;
    const int MaxBytes=1048576;
    readonly string file;
    public ActivityStore(string path) { file=path; }
    public static ActivityStore Default() {
        return new ActivityStore(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"PRAG Secure","activity.json"));
    }
    static JavaScriptSerializer Serializer() { return new JavaScriptSerializer { MaxJsonLength=MaxBytes }; }
    static bool Valid(ActivityEntry e) {
        return e!=null && e.Ticks>0 && e.Ticks<=DateTime.MaxValue.Ticks &&
            (e.Category=="Protection" || e.Category=="Scans" || e.Category=="Firewall") &&
            (e.Severity=="Good" || e.Severity=="Warning" || e.Severity=="Unknown" || e.Severity=="Info" || e.Severity=="Danger") &&
            !String.IsNullOrEmpty(e.Key) && e.Key.Length<=80 &&
            !String.IsNullOrEmpty(e.Title) && e.Title.Length<=120 && e.Detail!=null && e.Detail.Length<=260;
    }
    static List<ActivityEntry> Prune(List<ActivityEntry> items,DateTime now) {
        items.RemoveAll(e=>!Valid(e) || e.Ticks<now.AddDays(-30).Ticks);
        items.Sort((a,b)=>b.Ticks.CompareTo(a.Ticks));
        if(items.Count>Limit) items.RemoveRange(Limit,items.Count-Limit);
        return items;
    }
    List<ActivityEntry> ReadRaw() {
        if(!File.Exists(file)) return new List<ActivityEntry>();
        if(new FileInfo(file).Length>MaxBytes) throw new IOException("Activity history exceeds the size limit.");
        var data=Serializer().Deserialize<List<ActivityEntry>>(File.ReadAllText(file));
        if(data==null) throw new IOException("Activity history is invalid.");
        return data;
    }
    void Write(List<ActivityEntry> items) {
        string tmp=file+"."+Guid.NewGuid().ToString("N")+".tmp";
        try {
            File.WriteAllText(tmp,Serializer().Serialize(items));
            if(File.Exists(file)) File.Replace(tmp,file,null); else File.Move(tmp,file);
        } finally { if(File.Exists(tmp)) File.Delete(tmp); }
    }
    FileStream Lock() {
        Directory.CreateDirectory(Path.GetDirectoryName(file));
        return new FileStream(file+".lock",FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);
    }
    public List<ActivityEntry> Load(DateTime now) {
        using(Lock()) {
            var raw=ReadRaw();
            int before=raw.Count;
            var items=Prune(raw,now);
            if(before!=items.Count) Write(items);
            return items;
        }
    }
    public List<ActivityEntry> Record(ActivityEntry entry,bool dedup,DateTime now) {
        if(!Valid(entry)) throw new ArgumentException("Invalid activity entry");
        using(Lock()) {
            var raw=ReadRaw(); int before=raw.Count; var items=Prune(raw,now);
            if(dedup) {
                var prior=items.Find(e=>e.Key==entry.Key);
                if(prior!=null && prior.Title==entry.Title && prior.Severity==entry.Severity && prior.Detail==entry.Detail) { if(before!=items.Count) Write(items); return items; }
            }
            items.Add(entry); Prune(items,now); Write(items); return items;
        }
    }
    public void Clear() { using(Lock()) { if(File.Exists(file)) File.Delete(file); } }
    public static ActivityEntry Make(string category,string key,string severity,string title,string detail,DateTime now) {
        return new ActivityEntry{Ticks=now.Ticks,Category=category,Key=key,Severity=severity,Title=title,Detail=detail??""};
    }
    public static bool SelfTest() {
        string dir=Path.Combine(Path.GetTempPath(),"Quark-history-test-"+Guid.NewGuid().ToString("N"));
        string path=Path.Combine(dir,"activity.json");
        try {
            var store=new ActivityStore(path); DateTime now=new DateTime(2026,12,20,12,0,0,DateTimeKind.Utc);
            var e=Make("Protection","defender","Good","Defender: On","Protection enabled.",now);
            if(store.Record(e,true,now).Count!=1 || store.Record(e,true,now.AddSeconds(1)).Count!=1) return false;
            var newer=Make("Protection","defender","Warning","Defender: Off","Needs review.",now.AddMinutes(1));
            if(store.Record(newer,true,now.AddMinutes(1)).Count!=2 || new ActivityStore(path).Load(now.AddMinutes(1))[0].Title!="Defender: Off") return false;
            if(store.Load(now.AddDays(31)).Count!=0) return false;
            var rows=new List<ActivityEntry>(); for(int i=0;i<Limit+5;i++) rows.Add(Make("Scans","scan","Info","Test","",now.AddSeconds(i)));
            if(Prune(rows,now.AddMinutes(20)).Count!=Limit || rows[0].Ticks!=now.AddSeconds(Limit+4).Ticks) return false;
            store.Record(e,false,now); store.Clear(); return store.Load(now).Count==0;
        } finally {
            foreach(string p in new[]{path,path+".lock"}) if(File.Exists(p)) File.Delete(p);
            if(Directory.Exists(dir)) Directory.Delete(dir);
        }
    }
}
