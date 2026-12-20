using System;
using System.Collections.Generic;
using System.IO;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows;

sealed class BoundedIconCache {
    sealed class Entry { public ImageSource Icon; public long Stamp,Size; public DateTime Expires; }
    readonly Dictionary<string,Entry> entries=new Dictionary<string,Entry>(StringComparer.OrdinalIgnoreCase);
    readonly object gate=new object();
    const int Limit=128;
    public ImageSource Get(string path,ImageSource fallback) {
        try {
            if(String.IsNullOrEmpty(path) || path.StartsWith(@"\\") || !Path.IsPathRooted(path)) return fallback;
            if(new DriveInfo(Path.GetPathRoot(path)).DriveType!=DriveType.Fixed) return fallback;
            var info=new FileInfo(path); if(!info.Exists) return fallback;
            return GetCore(path,info.LastWriteTimeUtc.Ticks,info.Length,DateTime.UtcNow,()=> {
                using(var icon=System.Drawing.Icon.ExtractAssociatedIcon(path)) {
                    if(icon==null) return fallback;
                    var bitmap=System.Windows.Interop.Imaging.CreateBitmapSourceFromHIcon(icon.Handle,Int32Rect.Empty,BitmapSizeOptions.FromWidthAndHeight(20,20));
                    bitmap.Freeze(); return bitmap;
                }
            });
        } catch { return fallback; }
    }
    ImageSource GetCore(string key,long stamp,long size,DateTime now,Func<ImageSource> create) {
        Entry existing;
        lock(gate) {
            if(entries.TryGetValue(key,out existing) && existing.Stamp==stamp && existing.Size==size && existing.Expires>now)
                return existing.Icon;
        }
        var value=create();
        lock(gate) {
            if(!entries.ContainsKey(key) && entries.Count>=Limit) {
                string oldest=null; DateTime expiry=DateTime.MaxValue;
                foreach(var item in entries) if(item.Value.Expires<expiry) { oldest=item.Key; expiry=item.Value.Expires; }
                if(oldest!=null) entries.Remove(oldest);
            }
            entries[key]=new Entry{Icon=value,Stamp=stamp,Size=size,Expires=now.AddMinutes(5)};
        }
        return value;
    }
    public static bool SelfTest() {
        var cache=new BoundedIconCache(); DateTime now=DateTime.UtcNow; int calls=0;
        Func<ImageSource> factory=()=>{calls++; return null;};
        for(int i=0;i<100;i++) cache.GetCore("test",1,2,now,factory);
        if(calls!=1) return false;
        cache.GetCore("test",2,2,now,factory); cache.GetCore("test",2,2,now.AddMinutes(6),factory);
        if(calls!=3) return false;
        for(int i=0;i<Limit+5;i++) cache.GetCore("test"+i,1,1,now,factory);
        return cache.entries.Count==Limit;
    }
}
sealed class SnapshotReputationLookup {
    sealed class Verdict { public string Risk,Reason; }
    readonly ReputationDatabase database;
    readonly DateTime now;
    readonly Dictionary<System.Net.IPAddress,Verdict> cache=new Dictionary<System.Net.IPAddress,Verdict>();
    public int Evaluations {get;private set;}
    public SnapshotReputationLookup(ReputationDatabase db,DateTime at) { database=db;now=at; }
    public void Apply(TcpConnectionRow row,System.Net.IPAddress remote) {
        Verdict result;
        if(!cache.TryGetValue(remote,out result)) {
            Evaluations++;
            result=new Verdict{Risk="Unassessed",Reason="No fresh reputation database available for this address."};
            var feed=database==null?null:database.For(remote);
            if(feed!=null) {
                bool fresh=feed.Fresh(now);
                var bytes=remote.GetAddressBytes();
                ReputationRange match=null;
                foreach(var range in feed.Ranges) if(range.MatchesBytes(bytes)) {match=range;break;}
                if(match!=null) {
                    result.Risk=fresh?"High risk":"Stale match";
                    result.Reason="The Spamhaus Project DROP range "+match.Address+"/"+match.Prefix+" ("+match.Id+"). Source: "+feed.TimestampUtc.ToString("yyyy-MM-dd HH:mm")+" UTC. "+(fresh?"Listed network; not proof this process is malicious.":"Outdated listing; verify before acting.");
                } else if(fresh) {
                    result.Risk="No listing";
                    result.Reason="Not listed in this DROP dataset. This limited check does not establish safety.";
                }
            }
            if(cache.Count<4096) cache[remote]=result;
        }
        row.Risk=result.Risk;row.RiskReason=result.Reason;
    }
    public static bool SelfTest() {
        var lookup=new SnapshotReputationLookup(null,DateTime.UtcNow);
        var row=new TcpConnectionRow(); var ip=System.Net.IPAddress.Parse("203.0.113.1");
        for(int i=0;i<100;i++) lookup.Apply(row,ip);
        return lookup.Evaluations==1 && row.Risk=="Unassessed";
    }
}
