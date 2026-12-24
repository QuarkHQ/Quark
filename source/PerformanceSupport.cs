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
                ReputationRange match=feed.Find(bytes);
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

// Index each distinct prefix once when a feed is parsed. Preserve the original first-match order,
// even for overlapping entries or non-canonical network addresses.
sealed class ReputationRangeIndex {
    struct Key : IEquatable<Key> {
        readonly ulong high,low; readonly int prefix;
        public Key(ulong high,ulong low,int prefix) {
            this.prefix=prefix;this.high=Mask(high,Math.Min(prefix,64));this.low=Mask(low,Math.Max(0,prefix-64));
        }
        static ulong Mask(ulong value,int bits) { return bits==0?0UL:bits>=64?value:value&(UInt64.MaxValue<<(64-bits)); }
        public bool Equals(Key other) { return high==other.high && low==other.low && prefix==other.prefix; }
        public override bool Equals(object other) { return other is Key && Equals((Key)other); }
        public override int GetHashCode() { unchecked { return ((high.GetHashCode()*397)^low.GetHashCode())*397^prefix; } }
    }
    struct IndexedRange { public ReputationRange Range; public int Order; }
    readonly int family;
    readonly Dictionary<Key,IndexedRange> entries=new Dictionary<Key,IndexedRange>();
    readonly List<int> prefixes=new List<int>();
    static ulong Word(byte[] bytes,int offset) {
        ulong result=0;for(int i=0;i<8;i++) result=(result<<8)|(offset+i<bytes.Length?bytes[offset+i]:0UL);
        return result;
    }
    public ReputationRangeIndex(IList<ReputationRange> ranges,int family) {
        this.family=family;var seen=new HashSet<int>();
        for(int i=0;i<ranges.Count;i++) {
            var range=ranges[i];var bytes=range.Address.GetAddressBytes();int prefix=range.Prefix;
            if(bytes.Length!=family || prefix<0 || prefix>family*8) throw new ArgumentException("Invalid reputation range.");
            var key=new Key(Word(bytes,0),Word(bytes,8),prefix);
            if(!entries.ContainsKey(key)) entries.Add(key,new IndexedRange{Range=range,Order=i});
            if(seen.Add(prefix)) prefixes.Add(prefix);
        }
    }
    public ReputationRange Find(byte[] bytes) {
        if(bytes==null || bytes.Length!=family) return null;
        ulong high=Word(bytes,0),low=Word(bytes,8);int first=Int32.MaxValue;ReputationRange result=null;
        foreach(int prefix in prefixes) {
            IndexedRange match;
            if(entries.TryGetValue(new Key(high,low,prefix),out match) && match.Order<first) {first=match.Order;result=match.Range;if(first==0) break;}
        }
        return result;
    }
    static ReputationRange Range(string address,int bits,string id) {return new ReputationRange{Address=System.Net.IPAddress.Parse(address),Prefix=bits,Id=id};}
    static bool Parity(List<ReputationRange> ranges,int family,params string[] addresses) {
        var index=new ReputationRangeIndex(ranges,family);
        foreach(string address in addresses) {
            var bytes=System.Net.IPAddress.Parse(address).GetAddressBytes();
            var expected=ranges.Find(r=>r.MatchesBytes(bytes));
            if(!Object.ReferenceEquals(expected,index.Find(bytes)))return false;
        }
        // Deterministic samples verify the same verdict as the previous linear matcher.
        var random=new Random(2718);for(int i=0;i<1000;i++) {
            var bytes=new byte[family];random.NextBytes(bytes);
            if(!Object.ReferenceEquals(ranges.Find(r=>r.MatchesBytes(bytes)),index.Find(bytes)))return false;
        }
        return true;
    }
    public static bool SelfTest() {
        var v4=new List<ReputationRange>{Range("192.0.2.129",25,"first"),Range("192.0.2.0",24,"second"),Range("192.0.2.128",25,"duplicate"),Range("203.0.113.4",32,"host"),Range("0.0.0.0",1,"half")};
        var v6=new List<ReputationRange>{Range("2001:db8:0:0:8000::123",65,"first"),Range("2001:db8::",32,"second"),Range("2001:db8:0:0:8000::",65,"duplicate"),Range("2001:db9::1",128,"host"),Range("8000::",1,"half")};
        return Parity(v4,4,"192.0.2.127","192.0.2.128","192.0.2.255","203.0.113.4","203.0.113.5","127.255.255.255","128.0.0.0","2001:db8::1") &&
            Parity(v6,16,"2001:db8:0:0:7fff:ffff:ffff:ffff","2001:db8:0:0:8000::","2001:db8:0:0:ffff:ffff:ffff:ffff","2001:db9::1","2001:db9::2","8000::","192.0.2.1");
    }
}