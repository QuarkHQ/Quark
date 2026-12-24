using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

sealed class QuarkRelease {
    public Version Version;
    public string Tag;
    public bool Stable; public string AssetUrl,AssetDigest; public long AssetSize;
    public bool IsNewer(Version current,bool currentBeta) {
        int cmp=Version.CompareTo(current);
        return cmp>0 || (cmp==0 && Stable && currentBeta);
    }
}
static class ReleaseSupport {
    public const string OfficialRepository="QuarkHQ/Quark";
    public static string ApiUrl() { return "https://api.github.com/repos/"+OfficialRepository+"/releases?per_page=30"; }
    public static string Page() { return "https://github.com/"+OfficialRepository+"/releases"; }
    public static string ReleasePage(QuarkRelease release) {
        if(release==null || !Regex.IsMatch(release.Tag??"", @"\Av?\d{1,3}\.\d{1,3}\.\d{1,5}\z", RegexOptions.IgnoreCase) || !release.Stable) return Page();
        return Page()+"/tag/"+Uri.EscapeDataString(release.Tag);
    }
    public static bool CanCheck(bool automatic,bool manual,bool startup,TimeSpan elapsed) {
        if(!manual && !automatic) return false;
        TimeSpan interval=manual || startup?TimeSpan.FromMinutes(1):TimeSpan.FromHours(24);
        return elapsed<TimeSpan.Zero || elapsed>=interval;
    }
    public static bool CanPrompt(bool startup,bool automatic,bool visible,bool elevated,string tag,string displayed) {
        return startup && automatic && visible && !elevated && !String.IsNullOrEmpty(tag) && tag!=displayed;
    }
    public static bool UpdateFlowSelfTest() {
        var minute=TimeSpan.FromMinutes(1);
        var newer=new QuarkRelease {Tag="v3.2.0", Version=new Version(3,2,0),Stable=true};
                var unsafeTag=new QuarkRelease {Tag="https://other.example/file.exe",Stable=true};
        // An older installed version must skip intermediate releases. API order is not trusted.
        var latest=Parse("[{\"tag_name\":\"3.1.1\",\"draft\":false,\"prerelease\":false},{\"tag_name\":\"v3.4.0\",\"draft\":false,\"prerelease\":false},{\"tag_name\":\"3.2.0\",\"draft\":false,\"prerelease\":false},{\"tag_name\":\"3.10.0\",\"draft\":false,\"prerelease\":false},{\"tag_name\":\"9.0.0-beta.1\",\"draft\":false,\"prerelease\":true},{\"tag_name\":\"10.0.0\",\"draft\":true,\"prerelease\":false}]",true);
        if(latest==null || latest.Tag!="3.10.0" || !latest.IsNewer(new Version(3,0,2),false) ||
           !latest.IsNewer(new Version(3,1,1),false) || latest.IsNewer(new Version(3,10,0),false) || latest.IsNewer(new Version(3,11,0),false)) return false;
        return ApiUrl()=="https://api.github.com/repos/QuarkHQ/Quark/releases?per_page=30" &&
            Page()=="https://github.com/QuarkHQ/Quark/releases" &&
            ReleasePage(newer)==Page()+"/tag/v3.2.0" && ReleasePage(unsafeTag)==Page() &&
            CanCheck(true,false,true,minute) && !CanCheck(true,false,true,TimeSpan.FromSeconds(20)) &&
            !CanCheck(false,false,true,TimeSpan.FromDays(2)) && CanCheck(false,true,false,minute) &&
            !CanCheck(true,false,false,TimeSpan.FromHours(23)) && CanCheck(true,false,false,TimeSpan.FromHours(24)) &&
            CanPrompt(true,true,true,false,newer.Tag,null) &&
            !CanPrompt(true,true,true,false,newer.Tag,newer.Tag) && !CanPrompt(true,true,false,false,newer.Tag,null) &&
            !CanPrompt(true,true,true,true,newer.Tag,null) && !CanPrompt(false,true,true,false,newer.Tag,null) &&
            !CanPrompt(true,false,true,false,newer.Tag,null);
    }
    public static QuarkRelease Parse(string json,bool stableOnly=false) {
        var parser=new JavaScriptSerializer { MaxJsonLength=2*1024*1024, RecursionLimit=32 };
        var items=parser.DeserializeObject(json) as object[];
        if(items==null) throw new InvalidDataException("Unexpected release response");
        QuarkRelease best=null;
        foreach(object item in items) {
            var row=item as Dictionary<string,object>;
            object draft,tag,pre;
            if(row==null || !row.TryGetValue("draft",out draft) || !(draft is bool) || (bool)draft ||
               !row.TryGetValue("prerelease",out pre) || !(pre is bool) || !row.TryGetValue("tag_name",out tag) || !(tag is string)) continue;
            string label=(string)tag;
            if(label.Length>80) continue;
            var match=Regex.Match(label,@"\Av?(\d{1,3}\.\d{1,3}\.\d{1,5})(?:-(beta|preview|rc|alpha)(?:[.-]?\d{1,5})?)?\z",RegexOptions.IgnoreCase);
            Version version;
            if(!match.Success || !Version.TryParse(match.Groups[1].Value,out version)) continue;
            bool stable=!(bool)pre && !match.Groups[2].Success;
            if(stableOnly && !stable) continue;
            var candidate=new QuarkRelease{Version=version,Tag=label,Stable=stable}; if(stable) UpdateDownload.ReadAsset(row,candidate);
            if(best==null || version.CompareTo(best.Version)>0 || (version.Equals(best.Version) && stable && !best.Stable)) best=candidate;
        }
        return best;
    }
    public static QuarkRelease Fetch() {
        ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
        var req=(HttpWebRequest)WebRequest.Create(ApiUrl());
        req.Method="GET"; req.UserAgent="Quark/4.1.0"; req.Accept="application/vnd.github+json";
        req.Headers["X-GitHub-Api-Version"]="2022-11-28"; req.AllowAutoRedirect=false;
        req.Timeout=12000; req.ReadWriteTimeout=8000;
        req.AutomaticDecompression=DecompressionMethods.GZip|DecompressionMethods.Deflate;
        using(var response=(HttpWebResponse)req.GetResponse()) {
            if(response.StatusCode!=HttpStatusCode.OK) throw new IOException("GitHub returned "+(int)response.StatusCode);
            using(var stream=response.GetResponseStream())
            using(var data=new MemoryStream()) {
                var timer=System.Diagnostics.Stopwatch.StartNew();
                var buffer=new byte[8192]; int read;
                while((read=stream.Read(buffer,0,buffer.Length))>0) {
                    if(data.Length+read>2*1024*1024 || timer.Elapsed>TimeSpan.FromSeconds(20)) throw new IOException("Release response limit exceeded");
                    data.Write(buffer,0,read);
                }
                return Parse(Encoding.UTF8.GetString(data.ToArray()),true);
            }
        }
    }
}
sealed class ProtectionAlertTracker {
    bool defenderWarning,firewallWarning;
    Dictionary<string,int> knownActive=new Dictionary<string,int>(StringComparer.OrdinalIgnoreCase);
    public bool ObserveProtections(SecurityStatus defender,SecurityStatus firewall) {
        bool alert=(defender.State=="Warning" && !defenderWarning) || (firewall.State=="Warning" && !firewallWarning);
        if(defender.State!="Unknown") defenderWarning=defender.State=="Warning";
        if(firewall.State!="Unknown") firewallWarning=firewall.State=="Warning";
        return alert;
    }
    public bool ObserveThreats(ThreatSnapshot snapshot) {
        var current=new Dictionary<string,int>(StringComparer.OrdinalIgnoreCase);
        for(int i=0;i<snapshot.ActiveNames.Count;i++) {
            string key=snapshot.IdentityAt(i); int count;
            current.TryGetValue(key,out count);
            // Defender IDs identify reported threats; repeated fallback names retain multiplicity.
            current[key]=key.StartsWith("id:",StringComparison.Ordinal)?1:count+1;
        }
        bool alert=false;
        foreach(var entry in current) {
            int previous; knownActive.TryGetValue(entry.Key,out previous);
            if(entry.Value>previous) alert=true;
        }
        if(snapshot.Available && !snapshot.Incomplete) knownActive=current;
        else {
            // An incomplete query cannot establish that a previously reported threat disappeared.
            foreach(var entry in current) {
                int previous; knownActive.TryGetValue(entry.Key,out previous);
                if(entry.Value>previous) knownActive[entry.Key]=entry.Value;
            }
        }
        return alert;
    }
    static ThreatSnapshot Sample(bool available,bool incomplete,params string[] names) {
        var snapshot=new ThreatSnapshot{Available=available,Incomplete=incomplete};
        foreach(string name in names) snapshot.AddActive(name,null);
        return snapshot;
    }
    public static bool SelfTest() {
        var tracker=new ProtectionAlertTracker();
        var good=new SecurityStatus("On","","Good");
        var warning=new SecurityStatus("Off","","Warning");
        var unknown=new SecurityStatus("Unknown","","Unknown");
        if(tracker.ObserveProtections(good,good) || !tracker.ObserveProtections(warning,good) ||
           tracker.ObserveProtections(warning,good) || tracker.ObserveProtections(unknown,good) ||
           tracker.ObserveProtections(warning,good) || tracker.ObserveProtections(good,good) ||
           !tracker.ObserveProtections(warning,good)) return false;
        var a=Sample(true,false,"Example A"); var b=Sample(true,false,"Example B");
        if(!tracker.ObserveThreats(a) || tracker.ObserveThreats(a) ||
            tracker.ObserveThreats(Sample(false,true)) || tracker.ObserveThreats(a) ||
            !tracker.ObserveThreats(b) || tracker.ObserveThreats(b) ||
            tracker.ObserveThreats(Sample(true,false)) || !tracker.ObserveThreats(b)) return false;
        // Incomplete snapshots keep prior observations and notify only for newly observed entries.
        if(!tracker.ObserveThreats(Sample(true,true,"Example C")) ||
            tracker.ObserveThreats(Sample(false,true,"Example C")) ||
            tracker.ObserveThreats(Sample(true,false,"Example B","Example C")) ||
            !tracker.ObserveThreats(Sample(true,false,"Example B","Example B","Example C")) ||
            tracker.ObserveThreats(Sample(true,false,"EXAMPLE B","Example C","Example B"))) return false;
        var idA=new ThreatSnapshot{Available=true};idA.AddActive("Same name",101);
        var idB=new ThreatSnapshot{Available=true};idB.AddActive("Same name",102);
        var idBDuplicate=new ThreatSnapshot{Available=true};idBDuplicate.AddActive("Same name",102);idBDuplicate.AddActive("Same name",102);
        var idRenamed=new ThreatSnapshot{Available=true};idRenamed.AddActive("Renamed",102);
        return tracker.ObserveThreats(idA) && tracker.ObserveThreats(idB) &&
            !tracker.ObserveThreats(idBDuplicate) && !tracker.ObserveThreats(idRenamed) &&
            !tracker.ObserveThreats(Sample(true,false)) && tracker.ObserveThreats(idB);
    }
}