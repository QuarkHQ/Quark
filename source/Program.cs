using System;
using System.IO;
using System.Management;
using System.Diagnostics.Eventing.Reader;
using System.Collections.Generic;
using System.Globalization;
using System.Xml;
using System.Net;
using System.Security.Principal;
using System.Security.Cryptography;
using System.Web.Script.Serialization;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using System.Reflection;

[assembly: AssemblyTitle("Quark")]
[assembly: AssemblyProduct("Quark")]
[assembly: AssemblyVersion("4.2.0.0")]
[assembly: AssemblyFileVersion("4.2.0.0")]
class SecurityStatus {
    public readonly string Label, Detail, State;
    public readonly SecurityStatus[] Profiles;
    public readonly string[] Details;
    public readonly DateTime? QuickScanEndUtc, SignatureUpdatedUtc, FullScanEndUtc;
    public SecurityStatus(string label, string detail, string state, SecurityStatus[] profiles = null, string[] details = null, DateTime? quickScanEndUtc = null, DateTime? signatureUpdatedUtc = null, DateTime? fullScanEndUtc = null) {
        Label=label; Detail=detail; State=state; Profiles=profiles; Details=details; QuickScanEndUtc=quickScanEndUtc; SignatureUpdatedUtc=signatureUpdatedUtc; FullScanEndUtc=fullScanEndUtc;
    }
}
class DefenderScanEvent {
    public readonly int EventId;
    public readonly Guid ScanId;
    public readonly bool IsQuick;
    public readonly DateTime AtUtc;
    public DefenderScanEvent(int eventId,Guid scanId,bool isQuick,DateTime atUtc) {
        EventId=eventId; ScanId=scanId; IsQuick=isQuick; AtUtc=atUtc;
    }
}
class TcpConnectionRow {
    public string Application {get;set;}
    public uint Pid {get;set;}
    public string Remote {get;set;}
    public string Local {get;set;}
    public string Protocol {get;set;}
    public string State {get;set;}
    public ImageSource Icon {get;set;}
    public string Risk {get;set;}
    public string RiskReason {get;set;}
    public string ExecutablePath {get;set;}
    public long ProcessStartTicks {get;set;}
    public DateTime FirstObservedUtc {get;set;}
    public DateTime LastObservedUtc {get;set;}
    public string RiskColor {
        get { return Risk=="High risk"?"#B13845":Risk=="No listing"?"#0D7959":Risk=="Review"||Risk=="Stale match"?"#8D5D08":Risk=="Local only"||Risk=="Non-public"?"#35648D":"#53677A"; }
    }
    public string RiskTint {
        get { return Risk=="High risk"?"#FCE8EB":Risk=="No listing"?"#E4F6EE":Risk=="Review"||Risk=="Stale match"?"#FFF0D5":Risk=="Local only"||Risk=="Non-public"?"#E1EDF8":"#E7EDF4"; }
    }
    public string StateColor {
        get {
            if(State=="Established") return "#0D7959";
            if(State=="Listening" || State=="Connecting" || State=="Time wait") return "#8D5D08";
            if(State=="Closed" || State=="Closing" || State=="Close wait" || State=="FIN wait 1" || State=="FIN wait 2" || State=="Last ACK" || State=="Delete TCB") return "#B13845";
            return "#53677A";
        }
    }
    public string StateTint {
        get {
            if(StateColor=="#0D7959") return "#E4F6EE";
            if(StateColor=="#8D5D08") return "#FFF0D5";
            if(StateColor=="#B13845") return "#FCE8EB";
            return "#E7EDF4";
        }
    }
}
class NetworkSnapshot {
    public readonly List<TcpConnectionRow> Rows=new List<TcpConnectionRow>();
    public bool Ipv4,Ipv6;
    public string Ipv4Error,Ipv6Error;
}
class ThreatSnapshot {
    public bool Available,Incomplete;
    public readonly List<string> ActiveNames=new List<string>();
    readonly Dictionary<int,long> activeIds=new Dictionary<int,long>();
    public void AddActive(string name,long? id) {
        if(id.HasValue && id.Value>0) activeIds[ActiveNames.Count]=id.Value;
        ActiveNames.Add(name);
    }
    public string IdentityAt(int index) {
        long id;
        return activeIds.TryGetValue(index,out id)?"id:"+id.ToString(CultureInfo.InvariantCulture):"name:"+(ActiveNames[index]??"Unnamed threat");
    }
}
class ReputationRange {
    IPAddress address; byte[] addressBytes;
    public IPAddress Address { get { return address; } set { address=value; addressBytes=value==null?null:value.GetAddressBytes(); } }
    public int Prefix;
    public string Id;
    public bool Matches(IPAddress candidate) {
        return MatchesBytes(candidate.GetAddressBytes());
    }
    public bool MatchesBytes(byte[] b) {
        var a=addressBytes; if(a==null || b==null || Prefix<0 || Prefix>a.Length*8) return false;
        if(a.Length!=b.Length) return false;
        int bytes=Prefix/8, bits=Prefix%8;
        for(int i=0;i<bytes;i++) if(a[i]!=b[i]) return false;
        return bits==0 || ((a[bytes]^b[bytes]) & (0xff << (8-bits)))==0;
    }
}
class ReputationFeed {
    readonly List<ReputationRange> ranges=new List<ReputationRange>();
    public readonly IList<ReputationRange> Ranges;
    ReputationRangeIndex index;
    ReputationFeed() { Ranges=ranges.AsReadOnly(); }
    public ReputationRange Find(byte[] bytes) { return index.Find(bytes); }
    public DateTime TimestampUtc;
    public bool Fresh(DateTime now) { return TimestampUtc<=now.AddMinutes(10) && now-TimestampUtc<=TimeSpan.FromHours(26); }
    public static ReputationFeed Parse(string raw,int family,DateTime now) {
        var feed=new ReputationFeed(); var parser=new JavaScriptSerializer();
        bool metadata=false;
        using(var reader=new StringReader(raw)) {
            string line;
            while((line=reader.ReadLine())!=null) {
                if(String.IsNullOrWhiteSpace(line)) continue;
                if(metadata || line.Length>65536) throw new InvalidDataException("Invalid DROP feed.");
                var obj=parser.Deserialize<Dictionary<string,object>>(line);
                object cidr,id,stamp,copyright;
                if(obj.TryGetValue("cidr",out cidr)) {
                    var parts=Convert.ToString(cidr).Split('/'); IPAddress address; int prefix;
                    if(parts.Length!=2 || !IPAddress.TryParse(parts[0],out address) || address.GetAddressBytes().Length!=family ||
                        !Int32.TryParse(parts[1],NumberStyles.None,CultureInfo.InvariantCulture,out prefix) || prefix<=0 || prefix>family*8 ||
                        !obj.TryGetValue("sblid",out id) || String.IsNullOrWhiteSpace(Convert.ToString(id)))
                        throw new InvalidDataException("Invalid DROP range.");
                    if(feed.Ranges.Count>=100000) throw new InvalidDataException("Too many ranges.");
                    feed.ranges.Add(new ReputationRange{Address=address,Prefix=prefix,Id=Convert.ToString(id)});
                } else if(obj.TryGetValue("timestamp",out stamp) && obj.TryGetValue("copyright",out copyright) && !String.IsNullOrWhiteSpace(Convert.ToString(copyright))) {
                    long seconds;
                    if(!Int64.TryParse(Convert.ToString(stamp,CultureInfo.InvariantCulture),out seconds)) throw new InvalidDataException("Invalid timestamp.");
                    feed.TimestampUtc=new DateTime(1970,1,1,0,0,0,DateTimeKind.Utc).AddSeconds(seconds);
                    if(feed.TimestampUtc<now.AddYears(-5) || feed.TimestampUtc>now.AddMinutes(10)) throw new InvalidDataException("Unexpected feed date.");
                    metadata=true;
                } else throw new InvalidDataException("Unrecognized DROP record.");
            }
        }
        if(!metadata || feed.Ranges.Count==0) throw new InvalidDataException("Incomplete DROP feed.");
        feed.index=new ReputationRangeIndex(feed.Ranges,family);
        return feed;
    }
}
class ReputationDatabase {
    public ReputationFeed V4,V6;
    public static readonly string Terms="https://www.spamhaus.org/blocklists/drop-fair-use-policy/";
    const string BaseUrl="https://www.spamhaus.org/drop/drop_v";
    const int MaxBytes=8*1024*1024;
    static string Folder { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"PRAG Secure","Reputation"); } }
    static string Cache { get { return Path.Combine(Folder,"drop.cache"); } }
    static string Attempt { get { return Path.Combine(Folder,"last-attempt.txt"); } }
    public static bool Enabled { get { return File.Exists(Attempt); } }
    public static bool AutoUpdate { get { return Enabled && !File.Exists(Path.Combine(Folder,"paused")); } }
    public static void ToggleAutoUpdate() { Directory.CreateDirectory(Folder); var path=Path.Combine(Folder,"paused"); if(File.Exists(path)) File.Delete(path); else File.WriteAllText(path,"paused"); }
    public static DateTime LastAttempt() {
        try { long ticks; if(Int64.TryParse(File.ReadAllText(Attempt),out ticks)) return new DateTime(ticks,DateTimeKind.Utc); } catch {}
        return DateTime.MinValue;
    }
    public static bool Due(DateTime now) { return now-LastAttempt()>=TimeSpan.FromHours(24); }
    public static ReputationDatabase Load() {
        try {
            if(new FileInfo(Cache).Length>2L*MaxBytes+1024) return null;
            using(var stream=File.OpenRead(Cache)) using(var reader=new BinaryReader(stream)) {
                if(reader.ReadString()!="PRAG-DROP-1") return null;
                var a=reader.ReadString(); var b=reader.ReadString();
                if(stream.Position!=stream.Length) return null;
                return Parse(a,b,DateTime.UtcNow);
            }
        } catch { return null; }
    }
    public static ReputationDatabase Parse(string v4,string v6,DateTime now) {
        return new ReputationDatabase{V4=ReputationFeed.Parse(v4,4,now),V6=ReputationFeed.Parse(v6,16,now)};
    }
    static string Download(int family) {
        ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
        var request=(HttpWebRequest)WebRequest.Create(BaseUrl+family+".json");
        request.Method="GET"; request.UserAgent="Quark/4.2.0"; request.AllowAutoRedirect=false;
        request.Timeout=15000; request.ReadWriteTimeout=15000;
        using(var response=(HttpWebResponse)request.GetResponse()) {
            if(response.StatusCode!=HttpStatusCode.OK || response.ContentLength>MaxBytes) throw new IOException("Feed unavailable.");
            using(var input=response.GetResponseStream()) using(var data=new MemoryStream()) {
                byte[] buffer=new byte[8192]; int read; var timer=Stopwatch.StartNew();
                while((read=input.Read(buffer,0,buffer.Length))>0) {
                    if(data.Length+read>MaxBytes || timer.Elapsed>TimeSpan.FromSeconds(30)) throw new IOException("Feed download limit exceeded.");
                    data.Write(buffer,0,read);
                }
                return new System.Text.UTF8Encoding(false,true).GetString(data.ToArray());
            }
        }
    }
    public static ReputationDatabase Update() {
        Directory.CreateDirectory(Folder);
        using(var guard=new FileStream(Path.Combine(Folder,"update.lock"),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None)) {
            if(!Due(DateTime.UtcNow)) return Load();
            File.WriteAllText(Attempt,DateTime.UtcNow.Ticks.ToString(CultureInfo.InvariantCulture));
            var a=Download(4); var b=Download(6);
            var db=Parse(a,b,DateTime.UtcNow);
            if(!db.V4.Fresh(DateTime.UtcNow) || !db.V6.Fresh(DateTime.UtcNow)) throw new IOException("Source data is outdated.");
            string temp=Cache+".tmp";
            try {
                using(var stream=File.Create(temp)) using(var writer=new BinaryWriter(stream)) { writer.Write("PRAG-DROP-1"); writer.Write(a); writer.Write(b); }
                if(File.Exists(Cache)) File.Replace(temp,Cache,null); else File.Move(temp,Cache);
            } finally { if(File.Exists(temp)) File.Delete(temp); }
            return db;
        }
    }
    public ReputationFeed For(IPAddress ip) { return ip.AddressFamily==System.Net.Sockets.AddressFamily.InterNetwork?V4:V6; }
}
class AppFirewallRow {
    public string Name {get;set;}
    public string Path {get;set;}
    public ImageSource Icon {get;set;}
    public bool Blocked {get;set;}
    public string Status {get { return Blocked?"Block rule":"No Quark rule"; }}
    public string Tint {get { return Blocked?"#FCE8EB":"#E7EDF4"; }}
    public string Color {get { return Blocked?"#B13845":"#53677A"; }}
}
// Only ordinary desktop applications. Never expose arbitrary executable paths,
// system services, security agents or parental-control software to rule editing.
class AppFirewall {
    const string Group="PRAG Secure - App Firewall";
    static readonly Dictionary<string,string> Supported=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase) {
        {"chrome.exe","Google Chrome"},{"firefox.exe","Mozilla Firefox"},{"brave.exe","Brave"},
        {"opera.exe","Opera"},{"msedge.exe","Microsoft Edge"},{"spotify.exe","Spotify"},
        {"vlc.exe","VLC media player"},{"steam.exe","Steam"},{"epicgameslauncher.exe","Epic Games Launcher"},
        {"chatgpt.exe","ChatGPT"},{"discord.exe","Discord"},{"itunes.exe","iTunes"},{"winamp.exe","Winamp"}
    };
    public static bool IsAdministrator() {
        try { using(var identity=WindowsIdentity.GetCurrent()) return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator); }
        catch { return false; }
    }
    public static string SupportedName(string path) {
        try {
            if(String.IsNullOrWhiteSpace(path) || path.StartsWith(@"\\") || !Path.IsPathRooted(path)) return null;
            string full=Path.GetFullPath(path); string name;
            if(!Supported.TryGetValue(Path.GetFileName(full),out name)) return null;
            if(!String.Equals(full,path,StringComparison.OrdinalIgnoreCase)) return null;
            var windows=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if(full.StartsWith(windows.TrimEnd('\\')+"\\",StringComparison.OrdinalIgnoreCase)) return null;
            if(new DriveInfo(Path.GetPathRoot(full)).DriveType!=DriveType.Fixed) return null;
            // Refuse sensitive or system-service installation locations.
            foreach(var token in new[]{"defender","antivirus","security","parental","family safety","monitoring","endpoint protection","system32","syswow64"})
                if(full.IndexOf(token,StringComparison.OrdinalIgnoreCase)>=0) return null;
            return name;
        } catch { return null; }
    }
    static bool SupportedBinary(string path) {
        var name=SupportedName(path);
        if(name==null || !File.Exists(path)) return false;
        try {
            var company=FileVersionInfo.GetVersionInfo(path).CompanyName??"";
            string expected;
            switch(Path.GetFileName(path).ToLowerInvariant()) {
                case "chrome.exe": expected="Google"; break;
                case "firefox.exe": expected="Mozilla"; break;
                case "brave.exe": expected="Brave"; break;
                case "opera.exe": expected="Opera"; break;
                case "msedge.exe": expected="Microsoft"; break;
                case "spotify.exe": expected="Spotify"; break;
                case "vlc.exe": expected="VideoLAN"; break;
                case "steam.exe": expected="Valve"; break;
                case "epicgameslauncher.exe": expected="Epic Games"; break;
                case "chatgpt.exe": expected="OpenAI"; break;
                case "discord.exe": expected="Discord"; break;
                case "itunes.exe": expected="Apple"; break;
                case "winamp.exe": expected="Winamp"; break;
                default: return false;
            }
            return company.IndexOf(expected,StringComparison.OrdinalIgnoreCase)>=0;
        } catch { return false; }
    }
    public static string RuleName(string path) {
        using(var sha=SHA256.Create()) {
            var hash=sha.ComputeHash(System.Text.Encoding.UTF8.GetBytes(path.ToUpperInvariant()));
            return "PRAG App Firewall "+BitConverter.ToString(hash).Replace("-","");
        }
    }
    static void Release(object obj) { if(obj!=null && Marshal.IsComObject(obj)) Marshal.ReleaseComObject(obj); }
    static bool IsOwned(dynamic rule,string path) {
        try {
            return String.Equals((string)rule.Name,RuleName(path),StringComparison.Ordinal) &&
                String.Equals((string)rule.Grouping,Group,StringComparison.Ordinal) &&
                String.Equals((string)rule.ApplicationName,path,StringComparison.OrdinalIgnoreCase) &&
                (int)rule.Direction==2 && (int)rule.Action==0 && (int)rule.Profiles==Int32.MaxValue &&
                (int)rule.Protocol==256 && (bool)rule.Enabled;
        } catch { return false; }
    }
    class RuleFixture {
        public string Name {get;set;}
        public string Grouping {get;set;}
        public string ApplicationName {get;set;}
        public int Direction {get;set;}
        public int Action {get;set;}
        public int Profiles {get;set;}
        public int Protocol {get;set;}
        public bool Enabled {get;set;}
    }
    public static bool OwnershipSelfTest() {
        string path=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"Spotify","spotify.exe");
        var fixture=new RuleFixture{Name=RuleName(path),Grouping=Group,ApplicationName=path,Direction=2,Action=0,Profiles=Int32.MaxValue,Protocol=256,Enabled=true};
        if(!IsOwned(fixture,path) || RuleName(path)!=RuleName(path.ToUpperInvariant())) return false;
        fixture.Grouping="Other software"; if(IsOwned(fixture,path)) return false;
        fixture.Grouping=Group; fixture.Direction=1; if(IsOwned(fixture,path)) return false;
        fixture.Direction=2; fixture.Action=1; if(IsOwned(fixture,path)) return false;
        fixture.Action=0; fixture.Enabled=false; if(IsOwned(fixture,path)) return false;
        return SupportedName(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),"chrome.exe"))==null &&
               SupportedName(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"security","spotify.exe"))==null &&
               SupportedName(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"unknown.exe"))==null;
    }
    public static List<AppFirewallRow> ReadRows() {
        var rows=new Dictionary<string,AppFirewallRow>(StringComparer.OrdinalIgnoreCase);
        foreach(var process in Process.GetProcesses()) {
            using(process) {
                try {
                    string path=process.MainModule.FileName; string name=SupportedName(path);
                    if(name!=null && SupportedBinary(path) && !rows.ContainsKey(path)) rows[path]=new AppFirewallRow{Name=name,Path=path};
                } catch {}
            }
        }
        dynamic policy=null,rules=null;
        try {
            policy=Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2"));
            rules=policy.Rules;
            foreach(dynamic rule in rules) {
                try {
                    if((string)rule.Grouping!=Group) continue;
                    string path=(string)rule.ApplicationName; string name=SupportedName(path);
                    if(name==null || !IsOwned(rule,path)) continue;
                    AppFirewallRow row;
                    if(!rows.TryGetValue(path,out row)) { row=new AppFirewallRow{Name=name,Path=path}; rows[path]=row; }
                    row.Blocked=true;
                } finally { Release(rule); }
            }
        } finally { Release(rules); Release(policy); }
        var result=new List<AppFirewallRow>(rows.Values);
        result.Sort((a,b)=> StringComparer.OrdinalIgnoreCase.Compare(a.Name,b.Name));
        return result;
    }
    public static void Change(string path,bool block) {
        if(!IsAdministrator()) throw new UnauthorizedAccessException("Administrator approval required.");
        if(SupportedName(path)==null || (block && !SupportedBinary(path))) throw new InvalidOperationException("This application is not supported.");
        dynamic policy=null,rules=null,existing=null,created=null;
        try {
            policy=Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2"));
            if((int)policy.LocalPolicyModifyState!=0) throw new InvalidOperationException("Windows policy does not permit local rule changes.");
            rules=policy.Rules;
            string name=RuleName(path);
            // Inspect the rules collection rather than treating all COM failures as missing.
            foreach(dynamic rule in rules) {
                bool keep=false;
                try {
                    if((string)rule.Name==name) {
                        if(existing!=null || !IsOwned(rule,path)) throw new InvalidOperationException("Rule name already exists or was modified.");
                        existing=rule; keep=true;
                    }
                } finally { if(!keep) Release(rule); }
            }
            if(block) {
                if(existing!=null) return;
                created=Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule"));
                created.Name=name; created.Grouping=Group;
                created.Description="User-requested outbound network block for "+SupportedName(path)+". Managed by Quark.";
                created.ApplicationName=path; created.Protocol=256; created.Direction=2;
                created.Profiles=Int32.MaxValue; created.Action=0; created.Enabled=true;
                rules.Add(created);
            } else if(existing!=null) rules.Remove(name);
        } finally { Release(created); Release(existing); Release(rules); Release(policy); }
    }
}
class QuarkPreferences {
    public bool Dark;
    public bool NotifyProtection=true,NotifyScans=true,NotifyUpdates=true,NotifySounds=true;
    public int RefreshSeconds=30;
    public bool Notifications; public bool AutoReleaseChecks=true; public bool HistoryEnabled=true; public bool TrayMode; public bool StartInTray; public bool WelcomeSeen;
    public DateTime LastReleaseAttemptUtc=DateTime.MinValue;
    public string LastWhatsNewVersion="";
    static bool ValidInterval(int value) { return value==0 || value==15 || value==30 || value==60 || value==120; }
    public static QuarkPreferences Parse(string data) {
        var prefs=new QuarkPreferences();
        foreach(string raw in (data ?? "").Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries)) {
            if(raw=="Theme=Dark") prefs.Dark=true;
            if(raw=="Theme=Light") prefs.Dark=false;
            if(raw=="TrayMode=On") prefs.TrayMode=true;
            if(raw=="StartInTray=On") prefs.StartInTray=true;
            if(raw=="WelcomeSeen=On") prefs.WelcomeSeen=true;
            if(raw.StartsWith("WhatsNewSeen=",StringComparison.Ordinal)) {Version seen;if(Version.TryParse(raw.Substring(13),out seen) && seen.Build>=0 && seen.Revision<0)prefs.LastWhatsNewVersion=seen.ToString(3);}
            if(raw=="History=Off") prefs.HistoryEnabled=false;
            if(raw=="Notifications=On") prefs.Notifications=true;
            if(raw=="NotifyProtection=Off")prefs.NotifyProtection=false; if(raw=="NotifyScans=Off")prefs.NotifyScans=false; if(raw=="NotifyUpdates=Off")prefs.NotifyUpdates=false; if(raw=="NotifySounds=Off")prefs.NotifySounds=false;
            if(raw=="OfficialUpdateChecks=Off") prefs.AutoReleaseChecks=false;
            if(raw.StartsWith("OfficialReleaseAttempt=",StringComparison.Ordinal)) { long ticks; if(Int64.TryParse(raw.Substring(23),out ticks) && ticks>=0 && ticks<=DateTime.MaxValue.Ticks) prefs.LastReleaseAttemptUtc=new DateTime(ticks,DateTimeKind.Utc); }
            if(raw.StartsWith("Refresh=",StringComparison.Ordinal)) {
                int n; if(Int32.TryParse(raw.Substring(8),out n) && ValidInterval(n)) prefs.RefreshSeconds=n;
            }
        }
        return prefs;
    }
    public string Serialize() { return "Theme="+(Dark?"Dark":"Light")+Environment.NewLine+"Refresh="+RefreshSeconds+Environment.NewLine+"TrayMode="+(TrayMode?"On":"Off")+Environment.NewLine+"StartInTray="+(StartInTray?"On":"Off")+Environment.NewLine+"WelcomeSeen="+(WelcomeSeen?"On":"Off")+Environment.NewLine+"WhatsNewSeen="+LastWhatsNewVersion+Environment.NewLine+"History="+(HistoryEnabled?"On":"Off")+Environment.NewLine+"Notifications="+(Notifications?"On":"Off")+Environment.NewLine+"NotifyProtection="+(NotifyProtection?"On":"Off")+Environment.NewLine+"NotifyScans="+(NotifyScans?"On":"Off")+Environment.NewLine+"NotifyUpdates="+(NotifyUpdates?"On":"Off")+Environment.NewLine+"NotifySounds="+(NotifySounds?"On":"Off")+Environment.NewLine+"OfficialUpdateChecks="+(AutoReleaseChecks?"On":"Off")+Environment.NewLine+"OfficialReleaseAttempt="+LastReleaseAttemptUtc.Ticks+Environment.NewLine; }
    static string FilePath { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"PRAG Secure","preferences.txt"); } }
    public static QuarkPreferences Load() {
        try { return File.Exists(FilePath) && new FileInfo(FilePath).Length<=4096 ? Parse(File.ReadAllText(FilePath)) : new QuarkPreferences(); }
        catch { return new QuarkPreferences(); }
    }
    public void Save() {
        string file=FilePath;
        Directory.CreateDirectory(Path.GetDirectoryName(file));
        string temporary=file+"."+Guid.NewGuid().ToString("N")+".tmp";
        try {
            File.WriteAllText(temporary,Serialize());
            if(File.Exists(file)) File.Replace(temporary,file,null); else File.Move(temporary,file);
        } finally { if(File.Exists(temporary)) File.Delete(temporary); }
    }
}
partial class Program {
    static Window window;
    static Button refresh;
    static TextBlock summary,updated;
    static bool checking, closing;
    static bool scanRequestRunning, scanAwaitingCompletion;
    static DateTime? lastQuickScanEndUtc, quickScanBeforeRequest;
    static DateTime scanRequestedAtUtc;
    static DispatcherTimer refreshTimer,scanTimer,networkTimer;
    static string currentPage="overview";
    static bool networkChecking, liveUi;
    static bool appFirewallBusy, appFirewallReadable;
    static volatile ReputationDatabase reputation;
    static bool reputationUpdating; static string reputationError;
    const int NetworkRefreshSeconds=5;
    static bool scanPollRunning;
    static DefenderScanEvent observedStart,observedEnd;
    static int RefreshSeconds=30;
    static QuarkPreferences preferences=new QuarkPreferences();
    static ActivityStore activityStore;
    static List<ActivityEntry> historyRows=new List<ActivityEntry>();
    static readonly Dictionary<string,string> lastActivityObservation=new Dictionary<string,string>();
    static string historyFilter="All",historyError,scanHistoryState;
    static string LimitText(string text,int n) { text=(text??"").Replace("\r"," ").Replace("\n"," "); return text.Length>n?text.Substring(0,n):text; }
    static void UpdateHistoryView() {
        var visible=new List<ActivityEntry>();
        string query=Get<TextBox>("HistorySearch").Text.Trim();
        bool attentionOnly=Get<CheckBox>("HistoryAttentionOnly").IsChecked==true;
        foreach(var row in historyRows) if(HistorySearchPolicy.Matches(row,historyFilter,query,attentionOnly)) visible.Add(row);
        Get<ListBox>("HistoryList").ItemsSource=visible;
        Get<TextBlock>("HistoryCount").Text=visible.Count==0?"No matching activity ("+historyRows.Count+" recorded events).":visible.Count+" of "+historyRows.Count+" recorded events";
        Get<TextBlock>("HistoryStatus").Text=historyError!=null?"History unavailable: "+historyError:preferences.HistoryEnabled?"Recording security activity":"Activity recording paused";
        Get<Button>("HistoryPause").Content=preferences.HistoryEnabled?"Pause history":"Resume history";
        foreach(string item in new[]{"All","Protection","Scans","Firewall"}) {
            var b=Get<Button>("History"+item);
            if(item==historyFilter) b.Background=(Brush)new BrushConverter().ConvertFromString("#3579AC");
            else b.SetResourceReference(Button.BackgroundProperty,"ThemeButton");
        }
    }
    static void LoadHistory() {
        if(activityStore!=null) {
            try { historyRows=activityStore.Load(DateTime.UtcNow); historyError=null; }
            catch { historyError="Could not read local history."; }
        }
        if(currentPage=="history" || !liveUi) UpdateHistoryView();
    }
    static void RecordHistory(string category,string key,string severity,string title,string detail,bool dedup) {
        if(!liveUi || !preferences.HistoryEnabled || activityStore==null || closing) return;
        detail=LimitText(detail,260); title=LimitText(title,120);
        string observation=severity+"|"+title+"|"+detail,previous;
        if(dedup && lastActivityObservation.TryGetValue(key,out previous) && previous==observation) return;
        try {
            var now=DateTime.UtcNow;
            historyRows=activityStore.Record(ActivityStore.Make(category,key,severity,title,detail,now),dedup,now);
            if(dedup) lastActivityObservation[key]=observation;
            historyError=null;
        } catch { historyError="Could not save local history."; }
        if(currentPage=="history") UpdateHistoryView();
    }
    static void ToggleHistory() {
        preferences.HistoryEnabled=!preferences.HistoryEnabled;
        lastActivityObservation.Clear(); PersistPreferences(); LoadHistory(); if(preferences.HistoryEnabled)LoadAlerts();else UpdateAlertView();
    }
    static void ClearHistory() {
        if(MessageBox.Show(window,"Clear Quark's local activity history? Windows event logs and protection settings will not be changed.","Clear activity history",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes) return;
        try { activityStore.Clear(); historyRows.Clear(); historyError=null; }
        catch { historyError="Could not clear local history."; }
        UpdateHistoryView();
    }
    static void RecordProtection(string key,string name,SecurityStatus state) {
        if(state==null) return;
        RecordHistory("Protection",key,state.State,name+": "+state.Label,state.Detail,true);
    }
    static void RecordScanState(string status) {
        if(status=="Completed (history)") status="Completed";
        if(status!="Requesting" && status!="Scanning" && status!="Completed" && status!="Stopped" && status!="Not confirmed" && status!="Request unconfirmed") return;
        if(status==scanHistoryState) return;
        scanHistoryState=status;
        string detail=status=="Requesting"?"Quick scan requested through Quark.":status=="Scanning"?"Defender reported a quick scan starting.":status=="Completed"?"Defender reported completion; this does not certify the device is threat-free.":status=="Stopped"?"Defender reported the scan stopped.":"Quark could not confirm the requested scan.";
        RecordHistory("Scans","quick-scan",status=="Completed"?"Good":status=="Not confirmed"||status=="Request unconfirmed"||status=="Stopped"?"Warning":"Info","Quick scan: "+status,detail,false);
    }
    static void SetThemeColor(string name,string value) { window.Resources[name]=(Brush)new BrushConverter().ConvertFromString(value); }
    static void SetStatusColor(TextBlock block,string color) {
        string key=color=="#0D7959"?"ThemeGood":color=="#A65A09"?"ThemeWarning":color=="#B13845"?"ThemeDanger":color=="#64748B"?"ThemeUnknown":"ThemeMuted";
        block.SetResourceReference(TextBlock.ForegroundProperty,key);
    }
    static void ApplyTheme(bool dark) {
        string[] keys={"ThemeCanvas","ThemeCard","ThemeText","ThemeMuted","ThemeSecondary","ThemeUnknown","ThemeBanner","ThemeBorder","ThemeLine","ThemeAlternate","ThemeLink","ThemeGood","ThemeWarning","ThemeDanger","ThemeAccent","ThemeSelected","ThemeButton","ThemeHover","ThemeHero","ThemeHeroIcon","ThemeNavSelected"};
        string[] light={"#F3F6FA","#FFFFFF","#16304B","#53677A","#456078","#64748B","#E4EDF7","#DDE5EE","#E5EBF2","#F7F9FC","#35648D","#0D7959","#A65A09","#B13845","#053262","#D6E5F4","#053262","#16497C","#053262","#214A77","#B9CEE5"};
        string[] navy={"#0D1C30","#11243B","#F3F7FF","#C3D6EB","#ABC9E6","#B5C8DC","#1C3D65","#29425D","#29425D","#172D46","#A9D6FF","#75E2B0","#FFD184","#FF9CA7","#72B9EF","#233F60","#285A88","#326C9F","#1C3D65","#2B5078","#315779"};
        for(int i=0;i<keys.Length;i++) SetThemeColor(keys[i],(dark?navy:light)[i]);
        window.SetResourceReference(Window.BackgroundProperty,"ThemeCanvas");
        UpdatePreferenceControls();
    }
    static string RefreshPreferenceLabel() { return RefreshSeconds==0?"Manual only":RefreshSeconds+"s"; }
    static void UpdatePreferenceControls() {
        Get<TextBlock>("ThemeStatus").Text=preferences.Dark?"Navy dark theme selected":"Light theme selected";
        var accent=(Brush)new BrushConverter().ConvertFromString("#3579AC");
        foreach(string name in new[]{"LightTheme","DarkTheme","Refresh15","Refresh30","Refresh60","Refresh120","RefreshManual"}) Get<Button>(name).SetResourceReference(Button.BackgroundProperty,"ThemeButton");
        Get<Button>(preferences.Dark?"DarkTheme":"LightTheme").Background=accent;
        string refreshName=RefreshSeconds==0?"RefreshManual":"Refresh"+RefreshSeconds;
        Get<Button>(refreshName).Background=accent;
        Get<TextBlock>("RefreshStatus").Text="Selected: "+RefreshPreferenceLabel()+" | Network refresh: 5s while open";
    }
    static void PersistPreferences() {
        try { preferences.Save(); Get<TextBlock>("PreferenceStatus").Text="Preferences saved locally on this device."; }
        catch { Get<TextBlock>("PreferenceStatus").Text="Applied for this session. Preferences could not be saved."; }
    }
    static void ChooseTheme(bool dark) {
        preferences.Dark=dark; ApplyTheme(dark); PersistPreferences();
    }
    static void SetRefreshInterval(int seconds,bool save) {
        RefreshSeconds=seconds; preferences.RefreshSeconds=seconds;
        refreshTimer.Stop();
        refreshTimer.Interval=TimeSpan.FromSeconds(seconds==0?30:seconds);
        ScheduleNextRefresh();
        int suffix=updated.Text.IndexOf("  |  Auto-refresh: ",StringComparison.Ordinal);
        if(suffix>=0) { updated.Text=updated.Text.Substring(0,suffix)+"  |  Auto-refresh: "+RefreshPreferenceLabel(); SyncUpdated(); }
        UpdatePreferenceControls();
        if(save) PersistPreferences();
    }
    static void ToggleReputationPreference() {
        try { if(ReputationDatabase.Enabled) ReputationDatabase.ToggleAutoUpdate(); ShowReputationStatus(); }
        catch { Get<TextBlock>("ReputationStatus").Text="Could not change update preference."; Get<TextBlock>("SettingsReputationStatus").Text="Could not change update preference."; }
    }
    static QuarkNotificationIcon notifier;
    static System.Windows.Forms.ContextMenuStrip trayMenu;
    static System.Windows.Forms.ToolStripMenuItem trayHideItem;
    static bool trayHidden,exitRequested,elevatedSession;
    static int networkGeneration;
    static WindowState preTrayState=WindowState.Normal;
    static string trayProtectionText="Waiting for Windows";
    static bool CanHideToTray() { return TrayPolicy.CanHide(preferences.TrayMode,notifier!=null,elevatedSession,exitRequested||closing); }
        static void UpdateStandardModeControls(bool admin) {
        foreach(string name in new[]{"ReturnStandardFirewall","ReturnStandardTray"}) {
            var button=Get<Button>(name);
            button.Visibility=admin?Visibility.Visible:Visibility.Collapsed;
            button.IsEnabled=StandardModePolicy.CanReturn(admin,appFirewallBusy,closing||exitRequested);
        }
    }
    static void UpdateTrayControls() {
        UpdateStandardModeControls(elevatedSession);
        Get<Button>("ToggleTrayMode").Content=preferences.TrayMode?"Disable tray mode":"Enable tray mode";
        Get<Button>("ToggleTrayMode").IsEnabled=!elevatedSession;
        Get<Button>("HideToTray").IsEnabled=CanHideToTray();
        if(trayHideItem!=null) trayHideItem.Enabled=CanHideToTray() && !trayHidden;
        Get<TextBlock>("TrayStatus").Text=elevatedSession?"Tray mode is disabled in administrator mode. Return to standard mode to resume background monitoring.":
          !preferences.TrayMode?"Off - closing Quark exits the app.":
          notifier==null?"Enabled, but the tray is unavailable. Closing exits Quark.":
          "On - close or hide the window, then reopen Quark or choose Exit Quark from the tray menu.";
        if(notifier!=null) notifier.Text="Quark - "+trayProtectionText+(trayHidden?" (background)":"");
        if(liveUi) UpdateStartupControls();
    }
    static WelcomeStartup GetWelcomeStartup() {
        if(elevatedSession || !StartupSupport.Installed()) return WelcomeStartup.Unavailable;
        try {
            if(StartupSupport.Registered()) return WelcomeStartup.Registered;
            return StartupSupport.Registration()==null?WelcomeStartup.Available:WelcomeStartup.ExistingEntry;
        } catch { return WelcomeStartup.Unavailable; }
    }
    static void ShowWelcome(bool firstRun) {
        if(closing || trayHidden) return;
        try {
            var state=firstRun?GetWelcomeStartup():WelcomeStartup.TutorialOnly;
            var dialog=new WelcomeDialog(window,state,()=>{
                if(elevatedSession || !StartupSupport.Installed() || StartupSupport.Registration()!=null)
                    throw new InvalidOperationException("Startup is unavailable or already registered.");
                StartupSupport.Enable();
            });
            dialog.Owner=window;
            dialog.ShowDialog();
            if(firstRun) { preferences.WelcomeSeen=true; PersistPreferences(); UpdateStartupControls(); }
        } catch { /* The optional guide must not prevent Quark opening. */ }
    }
    static void UpdateStartupControls() {
        var toggle=Get<Button>("ToggleStartup");
        var mode=Get<Button>("ToggleStartInTray");
        var status=Get<TextBlock>("StartupStatus");
        bool installed=StartupSupport.Installed();
        try {
            string registration=StartupSupport.Registration();
            bool enabled=StartupSupport.Registered();
            toggle.Content=registration!=null?"Remove startup registration":"Enable Windows startup";
            toggle.IsEnabled=!elevatedSession && (installed || registration!=null);
            mode.Content=preferences.StartInTray?"Open window at startup":"Start in system tray";
            mode.IsEnabled=!elevatedSession && enabled && CanHideToTray();
            status.Text=elevatedSession?"Change startup from a normal Quark session.":
                enabled?"Registered for this Windows account. Windows Startup Apps may override this setting. "+
                    (preferences.StartInTray && CanHideToTray()?"Starts in the system tray.":"Opens the window."):
                registration!=null?"An older or different startup entry exists. Remove it before enabling startup again.":
                installed?"Off - Quark will not automatically start at sign-in.":"Startup is available after installing Quark.";
        } catch {
            toggle.IsEnabled=false; mode.IsEnabled=false; status.Text="Windows startup registration could not be read.";
        }
    }
    static void ToggleStartup() {
        if(elevatedSession) return;
        try {
            if(StartupSupport.Registration()!=null) StartupSupport.Disable();
            else StartupSupport.Enable();
            UpdateStartupControls();
        } catch(Exception) { Get<TextBlock>("StartupStatus").Text="Windows startup registration could not be changed. Check Windows Startup Apps."; }
    }
    static void ToggleStartInTray() {
        if(elevatedSession || !CanHideToTray()) return;
        try {
            if(!StartupSupport.Registered()) return;
            preferences.StartInTray=!preferences.StartInTray;
            PersistPreferences(); UpdateStartupControls();
        } catch { Get<TextBlock>("StartupStatus").Text="Could not read Windows startup registration."; }
    }
    static bool ShouldStartInTray(string[] args) {
        try { return StartupSupport.ShouldHide(args.Length==1 && args[0]=="--startup",preferences.StartInTray,StartupSupport.Registered(),CanHideToTray()); }
        catch { return false; }
    }
    static void HideTrayWindow() {
        if(!CanHideToTray() || trayHidden) return;
        preTrayState=window.WindowState==WindowState.Maximized?WindowState.Maximized:WindowState.Normal;
        trayHidden=true; networkGeneration++;
        networkTimer.Stop(); connectionTracker.Reset(); networkRows.Clear(); connectionDetailsOpen=false; RefilterConnections();
        try { window.Hide(); } catch { trayHidden=false; if(currentPage=="network") RefreshNetwork(); }
        UpdateTrayControls();
    }
    static void RestoreTrayWindow() {
        if(closing || exitRequested) return;
        bool wasHidden=trayHidden;
        trayHidden=false;
        if(!window.IsVisible) window.Show();
        if(wasHidden) window.WindowState=preTrayState;
        else if(window.WindowState==WindowState.Minimized) window.WindowState=WindowState.Normal;
        window.Activate();
        UpdateTrayControls();
        if(wasHidden && liveUi)window.Dispatcher.BeginInvoke(new Action(()=>ShowWhatsNew(true)));
        if(wasHidden && liveUi && currentPage=="alerts") UpdateAlertView();
        if(wasHidden && liveUi && currentPage=="network") {
            RefreshNetwork();
            if(ReputationDatabase.AutoUpdate && ReputationDatabase.Due(DateTime.UtcNow)) UpdateReputation();
        }
    }
    static void ToggleTrayMode() {
        if(elevatedSession) return;
        preferences.TrayMode=!preferences.TrayMode;
        if(!preferences.TrayMode) preferences.StartInTray=false;
        ConfigureNotifications(); PersistPreferences();
    }
    static void ExitQuark() { exitRequested=true; window.Close(); }
    static void HandleTrayClosing(object sender,System.ComponentModel.CancelEventArgs e) {
        if(CanHideToTray()) { e.Cancel=true; TrayDispatch(HideTrayWindow); }
    }
    static int TestTrayLifecycle() {
        string suffix="Test."+Guid.NewGuid().ToString("N");
        using(var signal=new System.Threading.ManualResetEvent(false))
        using(var first=new QuarkInstance()) {
            if(!first.Acquire(false,suffix)) return 85;
            first.Listen(()=>signal.Set());
            bool duplicate=Task.Run(()=>{using(var second=new QuarkInstance()) return second.Acquire(false,suffix);}).Result;
            if(duplicate || !signal.WaitOne(2000)) return 86;
        }
        preferences.TrayMode=true; preferences.Notifications=false;
        elevatedSession=false;
        ConfigureNotifications(command=>false);
        if(CanHideToTray() || notifier!=null) return 87;
        ConfigureNotifications(command=>true);
        try {
            if(!CanHideToTray() || trayMenu==null || trayMenu.Items.Count!=5) return 87;
            window.ShowInTaskbar=false; window.WindowStartupLocation=WindowStartupLocation.Manual;
            window.Left=-10000; window.Top=-10000;
            window.Closing+=HandleTrayClosing;
            window.Show();
            refreshTimer.Start(); networkTimer.Start();
            window.Close();
            var frame=new DispatcherFrame();
            window.Dispatcher.BeginInvoke(DispatcherPriority.Background,new Action(()=>frame.Continue=false));
            Dispatcher.PushFrame(frame);
            if(window.IsVisible || !trayHidden || networkTimer.IsEnabled || !refreshTimer.IsEnabled) return 88;
            RestoreTrayWindow();
            if(!window.IsVisible || trayHidden) return 89;
            preferences.TrayMode=false; ConfigureNotifications();
            if(notifier!=null || CanHideToTray()) return 90;
            ExitQuark();
            if(window.IsVisible) return 91;
            return 0;
        } finally { refreshTimer.Stop(); networkTimer.Stop(); scanTimer.Stop(); CloseNotifier(); }
    }
    static void TrayDispatch(Action action) {
        if(!closing) window.Dispatcher.BeginInvoke(new Action(()=>{if(!closing) action();}));
    }
    static System.Drawing.Icon notificationIcon;
    static ProtectionAlertTracker alertTracker=new ProtectionAlertTracker();
    static string previousProtectionState,previousThreatState;
    static DispatcherTimer releaseTimer;
    static bool releaseChecking,releaseDownloading,releaseCheckFailed;
    static string notifiedReleaseTag, displayedUpdateTag;
    static QuarkRelease availableUpdate;
    static bool lastNotificationWasUpdate,notificationTestPending;
    static DispatcherTimer notificationTestTimer;
    static void SetNotificationTestStatus(string message) {
        var text=Get<TextBlock>("NotificationTestStatus"); text.Text=message??"";
        text.Visibility=String.IsNullOrEmpty(message)?Visibility.Collapsed:Visibility.Visible;
    }
    static void FinishNotificationTest(string message) {
        if(notificationTestTimer!=null) notificationTestTimer.Stop();
        notificationTestPending=false;
        if(!closing) {SetNotificationTestStatus(message); UpdateNotificationControls();}
    }
    static void StartNotificationTest() {
        if(notificationTestPending) return;
        if(WindowsNotificationsOff()) {FinishNotificationTest("Windows notifications appear to be disabled. Enable them in Windows Settings and retry.");return;}
        if(!preferences.Notifications || notifier==null) {FinishNotificationTest("Test unavailable: enable notifications first."); return;}
        string hint=NotificationReadiness.InterruptionHint(NotificationReadiness.Query());
        if(hint!=null) {FinishNotificationTest(hint+" No test notification was sent.");return;}
        notificationTestPending=true;
        SetNotificationTestStatus("Test requested. Waiting up to 10 seconds for Windows to report display...");
        UpdateNotificationControls();
        if(notificationTestTimer==null) {
            notificationTestTimer=new DispatcherTimer {Interval=TimeSpan.FromSeconds(10)};
            notificationTestTimer.Tick+=(s,e)=>FinishNotificationTest("No display confirmation received from Windows. Check Windows notification settings and Do Not Disturb, then retry. This does not prove the alert was blocked.");
        }
        notificationTestTimer.Start();
        if(!Notify("Quark test notification","This is a test of Windows notification delivery.",false,false,true))
            FinishNotificationTest("Quark could not submit the test notification to Windows.");
    }
    static void UpdateNotificationControls() {
        UpdateNotificationWarning();
        Get<Button>("ToggleNotifications").Content=preferences.Notifications?"Disable notifications":"Enable notifications";
        Get<Button>("TestNotification").IsEnabled=preferences.Notifications && notifier!=null && !notificationTestPending;
        Get<TextBlock>("NotificationStatus").Text=preferences.Notifications
            ? (notifier!=null?"On - while Quark is open. Windows notification settings control delivery.":"Enabled, but Windows notifications are unavailable.")
            : "Off - no Windows alerts from Quark";
    }
    static bool WindowsNotificationsOff() {
        try {
            object value=Microsoft.Win32.Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\PushNotifications","ToastEnabled",null);
            return value is int && (int)value==0;
        } catch {return false;}
    }
    static void UpdateNotificationWarning(bool? windowsOffOverride=null) {
        var card=Get<Border>("NotificationWarning");
        var action=Get<Button>("NotificationWarningAction");
        var text=Get<TextBlock>("NotificationWarningText");
        bool windowsOff=windowsOffOverride??WindowsNotificationsOff();
        bool off=!preferences.Notifications;
        card.Visibility=off || windowsOff || notifier==null?Visibility.Visible:Visibility.Collapsed;
        text.Text=off?"Quark notifications are off. You may miss security alerts and update notices.":windowsOff?"Windows appears to have notifications turned off. You may miss Quark alerts.":"Quark could not initialize Windows notifications. Check your Windows notification settings.";
        action.Content=off?"Enable notifications":"Windows settings";
    }
    static void NotificationWarningAction() {
        if(!preferences.Notifications){ToggleNotifications();return;}
        try {Process.Start(new ProcessStartInfo("ms-settings:notifications"){UseShellExecute=true});}catch {}
    }
    static void ConfigureNotifications(Func<uint,bool> shellTest=null) {
        bool needed=preferences.Notifications || (preferences.TrayMode && !elevatedSession);
        if(needed && notifier==null) {
            try {
                notificationIcon=System.Drawing.Icon.ExtractAssociatedIcon(Assembly.GetExecutingAssembly().Location);
                trayMenu=new System.Windows.Forms.ContextMenuStrip();
                trayMenu.Items.Add("Open Quark",null,(s,e)=>TrayDispatch(RestoreTrayWindow));
                trayMenu.Items.Add("Refresh protection status",null,(s,e)=>TrayDispatch(()=>StartCheck(null,EventArgs.Empty)));
                trayHideItem=(System.Windows.Forms.ToolStripMenuItem)trayMenu.Items.Add("Hide to tray",null,(s,e)=>TrayDispatch(HideTrayWindow));
                trayMenu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
                trayMenu.Items.Add("Exit Quark",null,(s,e)=>TrayDispatch(ExitQuark));
                notifier=new QuarkNotificationIcon(shellTest) { Text="Quark", Icon=notificationIcon??System.Drawing.SystemIcons.Information, ContextMenuStrip=trayMenu };
                notifier.Visible=true;
                notifier.DoubleClick+=(s,e)=>TrayDispatch(RestoreTrayWindow);
                notifier.BalloonTipShown+=(s,e)=>TrayDispatch(()=>{
                    if(notificationTestPending && Object.ReferenceEquals(s,notifier))
                        FinishNotificationTest("Windows reported a notification was displayed. If you did not see the test alert, check Notification Center or Windows notification settings.");
                });
                notifier.BalloonTipClicked+=(s,e)=>TrayDispatch(()=>{ bool update=lastNotificationWasUpdate; lastNotificationWasUpdate=false; RestoreTrayWindow(); if(update) OpenUpdateSettings(); });
            } catch { CloseNotifier(); }
        } else if(!needed) CloseNotifier();
        UpdateNotificationControls(); UpdateTrayControls();
    }
    static void CloseNotifier() {
        if(notificationTestPending) FinishNotificationTest("Notification test ended because the tray notification service was closed.");
        if(notifier!=null) { notifier.Visible=false; notifier.Dispose(); notifier=null; }
        if(notificationIcon!=null) { notificationIcon.Dispose(); notificationIcon=null; }
        if(trayMenu!=null) { trayMenu.Dispose(); trayMenu=null; trayHideItem=null; }
    }
    static bool Notify(string title,string message,bool warning,bool update=false,bool test=false) {
        if(!liveUi || closing)return false;
        if(!test)CaptureAlert(title,message,warning,update);
        if(!preferences.Notifications || notifier==null || (!test && !CategoryEnabled(CategoryForAlert(title,update))))return false;
        if(!test && notificationTestPending) FinishNotificationTest("Another Quark alert was requested; test result is inconclusive. Please try again.");
        try { if(!notifier.ShowAlert(title,message,warning,!preferences.NotifySounds)) return false; lastNotificationWasUpdate=update; return true; }
        catch { Get<TextBlock>("NotificationStatus").Text="Windows could not display the notification."; return false; }
    }
    static void ToggleNotifications() {
        if(notificationTestPending) FinishNotificationTest("Notification test canceled.");
        SetNotificationTestStatus(null);
        preferences.Notifications=!preferences.Notifications;
        ConfigureNotifications(); PersistPreferences(); NotifyAvailableUpdate();
    }
    static void UpdateReleaseControls() {
        Get<Button>("CheckForUpdates").IsEnabled=!releaseChecking && !releaseDownloading;
        Get<Button>("ToggleAutoUpdateCheck").IsEnabled=!releaseChecking && !releaseDownloading;
        Get<Button>("ToggleAutoUpdateCheck").Content=preferences.AutoReleaseChecks?"Disable automatic checks":"Enable automatic checks";
        var get=Get<Button>("GetAvailableUpdate");
        get.Visibility=availableUpdate!=null?Visibility.Visible:Visibility.Collapsed;
                bool canDownload=CanOpenUpdate(availableUpdate);
        get.Content=releaseDownloading?"Downloading...":canDownload?"Install update":"Review on GitHub";
        get.IsEnabled=!releaseChecking && !releaseDownloading && availableUpdate!=null;
        Get<Border>("UpdateBanner").Visibility=availableUpdate!=null?Visibility.Visible:Visibility.Collapsed;
        Get<TextBlock>("UpdateBannerTitle").Text=availableUpdate!=null?"Quark "+availableUpdate.Tag+" is available":"Update available";
        Get<TextBlock>("UpdateBannerDetail").Text=releaseDownloading?"Downloading and verifying the installer...":canDownload?"Quark will open setup and close after the download.":elevatedSession?"Return to standard mode to update.":"Review this release on GitHub.";
        var banner=Get<Button>("UpdateBannerAction");
        banner.Content=releaseDownloading?"Downloading...":canDownload?"Update":"Review";
        banner.IsEnabled=get.IsEnabled;
        Get<Button>("OpenReleasePage").Visibility=Visibility.Visible; Get<Button>("OpenReleasePage").IsEnabled=!releaseDownloading;
    }
    static void ToggleReleaseChecks() {
        preferences.AutoReleaseChecks=!preferences.AutoReleaseChecks;
        Get<TextBlock>("UpdateStatus").Text=preferences.AutoReleaseChecks?"Startup and daily checks enabled while Quark is open.":"Automatic checks disabled. Manual checks remain available.";
        UpdateReleaseControls(); PersistPreferences();
        if(preferences.AutoReleaseChecks) CheckUpdates(false,true);
    }
    static void OpenUpdateSettings() {
        SelectPage("settings");
        window.Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Loaded,new Action(()=>Get<TextBlock>("SoftwareUpdatesHeading").BringIntoView()));
    }
    static void NotifyAvailableUpdate() {
        if(availableUpdate!=null && notifiedReleaseTag!=availableUpdate.Tag){notifiedReleaseTag=availableUpdate.Tag;Notify("Quark update available","Version "+availableUpdate.Tag+" is available. Open Quark Settings to review.",false,true);}
    }
    static void PromptAvailableUpdate(bool startup) {
        if(!ReleaseSupport.CanPrompt(startup,preferences.AutoReleaseChecks,window.IsVisible && !trayHidden,elevatedSession,availableUpdate==null?null:availableUpdate.Tag,displayedUpdateTag)) return;
        displayedUpdateTag=availableUpdate.Tag;
        if(MessageBox.Show(window,"Quark "+availableUpdate.Tag+" is available. Would you like to review the update in Settings? Nothing will be installed automatically.","Quark update available",MessageBoxButton.YesNo,MessageBoxImage.Information,MessageBoxResult.Yes)==MessageBoxResult.Yes) OpenUpdateSettings();
    }
    static async void CheckUpdates(bool manual,bool startup=false) {
        if(releaseChecking || releaseDownloading || closing) return;
        DateTime now=DateTime.UtcNow;
        TimeSpan elapsed=now-preferences.LastReleaseAttemptUtc;
        if(!ReleaseSupport.CanCheck(preferences.AutoReleaseChecks,manual,startup,elapsed)) { if(manual) Get<TextBlock>("UpdateStatus").Text="Please wait one minute between manual checks."; return; }
        preferences.LastReleaseAttemptUtc=now; PersistPreferences(); releaseChecking=true; UpdateReleaseControls();
        var status=Get<TextBlock>("UpdateStatus"); status.Text="Checking published GitHub releases...";
        try {
            var release=await Task.Run(()=>ReleaseSupport.Fetch());
            if(closing) return;
            releaseCheckFailed=false;
            var actual=Assembly.GetExecutingAssembly().GetName().Version;
            var current=new Version(actual.Major,actual.Minor,actual.Build);
            availableUpdate=null;
            if(release==null) status.Text="No compatible published release tags were found.";
            else if(release.IsNewer(current,false)) {
                availableUpdate=release;
                status.Text="New release available: "+release.Tag+". "+(CanOpenUpdate(release)?"Install the update or review the release.":"Review the release before installing."); UpdateReleaseControls();
                NotifyAvailableUpdate(); PromptAvailableUpdate(startup);
            } else status.Text="No newer compatible release found. Latest published tag: "+release.Tag+".";
        } catch(WebException ex) {
            if(closing) return; availableUpdate=null;
            var response=ex.Response as HttpWebResponse;
            if(response!=null) {
                int code=(int)response.StatusCode; response.Dispose();
                status.Text=code==404?"Repository not found or not public.":(code==403 || code==429)?"GitHub rate limit or access restriction. Try later.":"GitHub returned HTTP "+code+".";
            } else status.Text="Update check could not connect to GitHub.";
            if(manual || !releaseCheckFailed)Notify("Quark update check failed",status.Text,true,true); releaseCheckFailed=true;
        } catch { if(!closing) { availableUpdate=null; status.Text="Update check could not read a compatible response."; if(manual || !releaseCheckFailed)Notify("Quark update check failed",status.Text,true,true); releaseCheckFailed=true; } }
        finally { releaseChecking=false; if(!closing) UpdateReleaseControls(); }
    }
    static Version CurrentReleaseVersion(){return new Version(Assembly.GetExecutingAssembly().GetName().Version.ToString(3));}
    static bool UpdateHandoffBusy(){return appFirewallBusy || scanRequestRunning || scanAwaitingCompletion;}
    static bool CanOpenUpdate(QuarkRelease release){
        return UpdateDownload.CanHandoff(release,CurrentReleaseVersion(),StartupSupport.Installed(),elevatedSession,false);
    }
    static async void OpenAvailableUpdate() {
        if(availableUpdate==null || releaseChecking || releaseDownloading || closing)return;
        var release=availableUpdate;
        if(CanOpenUpdate(release)){
            if(UpdateHandoffBusy()){
                MessageBox.Show(window,"Wait for the current scan or firewall change to finish before updating.","Quark update");
                return;
            }
            if(MessageBox.Show(window,"Download Quark "+release.Tag+" from QuarkHQ's official GitHub release, verify its checksum, then open the normal installer and close Quark? The installer is not authenticated by a publisher signature; review Windows security prompts before continuing.","Install update",MessageBoxButton.YesNo,MessageBoxImage.Information,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
            if(closing || !Object.ReferenceEquals(release,availableUpdate) || releaseChecking || releaseDownloading || !CanOpenUpdate(release) || UpdateHandoffBusy())return;
            var status=Get<TextBlock>("UpdateStatus");
            string path=null;
            releaseDownloading=true;status.Text="Downloading and verifying the official installer...";UpdateReleaseControls();
            Notify("Quark update download","Downloading and verifying the official installer.",false,true);
            try {
                path=UpdateDownload.StageLocation(release);
                await Task.Run(()=>UpdateDownload.Save(release,path));
                if(closing)return;
                if(!CanOpenUpdate(release) || UpdateHandoffBusy() || trayHidden || !window.IsVisible){
                    status.Text="Installer downloaded. Setup was not opened because Quark is busy or hidden. Saved to: "+path;
                    Notify("Quark update downloaded","Setup was not opened. Review the saved installer in Settings.",false,true);
                    return;
                }
                status.Text="Opening the verified installer...";
                if(!UpdateDownload.OpenVerified(release,path)){
                    status.Text="Setup could not be opened or verified. Quark is still running.";
                    Notify("Quark update failed",status.Text,true,true);return;
                }
                // Launch first so a cancelled/blocked launch does not close Quark; the visible wizard waits for user action.
                ExitQuark();
            } catch {
                if(!closing){
                    status.Text="Update could not be downloaded, verified or opened. Quark is still running. Try again or review GitHub.";
                    Notify("Quark update failed",status.Text,true,true);
                }
            } finally {releaseDownloading=false;if(!closing)UpdateReleaseControls();}
            return;
        }
        try {Process.Start(new ProcessStartInfo(ReleaseSupport.ReleasePage(release)){UseShellExecute=true});}
        catch {Get<TextBlock>("UpdateStatus").Text="Could not open the release page.";}
    }
    static void OpenReleasePage() {
        try { Process.Start(new ProcessStartInfo(ReleaseSupport.Page()){UseShellExecute=true}); }
        catch { Get<TextBlock>("UpdateStatus").Text="Could not open the release page."; }
    }
    static void ConfigureAutoRefresh() {
        refreshTimer = new DispatcherTimer {Interval=TimeSpan.FromSeconds(RefreshSeconds==0?30:RefreshSeconds)};
        refreshTimer.Tick+=StartCheck;
        scanTimer = new DispatcherTimer {Interval=TimeSpan.FromSeconds(2)};
        scanTimer.Tick+=PollScanEvents;
        networkTimer=new DispatcherTimer {Interval=TimeSpan.FromSeconds(NetworkRefreshSeconds)};
        networkTimer.Tick+=(s,e)=>{ if(trayHidden) return; RefreshNetwork(); if(ReputationDatabase.AutoUpdate && ReputationDatabase.Due(DateTime.UtcNow)) UpdateReputation(); };
    }
    static void ScheduleNextRefresh() {
        if(!closing && !checking && RefreshSeconds>0) {
            refreshTimer.Stop();
            refreshTimer.Start();
        }
    }
    static SecurityStatus Unknown(string detail) { return new SecurityStatus("Unknown", detail, "Unknown"); }
    static string ReadField(ManagementObject obj,string name,bool isDate) {
        try {
            object value=obj[name];
            if(value==null || String.IsNullOrWhiteSpace(value.ToString())) return "Not recorded";
            if(!isDate) return value.ToString();
            return ManagementDateTimeConverter.ToDateTime(value.ToString()).ToString("dd MMM yyyy, HH:mm");
        } catch { return "Unknown"; }
    }
    static DateTime? ReadDateUtc(ManagementObject obj,string name) {
        try {
            object value=obj[name];
            if(value==null || String.IsNullOrWhiteSpace(value.ToString())) return null;
            return ManagementDateTimeConverter.ToDateTime(value.ToString()).ToUniversalTime();
        } catch { return null; }
    }
    static string StartDefenderQuickScan() {
        // Request a local Quick Scan through Defender's documented WMI API.
        // No elevation, configuration changes, exclusions or separate scanner.
        try {
            using(var scanner=new ManagementClass(@"root\Microsoft\Windows\Defender","MSFT_MpScan",null))
            using(var parameters=scanner.GetMethodParameters("Start")) {
                parameters["ScanType"]=(byte)1;
                using(var result=scanner.InvokeMethod("Start",parameters,null)) {
                    if(result==null || result["ReturnValue"]==null)
                        return String.Empty; // The provider may leave ReturnValue absent even after it actually scans.
                    uint code=Convert.ToUInt32(result["ReturnValue"]);
                    if(code!=0)
                        return "Defender could not accept the request (code 0x"+code.ToString("X8")+"). Check Windows Security.";
                    return null;
                }
            }
        } catch(UnauthorizedAccessException) {
            return "Windows did not authorize this scan request. Open Windows Security.";
        } catch(ManagementException ex) {
            if(ex.ErrorCode==ManagementStatus.AccessDenied)
                return "Windows did not authorize this scan request. Open Windows Security.";
            return "Defender's scan service is unavailable ("+ex.ErrorCode+"). Check Windows Security.";
        } catch(System.Runtime.InteropServices.COMException ex) {
            if(unchecked((uint)ex.ErrorCode)==0x80070005)
                return "Windows did not authorize this scan request. Open Windows Security.";
            return "Windows could not confirm the scan request. Check Windows Security.";
        } catch {
            return "Windows could not confirm the scan request. Check Windows Security.";
        }
    }
    static DefenderScanEvent ParseScanEvent(int eventId,DateTime atUtc,string xml) {
        try {
            var doc=new XmlDocument {XmlResolver=null};
            doc.LoadXml(xml);
            string id=null, kind=null, index=null;
            foreach(XmlNode node in doc.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']")) {
                var attr=node.Attributes["Name"];
                if(attr==null) continue;
                if(attr.Value=="Scan ID") id=node.InnerText;
                else if(attr.Value=="Scan Parameters Index") index=node.InnerText;
                else if(attr.Value=="Scan Parameters") kind=node.InnerText;
            }
            Guid scanId;
            if(!Guid.TryParse(id,out scanId)) return null;
            bool quick=index=="1" || (String.IsNullOrEmpty(index) && String.Equals(kind,"Quick Scan",StringComparison.OrdinalIgnoreCase));
            return new DefenderScanEvent(eventId,scanId,quick,atUtc);
        } catch { return null; }
    }
    static List<DefenderScanEvent> ReadScanEvents(DateTime sinceUtc) {
        // Read only local Defender scan lifecycle records. No path or account information is retained.
        try {
            const string log="Microsoft-Windows-Windows Defender/Operational";
            string since=sinceUtc.ToString("yyyy-MM-ddTHH:mm:ss.fffZ",CultureInfo.InvariantCulture);
            string xpath="*[System[(EventID=1000 or EventID=1001 or EventID=1002) and TimeCreated[@SystemTime >= '"+since+"']]]";
            var query=new EventLogQuery(log,PathType.LogName,xpath){ReverseDirection=true};
            var events=new List<DefenderScanEvent>();
            using(var reader=new EventLogReader(query)) {
                for(int i=0;i<128;i++) {
                    using(var record=reader.ReadEvent(TimeSpan.FromSeconds(1))) {
                        if(record==null) break;
                        if(!record.TimeCreated.HasValue) continue;
                        var item=ParseScanEvent(record.Id,record.TimeCreated.Value.ToUniversalTime(),record.ToXml());
                        if(item!=null && item.AtUtc>=sinceUtc) events.Add(item);
                    }
                }
            }
            events.Sort((a,b)=>a.AtUtc.CompareTo(b.AtUtc));
            return events;
        } catch { return null; }
    }
    static DefenderScanEvent MatchStart(List<DefenderScanEvent> events,DateTime requested) {
        if(events==null) return null;
        foreach(var item in events) if(item.EventId==1000 && item.IsQuick && item.AtUtc>=requested) return item;
        return null;
    }
    static DefenderScanEvent MatchEnd(List<DefenderScanEvent> events,DefenderScanEvent start) {
        if(events==null || start==null) return null;
        foreach(var item in events) {
            if((item.EventId==1001 || item.EventId==1002) && item.ScanId==start.ScanId && item.AtUtc>=start.AtUtc) return item;
        }
        return null;
    }
    static string lastScanNotificationState;
    static void DisplayScanState(string message,bool busy,bool warning,string status="Ready") {
        if(liveUi && status!=lastScanNotificationState) {
            lastScanNotificationState=status;
            if(status=="Scanning")Notify("Quark scan started","Microsoft Defender reported that a quick scan is running.",false);
            else if(status=="Completed" || status=="Completed (history)")Notify("Quark scan completed","Microsoft Defender recorded a completed quick scan. Review threat status in Quark.",false);
            else if(warning)Notify("Quark scan needs attention",message,true);
        }
        Get<TextBlock>("QuickScanMessage").Text=message;
        SetStatusColor(Get<TextBlock>("QuickScanMessage"),warning?"#A65A09":"#53677A");
        Get<TextBlock>("ScanSessionStatus").Text=status;
        RecordScanState(status);
        SetStatusColor(Get<TextBlock>("ScanSessionStatus"),warning?"#A65A09":(status=="Completed" || status=="Completed (history)")?"#0D7959":"#53677A");
        Get<ProgressBar>("QuickScanProgress").Visibility=busy?Visibility.Visible:Visibility.Collapsed;
        Get<Button>("QuickScanButton").IsEnabled=!busy && !scanRequestRunning;
    }
    static void UpdateScanElapsed() {
        var time=Get<TextBlock>("ScanElapsed");
        var start=observedStart==null?scanRequestedAtUtc:observedStart.AtUtc;
        var end=observedEnd==null?DateTime.UtcNow:observedEnd.AtUtc;
        var duration=end-start;
        if(duration<TimeSpan.Zero) duration=TimeSpan.Zero;
        var label=observedEnd!=null?"Duration":observedStart!=null?"Scan elapsed":"Request elapsed";
        time.Text=label+": "+duration.ToString(@"hh\:mm\:ss");
        time.Visibility=Visibility.Visible;
    }
    static void ShowObservedEnd() {
        bool firstReport=scanAwaitingCompletion;
        scanAwaitingCompletion=false;
        UpdateScanElapsed();
        if(observedEnd.EventId==1001)
            DisplayScanState("Defender recorded a completed quick scan. Current threat status is shown below.",false,false,"Completed");
        else
            DisplayScanState("Defender recorded that the quick scan stopped before completion.",false,true,"Stopped");
        if(!scanRequestRunning) scanTimer.Stop();
        if(firstReport && liveUi && !checking && !closing) StartCheck(refreshTimer,EventArgs.Empty);
    }
    static async void PollScanEvents(object sender,EventArgs args) {
        if(closing || (!scanAwaitingCompletion && !scanRequestRunning)) { scanTimer.Stop(); return; }
        if(observedEnd!=null) { ShowObservedEnd(); return; }
        UpdateScanElapsed();
        if(scanPollRunning) return;
        scanPollRunning=true;
        var requested=scanRequestedAtUtc;
        try {
            var events=await Task.Run(()=>ReadScanEvents(requested));
            if(closing || requested!=scanRequestedAtUtc || (!scanAwaitingCompletion && !scanRequestRunning)) return;
            if(observedStart==null) observedStart=MatchStart(events,requested);
            if(observedStart!=null) {
                observedEnd=MatchEnd(events,observedStart);
                if(observedEnd!=null) { ShowObservedEnd(); return; }
                DisplayScanState("Defender reported a quick scan starting after your request. Monitoring its scan events.",true,false,"Scanning");
                UpdateScanElapsed();
            } else if(events==null) {
                DisplayScanState("Scan event log unavailable. Waiting for Defender's reported scan history.",true,false,"Awaiting status");
            }
        } finally { scanPollRunning=false; }
    }
    static bool IsNewQuickScan(DateTime? finish,DateTime? before,DateTime requested) {
        // Windows may report completion only to whole-second precision.
        var floor=requested.AddTicks(-(requested.Ticks%TimeSpan.TicksPerSecond));
        return finish.HasValue && (!before.HasValue || finish.Value>before.Value) && finish.Value>=floor;
    }
    static void CompleteFromHistory() {
        scanAwaitingCompletion=false;
        scanTimer.Stop();
        var completed=Get<TextBlock>("ScanElapsed");
        completed.Text=lastQuickScanEndUtc.HasValue?"Completed: "+lastQuickScanEndUtc.Value.ToLocalTime().ToString("HH:mm:ss"):"Completion recorded";
        completed.Visibility=Visibility.Visible;
        DisplayScanState("Defender recorded a new completed quick scan. Current threat status is shown below.",false,false,"Completed (history)");
    }
    static void ObserveQuickScan(SecurityStatus defender) {
        if(defender.QuickScanEndUtc.HasValue) lastQuickScanEndUtc=defender.QuickScanEndUtc;
        if(!scanAwaitingCompletion || scanRequestRunning || observedEnd!=null) return;
        if(IsNewQuickScan(defender.QuickScanEndUtc,quickScanBeforeRequest,scanRequestedAtUtc)) {
            CompleteFromHistory();
        } else if(observedStart==null && DateTime.UtcNow-scanRequestedAtUtc>TimeSpan.FromMinutes(15)) {
            scanAwaitingCompletion=false;
            scanTimer.Stop();
            DisplayScanState("Completion was not confirmed. Check Windows Security before requesting another scan.",false,true,"Not confirmed");
        }
    }
    static void ApplyScanReply(string response) {
        // Defender's observable scan events and completion history outrank an absent WMI reply.
        if(observedEnd!=null) {
            ShowObservedEnd();
        } else if(IsNewQuickScan(lastQuickScanEndUtc,quickScanBeforeRequest,scanRequestedAtUtc)) {
            CompleteFromHistory();
        } else if(observedStart!=null) {
            scanAwaitingCompletion=true;
            DisplayScanState("Defender recorded a quick scan start. Waiting for its completion record.",true,false,"Scanning");
        } else if(response==null || response.Length==0) {
            scanAwaitingCompletion=true;
            DisplayScanState(response==null?"Scan request accepted. Waiting for Defender's scan events.":"Defender returned no confirmation. Monitoring its scan events and history.",true,false,"Awaiting status");
        } else {
            scanAwaitingCompletion=false;
            scanTimer.Stop();
            DisplayScanState(response,false,true,"Request unconfirmed");
        }
    }
    static async void RequestQuickScan(object sender,RoutedEventArgs args) {
        if(scanRequestRunning || scanAwaitingCompletion || closing) return;
        scanRequestRunning=true;
        scanAwaitingCompletion=true;
        observedStart=null; observedEnd=null;
        quickScanBeforeRequest=lastQuickScanEndUtc;
        scanRequestedAtUtc=DateTime.UtcNow; scanHistoryState=null; lastScanNotificationState=null;
        DisplayScanState("Requesting a quick scan from Microsoft Defender...",true,false,"Requesting");
        UpdateScanElapsed();
        scanTimer.Start();
        try {
            var response=await Task.Run(()=>StartDefenderQuickScan());
            if(closing) return;
            ApplyScanReply(response);
            if(!checking) StartCheck(refreshTimer,EventArgs.Empty);
        } catch {
            if(!closing) ApplyScanReply("The scan request could not be confirmed. Check Windows Security.");
        } finally {
            scanRequestRunning=false;
            if(!closing) {
                if(!scanAwaitingCompletion) scanTimer.Stop();
                else if(IsNewQuickScan(lastQuickScanEndUtc,quickScanBeforeRequest,scanRequestedAtUtc)) CompleteFromHistory();
                Get<Button>("QuickScanButton").IsEnabled=!scanAwaitingCompletion;
            }
        }
    }
    static SecurityStatus Defender() {
        try {
            using(var searcher = new ManagementObjectSearcher(@"root\Microsoft\Windows\Defender",
                "SELECT RealTimeProtectionEnabled, AMEngineVersion, AntivirusSignatureVersion, AntivirusSignatureLastUpdated, QuickScanEndTime, FullScanEndTime FROM MSFT_MpComputerStatus"))
            using(var results = searcher.Get()) {
                foreach(ManagementObject obj in results) {
                    using(obj) {
                        var details=new[]{
                            ReadField(obj,"AntivirusSignatureVersion",false),
                            ReadField(obj,"AntivirusSignatureLastUpdated",true),
                            ReadField(obj,"AMEngineVersion",false),
                            ReadField(obj,"QuickScanEndTime",true),
                            ReadField(obj,"FullScanEndTime",true)
                        };
                        object value=null;
                        try { value=obj["RealTimeProtectionEnabled"]; } catch {}
                        if(!(value is bool)) return new SecurityStatus("Unknown","Real-time protection status is unavailable.","Unknown",null,details,ReadDateUtc(obj,"QuickScanEndTime"),ReadDateUtc(obj,"AntivirusSignatureLastUpdated"),ReadDateUtc(obj,"FullScanEndTime"));
                        return (bool)value
                            ? new SecurityStatus("On","Microsoft Defender real-time protection is enabled.","Good",null,details,ReadDateUtc(obj,"QuickScanEndTime"),ReadDateUtc(obj,"AntivirusSignatureLastUpdated"),ReadDateUtc(obj,"FullScanEndTime"))
                            : new SecurityStatus("Off","Defender real-time protection is off. Another antivirus may be active.","Warning",null,details,ReadDateUtc(obj,"QuickScanEndTime"),ReadDateUtc(obj,"AntivirusSignatureLastUpdated"),ReadDateUtc(obj,"FullScanEndTime"));
                    }
                }
            }
        } catch {}
        return Unknown("Defender status is unavailable on this device.");
    }
    static void UpdateNavigationSelection(){
        string[] pages={"overview","defender","network","apps","history","settings"};
        string[] names={"NavOverview","NavDefender","NavNetwork","NavApps","NavHistory","NavSettings"};
        for(int i=0;i<pages.Length;i++){
            var button=Get<Button>(names[i]);
            System.Windows.Automation.AutomationProperties.SetHelpText(button,currentPage==pages[i]?"Current page":"Open page");
            if(currentPage==pages[i])button.SetResourceReference(Button.BackgroundProperty,"ThemeNavSelected");
            else button.Background=Brushes.Transparent;
        }
    }
    static void SelectPage(bool threatPage) { SelectPage(threatPage?"defender":"overview"); }
    static void SelectPage(string page) {
        if(currentPage=="network" && page!="network") { networkGeneration++; connectionTracker.Reset(); networkRows.Clear(); connectionDetailsOpen=false; RefilterConnections(); }
        currentPage=page;
        Get<StackPanel>("OverviewPage").Visibility=page=="overview"?Visibility.Visible:Visibility.Collapsed;
        Get<StackPanel>("DefenderPage").Visibility=page=="defender"?Visibility.Visible:Visibility.Collapsed;
        Get<StackPanel>("NetworkPage").Visibility=page=="network"?Visibility.Visible:Visibility.Collapsed;
        Get<StackPanel>("AppFirewallPage").Visibility=page=="apps"?Visibility.Visible:Visibility.Collapsed;
        Get<StackPanel>("HistoryPage").Visibility=page=="history"?Visibility.Visible:Visibility.Collapsed;
        Get<StackPanel>("SettingsPage").Visibility=page=="settings"?Visibility.Visible:Visibility.Collapsed;
        Get<StackPanel>("AlertsPage").Visibility=page=="alerts"?Visibility.Visible:Visibility.Collapsed;
        Get<StackPanel>("HealthPage").Visibility=page=="health"?Visibility.Visible:Visibility.Collapsed;
        Get<TextBlock>("PageTitle").Text=page=="alerts"?"Security alerts":page=="health"?"Security audit":page=="history"?"Activity history":page=="settings"?"Settings":page=="apps"?"App firewall":page=="network"?"Network activity":page=="defender"?"Virus & threat protection":"Overview";
        Get<TextBlock>("PageSubtitle").Text=page=="alerts"?"Review security events and update notices":page=="health"?"Read-only checks of monitored protections":page=="history"?"Security events observed by Quark":page=="settings"?"Preferences and application information":page=="apps"?"Beta - manage outbound network access":page=="network"?"Live TCP endpoints on this device":page=="defender"?"Microsoft Defender information":"Windows protection status";
        UpdateNavigationSelection();
        refresh.Visibility=(page=="settings" || page=="history" || page=="alerts")?Visibility.Collapsed:Visibility.Visible;
        if(page=="history") LoadHistory(); if(page=="alerts")UpdateAlertView(); if(page=="health")UpdateHealthView();
        if(page=="settings" && liveUi) ShowReputationStatus();
        Get<ScrollViewer>("PageScroll").ScrollToTop();
        UpdateRefreshButton();
        networkTimer.Stop();
        if(page=="apps" && liveUi) { UpdateAppFirewallControls(); RefreshAppFirewall(); }
        if(page=="network" && liveUi) { RefreshNetwork(); if(ReputationDatabase.AutoUpdate && ReputationDatabase.Due(DateTime.UtcNow)) UpdateReputation(); }
    }
    static void UpdateRefreshButton() {
        refresh.IsEnabled=currentPage=="apps"?!appFirewallBusy:currentPage=="network"?!networkChecking:!checking; UpdateHealthView();
    }

    static void UpdateAppFirewallControls() { UpdateAppFirewallControls(AppFirewall.IsAdministrator()); }
    // Explicit privilege input is used by UI tests only; production reads the Windows token.
    static void UpdateAppFirewallControls(bool admin) {
        var row=Get<DataGrid>("AppFirewallTable").SelectedItem as AppFirewallRow;
        var access=Get<TextBlock>("AppFirewallAccessStatus");
        access.Text=admin?"Administrator access enabled":"Administrator access required";
        SetStatusColor(access,admin?"#0D7959":"#A65A09");
        Get<TextBlock>("AppFirewallAccessDescription").Text=admin?"Select a supported app to manage outbound access. Restore removes only Quark's own rule.":"You can review available app firewall information. Administrator approval is required to change rules.";
        if(admin) Get<TextBlock>("AppFirewallApprovalNote").Visibility=Visibility.Collapsed;
        Get<Button>("AppFirewallAdmin").Visibility=admin?Visibility.Collapsed:Visibility.Visible;
        Get<Button>("AppFirewallAdmin").IsEnabled=!appFirewallBusy; UpdateStandardModeControls(admin);
        Get<Button>("BlockApp").IsEnabled=appFirewallReadable && !appFirewallBusy && admin && row!=null && !row.Blocked;
        Get<Button>("RestoreApp").IsEnabled=appFirewallReadable && !appFirewallBusy && admin && row!=null && row.Blocked;
    }
    static async void RefreshAppFirewall() {
        if(appFirewallBusy || closing) return;
        appFirewallBusy=true; appFirewallReadable=false;
        UpdateAppFirewallControls(); UpdateRefreshButton();
        var label=Get<TextBlock>("AppFirewallStatus");
        label.Text="Reading running applications and Quark rules...";
        try {
            var rows=await Task.Run(()=>{
                var result=AppFirewall.ReadRows();
                var fallback=FallbackProcessIcon();
                foreach(var row in result) row.Icon=sharedIcons.Get(row.Path,fallback);
                return result;
            });
            if(closing) return;
            Get<DataGrid>("AppFirewallTable").ItemsSource=rows;
            label.Text=rows.Count==0?"No supported running apps or saved Quark rules. Open an ordinary app and refresh.":rows.Count+" apps available";
            appFirewallReadable=true;
            if(pendingFirewallPath!=null) { SelectFirewallTarget(rows); }
        } catch {
            if(!closing) { pendingFirewallPath=null; Get<DataGrid>("AppFirewallTable").ItemsSource=null; label.Text="Couldn't read firewall rules. No changes are available."; }
        } finally { appFirewallBusy=false; if(!closing){UpdateAppFirewallControls(); UpdateRefreshButton();} }
    }
    static async void ChangeAppFirewall(bool block) {
        var row=Get<DataGrid>("AppFirewallTable").SelectedItem as AppFirewallRow;
        if(row==null || appFirewallBusy || !appFirewallReadable || !AppFirewall.IsAdministrator() || row.Blocked==block) return;
        string message=block?"Block all outbound network traffic for this executable (including local network traffic)?":"Remove only Quark's block rule for this executable? Existing firewall rules remain in effect.";
        if(MessageBox.Show(window,message+"\n\n"+row.Name+"\n"+row.Path,"Confirm app firewall change",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes) return;
        appFirewallBusy=true; UpdateAppFirewallControls(); UpdateRefreshButton();
        try { await Task.Run(()=>AppFirewall.Change(row.Path,block)); RecordHistory("Firewall","app-action","Info",block?"Outbound block rule added":"Outbound block rule removed",LimitText(row.Name,150)+" - Quark rule change returned successfully.",false); }
        catch(Exception ex) { RecordHistory("Firewall","app-action","Warning","App firewall change failed",LimitText(row.Name,150)+" - No successful change confirmed.",false); if(!closing) MessageBox.Show(window,"The rule could not be changed: "+ex.Message,"App firewall",MessageBoxButton.OK,MessageBoxImage.Warning); }
        finally { appFirewallBusy=false; if(!closing) RefreshAppFirewall(); }
    }
        static void ReturnToStandardMode(object sender,RoutedEventArgs args) {
        if(!StandardModePolicy.CanReturn(AppFirewall.IsAdministrator(),appFirewallBusy,closing||exitRequested)) return;
        if(MessageBox.Show(window,"Open Quark as a normal desktop application? No firewall rules or tray preferences will be changed.","Return to standard mode",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes) return;
        try {
            StandardModeLauncher.Request(Assembly.GetExecutingAssembly().Location);
        } catch {
            MessageBox.Show(window,"Windows could not open a standard session. Close this administrator window, then open Quark normally from the Start menu. Your tray preference is unchanged.","Quark",MessageBoxButton.OK,MessageBoxImage.Information);
            return;
        }
        if(MessageBox.Show(window,"Windows was asked to open Quark in standard mode. If a normal Quark window opened, select Yes to close this administrator session. Otherwise select No and reopen Quark normally from the Start menu.","Close administrator session?",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)==MessageBoxResult.Yes) ExitQuark();
    }
    static void OpenAppFirewallAdmin(object sender,RoutedEventArgs args) {
        if(AppFirewall.IsAdministrator()) return;
        var note=Get<TextBlock>("AppFirewallApprovalNote");
        note.Visibility=Visibility.Collapsed;
        if(MessageBox.Show(window,"Windows will request administrator approval and reopen Quark in an administrator session. Only approve if you are authorized to manage this device.","Administrator approval",MessageBoxButton.YesNo,MessageBoxImage.Information,MessageBoxResult.No)!=MessageBoxResult.Yes) { note.Text="Administrator approval not requested. Quark remains read-only."; note.Visibility=Visibility.Visible; return; }
        try {
            var path=Assembly.GetExecutingAssembly().Location;
            var process=Process.Start(new ProcessStartInfo(path,"--app-firewall"){UseShellExecute=true,Verb="runas"});
            if(process!=null) { process.Dispose(); ExitQuark(); }
        } catch { note.Text="Administrator approval was not granted. No firewall rules were changed."; note.Visibility=Visibility.Visible; }
    }
    // Windows IP Helper API: TCP_TABLE_OWNER_PID_ALL for IPv4 and IPv6.
    [DllImport("iphlpapi.dll",SetLastError=false)]
    static extern uint GetExtendedTcpTable(IntPtr table,ref int size,[MarshalAs(UnmanagedType.Bool)] bool order,int af,int tableClass,uint reserved);
    static string TcpStateName(uint state) {
        switch(state) {
            case 1:return "Closed";
            case 2:return "Listening";
            case 3:return "Connecting";
            case 4:return "Connecting";
            case 5:return "Established";
            case 6:return "FIN wait 1";
            case 7:return "FIN wait 2";
            case 8:return "Close wait";
            case 9:return "Closing";
            case 10:return "Last ACK";
            case 11:return "Time wait";
            case 12:return "Delete TCB";
            default:return "Unknown";
        }
    }
    static uint ReadUInt(byte[] b,int offset) { return BitConverter.ToUInt32(b,offset); }
    static int ReadPort(byte[] b,int offset) { return (b[offset]<<8)|b[offset+1]; }
    static IPAddress ReadAddress(byte[] b,int offset,bool ipv6,int scopeOffset) {
        var address=new byte[ipv6?16:4]; Buffer.BlockCopy(b,offset,address,0,address.Length);
        if(!ipv6) return new IPAddress(address);
        long scope=(uint)IPAddress.NetworkToHostOrder((int)ReadUInt(b,scopeOffset));
        return new IPAddress(address,scope);
    }
    static string Endpoint(IPAddress address,int port,bool ipv6) {
        return ipv6?"["+address+"]:"+port:address+":"+port;
    }
    static bool IsLocalLoopback(IPAddress address) {
        if(address==null) return false;
        if(address.IsIPv4MappedToIPv6) address=address.MapToIPv4();
        return IPAddress.IsLoopback(address);
    }
    static void ClassifyConnectionRisk(TcpConnectionRow row,IPAddress local,IPAddress remote,SnapshotReputationLookup lookup=null) {
        // These are local exposure indicators, not malware or IP reputation verdicts.
        if(row.State=="Listening") {
            if(IsLocalLoopback(local)) {
                row.Risk="Local only";
                row.RiskReason="The listener is bound to loopback. This does not establish that its process is safe.";
            } else {
                row.Risk="Review";
                row.RiskReason="The listener is bound to a non-loopback interface. Firewall rules and network routing determine actual reachability.";
            }
        } else if(IsLocalLoopback(local) && IsLocalLoopback(remote)) {
            row.Risk="Local only";
            row.RiskReason="Both TCP endpoints are loopback addresses. No malware or process reputation assessment was performed.";
        } else {
            if(remote!=null && remote.IsIPv4MappedToIPv6) remote=remote.MapToIPv4();
            if(remote==null || !PublicAddress(remote)) {
                row.Risk="Non-public";
                row.RiskReason="Non-public remote address; public reputation data does not apply.";
                return;
            }
            (lookup??new SnapshotReputationLookup(reputation,DateTime.UtcNow)).Apply(row,remote);
        }
    }
    static bool PublicAddress(IPAddress address) {
        if(IsLocalLoopback(address)) return false;
        var b=address.GetAddressBytes();
        if(b.Length==4) return b[0]!=0 && b[0]!=10 && b[0]!=127 && b[0]<224 &&
            !(b[0]==169 && b[1]==254) && !(b[0]==172 && b[1]>=16 && b[1]<=31) &&
            !(b[0]==192 && b[1]==168) && !(b[0]==100 && b[1]>=64 && b[1]<=127) && !(b[0]==198 && (b[1]==18 || b[1]==19)) && !(b[0]==192 && b[1]==0 && (b[2]==0 || b[2]==2)) && !(b[0]==198 && b[1]==51 && b[2]==100) && !(b[0]==203 && b[1]==0 && b[2]==113);
        return (b[0]&0xe0)==0x20 && !(b[0]==0x20 && b[1]==1 && b[2]==0x0d && b[3]==0xb8);
    }
    static void ShowReputationStatus() {
        var status=Get<TextBlock>("ReputationStatus");
        var button=Get<Button>("UpdateReputation");
        var db=reputation; var now=DateTime.UtcNow;
        bool enabled=ReputationDatabase.Enabled;
        var pause=Get<Button>("PauseReputation"); pause.Visibility=enabled?Visibility.Visible:Visibility.Collapsed; pause.Content=ReputationDatabase.AutoUpdate?"Pause updates":"Resume updates"; pause.IsEnabled=!reputationUpdating;
        var settingsPause=Get<Button>("SettingsPauseReputation"); settingsPause.Visibility=pause.Visibility; settingsPause.Content=pause.Content; settingsPause.IsEnabled=pause.IsEnabled;
        if(reputationUpdating) { status.Text="Downloading reputation data..."; Get<TextBlock>("SettingsReputationStatus").Text=status.Text; button.IsEnabled=false; return; }
        button.Content=enabled?"Update database":"Enable & download";
        button.IsEnabled=!enabled || ReputationDatabase.Due(now);
        string next=enabled && !button.IsEnabled?" | Next update: "+ReputationDatabase.LastAttempt().AddHours(24).ToLocalTime().ToString("dd MMM HH:mm"):"";
        status.Text=db==null?(enabled?"Database unavailable":"Disabled — download once to enable daily updates"):
            (db.V4.Fresh(now)&&db.V6.Fresh(now)?"Current":"Outdated")+" • "+(db.V4.Ranges.Count+db.V6.Ranges.Count)+" ranges • Source: "+(db.V4.TimestampUtc<db.V6.TimestampUtc?db.V4.TimestampUtc:db.V6.TimestampUtc).ToLocalTime().ToString("dd MMM HH:mm");
        if(reputationError!=null) status.Text+=" | "+reputationError+"; "+(db==null?"no data available":"cached data retained");
        status.Text+=next;
        if(enabled && !ReputationDatabase.AutoUpdate) status.Text+=" | Auto-updates paused";
        Get<TextBlock>("SettingsReputationStatus").Text=status.Text;
    }
    static async void UpdateReputation() {
        if(reputationUpdating || closing) return;
        if(!ReputationDatabase.Enabled && MessageBox.Show(window,"Optional IP reputation downloads the public DROP lists from Spamhaus. Review the feed terms linked on this page before enabling. No connection details are submitted for lookup. Enable the feed?","Enable IP reputation",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes) return;
        reputationUpdating=true; reputationError=null; ShowReputationStatus();
        try {
            var updatedDb=await Task.Run(()=>ReputationDatabase.Update());
            if(updatedDb!=null) reputation=updatedDb;
            else reputationError="Unavailable";
        } catch(WebException ex) {
            switch(ex.Status) {
                case WebExceptionStatus.NameResolutionFailure: case WebExceptionStatus.ProxyNameResolutionFailure: reputationError="Feed DNS unavailable"; break;
                case WebExceptionStatus.Timeout: reputationError="Feed timed out"; break;
                case WebExceptionStatus.TrustFailure: case WebExceptionStatus.SecureChannelFailure: reputationError="Secure connection failed"; break;
                case WebExceptionStatus.ProtocolError: reputationError="Feed server returned an error"; break;
                default: reputationError="Feed connection failed"; break;
            }
        } catch(InvalidDataException) { reputationError="Invalid feed data"; } catch { reputationError="Update could not be completed"; }
        finally {
            reputationUpdating=false;
            if(!closing) { ShowReputationStatus(); if(currentPage=="network") RefreshNetwork(); }
        }
    }
    static List<TcpConnectionRow> ParseTcpTable(byte[] b,bool ipv6,SnapshotReputationLookup lookup=null) {
        if(lookup==null) lookup=new SnapshotReputationLookup(reputation,DateTime.UtcNow);
        if(b==null || b.Length<4) throw new InvalidDataException("Incomplete connection table.");
        uint count=ReadUInt(b,0);
        int rowSize=ipv6?56:24;
        if(count>(uint)((b.Length-4)/rowSize)) throw new InvalidDataException("Invalid connection table size.");
        var rows=new List<TcpConnectionRow>();
        for(int i=0;i<(int)count;i++) {
            int o=4+i*rowSize;
            uint state=ReadUInt(b,o+(ipv6?48:0));
            uint pid=ReadUInt(b,o+(ipv6?52:20));
            var local=ReadAddress(b,o+(ipv6?0:4),ipv6,o+16);
            var remote=ReadAddress(b,o+(ipv6?24:12),ipv6,o+40);
            int localPort=ReadPort(b,o+(ipv6?20:8)), remotePort=ReadPort(b,o+(ipv6?44:16));
            var row=new TcpConnectionRow {Pid=pid,Local=Endpoint(local,localPort,ipv6),Remote=state==2?"—":Endpoint(remote,remotePort,ipv6),Protocol=ipv6?"TCP (v6)":"TCP (v4)",State=TcpStateName(state)}; ClassifyConnectionRisk(row,local,remote,lookup); rows.Add(row);
        }
        return rows;
    }
    static List<TcpConnectionRow> ReadTcpTable(bool ipv6,SnapshotReputationLookup lookup) {
        const int ownerPidAll=5;
        int size=0,af=ipv6?23:2;
        uint status=GetExtendedTcpTable(IntPtr.Zero,ref size,false,af,ownerPidAll,0);
        if(status!=122 && status!=0) throw new InvalidOperationException("Connection table unavailable: "+status);
        for(int attempt=0;attempt<4;attempt++) {
            if(size<4 || size>64*1024*1024) throw new InvalidDataException("Unexpected table size.");
            IntPtr ptr=Marshal.AllocHGlobal(size);
            try {
                int allocated=size;
                status=GetExtendedTcpTable(ptr,ref size,false,af,ownerPidAll,0);
                if(status==122) continue;
                if(status!=0) throw new InvalidOperationException("Connection table unavailable: "+status);
                if(size<4 || size>allocated) throw new InvalidDataException("Invalid connection table size.");
                var b=new byte[size]; Marshal.Copy(ptr,b,0,b.Length);
                return ParseTcpTable(b,ipv6,lookup);
            } finally { Marshal.FreeHGlobal(ptr); }
        }
        throw new InvalidOperationException("Connection table changed before it could be read.");
    }
    class ProcessDisplay {
        public string Name;
        public ImageSource Icon;
        public string Path;
        public long StartTicks;
    }
    static readonly BoundedIconCache sharedIcons=new BoundedIconCache();
    static readonly Lazy<ImageSource> fallbackIcon=new Lazy<ImageSource>(BuildFallbackIcon);
    static ImageSource FallbackProcessIcon() { return fallbackIcon.Value; }
    static ImageSource BuildFallbackIcon() {
        var drawing=new DrawingGroup();
        using(var dc=drawing.Open()) {
            var fill=(Brush)new BrushConverter().ConvertFromString("#E4EDF7");
            var stroke=(Brush)new BrushConverter().ConvertFromString("#526E8A");
            dc.DrawRoundedRectangle(fill,new Pen(stroke,1.1),new Rect(1,2,18,15),3,3);
            dc.DrawLine(new Pen(stroke,1),new Point(2.5,6),new Point(17.5,6));
            dc.DrawEllipse(stroke,null,new Point(4,4),0.7,0.7);
            dc.DrawEllipse(stroke,null,new Point(6.5,4),0.7,0.7);
        }
        drawing.Freeze();
        var image=new DrawingImage(drawing); image.Freeze();
        return image;
    }
    static ProcessDisplay ReadProcessDisplay(uint pid,ImageSource fallback) {
        var display=new ProcessDisplay {Name=pid==0?"Unassigned":"Unknown process",Icon=fallback};
        if(pid==0 || pid>Int32.MaxValue) return display;
        try {
            using(var process=Process.GetProcessById((int)pid)) {
                display.Name=process.ProcessName;
                try { display.StartTicks=process.StartTime.ToUniversalTime().Ticks; } catch {}
                try {
                    string path=process.MainModule.FileName;
                    if(String.IsNullOrWhiteSpace(path) || path.StartsWith(@"\\") || !Path.IsPathRooted(path)) return display;
                    var drive=new DriveInfo(Path.GetPathRoot(path));
                    if(drive.DriveType!=DriveType.Fixed || !File.Exists(path)) return display;
                    display.Path=path;
                    display.Icon=sharedIcons.Get(path,fallback);
                } catch {}
            }
        } catch {}
        return display;
    }
    static NetworkSnapshot ReadNetworkSnapshot() {
        var snapshot=new NetworkSnapshot();
        var lookup=new SnapshotReputationLookup(reputation,DateTime.UtcNow);
        try { snapshot.Rows.AddRange(ReadTcpTable(false,lookup)); snapshot.Ipv4=true; } catch(Exception ex) { snapshot.Ipv4Error=ex.Message; }
        try { snapshot.Rows.AddRange(ReadTcpTable(true,lookup)); snapshot.Ipv6=true; } catch(Exception ex) { snapshot.Ipv6Error=ex.Message; }
        var processes=new Dictionary<uint,ProcessDisplay>();
        var fallback=FallbackProcessIcon();
        foreach(var row in snapshot.Rows) {
            ProcessDisplay display;
            if(!processes.TryGetValue(row.Pid,out display)) {
                display=ReadProcessDisplay(row.Pid,fallback);
                processes[row.Pid]=display;
            }
            row.Application=display.Name; row.Icon=display.Icon; row.ExecutablePath=display.Path; row.ProcessStartTicks=display.StartTicks;
        }
        snapshot.Rows.Sort((a,b)=>{
            int result=StringComparer.OrdinalIgnoreCase.Compare(a.Application,b.Application);
            if(result==0) result=a.Pid.CompareTo(b.Pid);
            if(result==0) result=StringComparer.Ordinal.Compare(a.Remote,b.Remote);
            return result;
        });
        return snapshot;
    }
    static readonly ConnectionObservationTracker connectionTracker=new ConnectionObservationTracker();
    static List<TcpConnectionRow> networkRows=new List<TcpConnectionRow>();
    static string riskFilter="All",pendingFirewallPath;
    static bool changingNetworkList,connectionDetailsOpen;
    static void SetRiskFilter(string filter) {
        riskFilter=filter;
        foreach(string name in new[]{"All","High","Review","NoListing","Unassessed","Local"})
            Get<Button>("Risk"+name).SetResourceReference(Button.BackgroundProperty,"ThemeButton");
        Get<Button>("Risk"+filter).Background=(Brush)new BrushConverter().ConvertFromString("#3579AC");
        RefilterConnections();
    }
    static bool SameVisibleConnections(List<TcpConnectionRow> a,List<TcpConnectionRow> b) {
        if(a==null || a.Count!=b.Count) return false;
        for(int i=0;i<a.Count;i++) {
            var x=a[i];var y=b[i];
            if(x.Pid!=y.Pid || x.ProcessStartTicks!=y.ProcessStartTicks || x.Application!=y.Application ||
               x.Local!=y.Local || x.Remote!=y.Remote || x.Protocol!=y.Protocol || x.State!=y.State ||
               x.ExecutablePath!=y.ExecutablePath || x.Risk!=y.Risk || x.RiskReason!=y.RiskReason || !Object.ReferenceEquals(x.Icon,y.Icon)) return false;
        }
        return true;
    }
    static void RefilterConnections() {
        var grid=Get<DataGrid>("NetworkTable");
        if(grid==null) return;
        var selected=grid.SelectedItem as TcpConnectionRow;
        string key=selected==null?null:ConnectionObservationTracker.Key(selected);
        string query=Get<TextBox>("NetworkSearch").Text;
        var shown=new List<TcpConnectionRow>();TcpConnectionRow restore=null;
        foreach(var row in networkRows) if(ConnectionObservationTracker.Match(row,query,riskFilter)) {
            shown.Add(row); if(key!=null && String.Equals(key,ConnectionObservationTracker.Key(row),StringComparison.OrdinalIgnoreCase)) restore=row;
        }
        var existing=grid.ItemsSource as List<TcpConnectionRow>;
        if(SameVisibleConnections(existing,shown)) {
            for(int i=0;i<shown.Count;i++) {
                existing[i].FirstObservedUtc=shown[i].FirstObservedUtc;
                existing[i].LastObservedUtc=shown[i].LastObservedUtc;
            }
        } else {
            changingNetworkList=true;
            try {
                var sorts=new List<System.ComponentModel.SortDescription>(grid.Items.SortDescriptions);
                grid.ItemsSource=shown;
                foreach(var sort in sorts) grid.Items.SortDescriptions.Add(sort);
                grid.SelectedItem=restore;
            } finally { changingNetworkList=false; }
        }
        Get<TextBlock>("NetworkFilterStatus").Text="Showing "+shown.Count+" of "+networkRows.Count+" endpoints"+(shown.Count==0 && networkRows.Count>0?" - no matches":"");
        UpdateConnectionDetails();
    }
    static void UpdateConnectionDetails() {
        if(changingNetworkList) return;
        var row=Get<DataGrid>("NetworkTable").SelectedItem as TcpConnectionRow;
        Get<Button>("ViewConnection").IsEnabled=row!=null;
        var card=Get<Border>("ConnectionDetailsCard");
        if(row==null || !connectionDetailsOpen) { card.Visibility=Visibility.Collapsed;return; }
        card.Visibility=Visibility.Visible;
        Get<TextBlock>("ConnectionApplication").Text=(row.Application??"Unknown process")+"  |  PID "+row.Pid;
        Get<TextBlock>("ConnectionPath").Text=String.IsNullOrEmpty(row.ExecutablePath)?"Executable path unavailable":row.ExecutablePath;
        Get<TextBlock>("ConnectionRemote").Text=row.Remote??"-";
        Get<TextBlock>("ConnectionLocal").Text=row.Local??"-";
        Get<TextBlock>("ConnectionState").Text=row.Protocol+"  |  "+row.State;
        var span=row.LastObservedUtc-row.FirstObservedUtc;
        if(span<TimeSpan.Zero) span=TimeSpan.Zero;
        Get<TextBlock>("ConnectionObserved").Text="First observed: "+row.FirstObservedUtc.ToLocalTime().ToString("dd MMM HH:mm:ss")+"  |  Last observed: "+row.LastObservedUtc.ToLocalTime().ToString("HH:mm:ss")+"  |  Observed span: "+(span.TotalDays>=1?span.ToString(@"d\.hh\:mm\:ss"):span.ToString(@"hh\:mm\:ss"));
        var risk=Get<TextBlock>("ConnectionRisk"); risk.Text="IP reputation: "+row.Risk;
        SetStatusColor(risk,row.Risk=="High risk"?"#B13845":row.Risk=="Review"||row.Risk=="Stale match"?"#A65A09":row.Risk=="No listing"?"#0D7959":"#64748B");
        Get<TextBlock>("ConnectionRiskReason").Text=row.RiskReason??"No reputation reason available."; Get<TextBlock>("ConnectionNextStep").Text=ConnectionReviewPolicy.Guidance(row.Risk,row.State);
        bool supported=AppFirewall.SupportedName(row.ExecutablePath)!=null;
        Get<Button>("ConnectionFirewall").IsEnabled=supported;
        Get<TextBlock>("ConnectionFirewallHelp").Text=supported?"Opens the existing App Firewall list; no rules are changed.":"This executable is not supported for App Firewall changes.";
    }
    static void OpenConnectionDetails() {
        if(Get<DataGrid>("NetworkTable").SelectedItem==null) return;
        connectionDetailsOpen=true;UpdateConnectionDetails();Get<Border>("ConnectionDetailsCard").BringIntoView();
    }
    static void OpenConnectionFirewall() {
        var row=Get<DataGrid>("NetworkTable").SelectedItem as TcpConnectionRow;
        if(row==null || AppFirewall.SupportedName(row.ExecutablePath)==null) return;
        pendingFirewallPath=row.ExecutablePath; SelectPage("apps");
    }
    static void SelectFirewallTarget(List<AppFirewallRow> rows) {
        var wanted=pendingFirewallPath;pendingFirewallPath=null;
        AppFirewallRow found=null;
        foreach(var row in rows) if(String.Equals(row.Path,wanted,StringComparison.OrdinalIgnoreCase)) {found=row;break;}
        var grid=Get<DataGrid>("AppFirewallTable");
        grid.SelectedItem=found;
        if(found!=null) grid.ScrollIntoView(found);
        else Get<TextBlock>("AppFirewallStatus").Text+=" | Selected connection's executable is not in the supported app list.";
    }
    static void ShowNetworkSnapshot(NetworkSnapshot result) {
        if(!result.Ipv4 && !result.Ipv6) connectionTracker.Reset();
        connectionTracker.Observe(result.Rows,DateTime.UtcNow);
        networkRows=new List<TcpConnectionRow>(result.Rows); RefilterConnections();
        if(liveUi) ShowReputationStatus();
        int established=0, listening=0;
        foreach(var row in result.Rows) { if(row.State=="Established") established++; else if(row.State=="Listening") listening++; }
        string coverage=result.Ipv4?(result.Ipv6?"IPv4 + IPv6":"IPv4 only · IPv6 unavailable"):(result.Ipv6?"IPv6 only · IPv4 unavailable":"Connection data unavailable");
        Get<TextBlock>("NetworkCount").Text=result.Ipv4||result.Ipv6?result.Rows.Count+" TCP endpoints  |  "+established+" established  |  "+listening+" listening":"Couldn't read local connection tables";
        Get<TextBlock>("NetworkUpdated").Text=coverage+"  |  Last checked: "+DateTime.Now.ToString("HH:mm:ss")+"  |  Auto-refresh: "+NetworkRefreshSeconds+"s";
    }
    static async void RefreshNetwork() {
        if(networkChecking || closing || trayHidden || currentPage!="network") return;
        int generation=networkGeneration;
        networkTimer.Stop(); networkChecking=true; UpdateRefreshButton();
        try {
            var result=await Task.Run(()=>ReadNetworkSnapshot());
            if(!closing && !trayHidden && generation==networkGeneration && currentPage=="network") ShowNetworkSnapshot(result);
        } catch {
            if(!closing && !trayHidden && generation==networkGeneration && currentPage=="network") ShowNetworkSnapshot(new NetworkSnapshot());
        } finally {
            networkChecking=false;
            if(!closing) {
                UpdateRefreshButton();
                if(currentPage=="network" && !trayHidden) networkTimer.Start();
            }
        }
    }
    static void SyncUpdated() {
        Get<TextBlock>("ThreatUpdated").Text=updated.Text;
    }
    static void OpenWindowsSecurity(object sender,RoutedEventArgs e) {
        try {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("ms-settings:windowsdefender"){UseShellExecute=true});
        } catch {
            MessageBox.Show("Windows Security settings could not be opened.","Quark");
        }
    }
    static readonly string[] ProfileNames = {"Domain","Private","Public"};
    static SecurityStatus Profile(bool? enabled) {
        if(!enabled.HasValue) return Unknown("Profile status unavailable.");
        return enabled.Value ? new SecurityStatus("On","","Good") : new SecurityStatus("Off","","Warning");
    }
    static SecurityStatus SummarizeFirewall(SecurityStatus[] profiles) {
        bool warning=false, unknown=false;
        foreach(var profile in profiles) {
            warning |= profile.State=="Warning";
            unknown |= profile.State=="Unknown";
        }
        if(warning) return new SecurityStatus("Review", "One or more firewall profiles are disabled.", "Warning", profiles);
        if(unknown) return new SecurityStatus("Unknown", "Some firewall profile checks could not be completed.", "Unknown", profiles);
        return new SecurityStatus("On","All firewall profiles are enabled.","Good",profiles);
    }
    static SecurityStatus Firewall() {
        var profiles = new[] {Profile(null),Profile(null),Profile(null)};
        object service = null;
        try {
            Type t=Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
            if(t==null) throw new InvalidOperationException();
            service=Activator.CreateInstance(t);
            var types = new[]{1,2,4};
            for(int i=0;i<types.Length;i++) {
                try {
                    object value=t.InvokeMember("FirewallEnabled",BindingFlags.GetProperty,null,service,new object[]{types[i]});
                    if(value is bool) profiles[i]=Profile((bool)value);
                } catch {}
            }
        } catch {}
        finally { if(service!=null && Marshal.IsComObject(service)) Marshal.ReleaseComObject(service); }
        return SummarizeFirewall(profiles);
    }
    static T Get<T>(string name) where T : class {
        T control = window.FindName(name) as T;
        if(control==null) throw new InvalidOperationException("Missing control: "+name);
        return control;
    }
    static void Display(string key,SecurityStatus result) {
        var label=Get<TextBlock>(key+"Status");
        label.Text=result.Label;
        SetStatusColor(label,result.State=="Good"?"#0D7959":result.State=="Warning"?"#A65A09":"#64748B");
        Get<TextBlock>(key+"Detail").Text=result.Detail;
        if(key=="Defender") {
            Get<TextBlock>("ThreatStatus").Text=result.Label;
            SetStatusColor(Get<TextBlock>("ThreatStatus"),result.State=="Good"?"#0D7959":result.State=="Warning"?"#A65A09":"#64748B");
            Get<TextBlock>("ThreatDetail").Text=result.Detail;
            string[] fields={"SignatureVersion","SignatureUpdated","EngineVersion","QuickScan","FullScan"};
            for(int i=0;i<fields.Length;i++) {
                Get<TextBlock>(fields[i]).Text=result.Details!=null ? result.Details[i] : (result.Label=="Checking"?"Checking":"Unknown");
            }
        }
        if(key=="Firewall") {
            for(int i=0;i<ProfileNames.Length;i++) {
                var row = result.Profiles != null ? result.Profiles[i] :
                    new SecurityStatus(result.Label=="Checking"?"Checking":"Unknown","","Unknown");
                var status = Get<TextBlock>(ProfileNames[i]+"Status");
                status.Text=row.Label;
                SetStatusColor(status,row.State=="Good"?"#0D7959":row.State=="Warning"?"#A65A09":"#64748B");
            }
        }
    }
    static int TestFocusUi(){
        string[] pages={"overview","defender","network","apps","history","settings","alerts","health"};
        string[] panels={"OverviewPage","DefenderPage","NetworkPage","AppFirewallPage","HistoryPage","SettingsPage","AlertsPage","HealthPage"};
        var root=(FrameworkElement)window.Content;
        foreach(bool dark in new[]{false,true}){
            preferences.Dark=dark;ApplyTheme(dark);
            for(int i=0;i<pages.Length;i++){
                SelectPage(pages[i]);
                for(int j=0;j<panels.Length;j++)if(Get<StackPanel>(panels[j]).Visibility!=(i==j?Visibility.Visible:Visibility.Collapsed))return 142;
                foreach(var size in new[]{new Size(634,461),new Size(944,641),new Size(1264,801)}){
                    root.Measure(size);root.Arrange(new Rect(0,0,size.Width,size.Height));root.UpdateLayout();
                    if(Get<ScrollViewer>("PageScroll").ActualWidth<=0 || Get<ScrollViewer>("PageScroll").ActualHeight<=0 || Get<Button>("NavSettings").ActualHeight<=0)return 143;
                }
            }
        }
        SelectPage("overview");
        var good=new SecurityStatus("On","","Good");var warn=new SecurityStatus("Off","","Warning");
        ShowResults(good,good);ShowThreatSnapshot(new ThreatSnapshot{Available=true});
        if(Get<TextBlock>("HeroHeadline").Text!="You're protected")return 144;
        ShowResults(warn,good);
        if(Get<TextBlock>("HeroHeadline").Text!="Protection needs attention")return 145;
        var active=new ThreatSnapshot{Available=true};active.AddActive("TEST fixture",null);
        ShowThreatSnapshot(active);
        if(Get<TextBlock>("HeroHeadline").Text!="Threats reported" || !Get<TextBlock>("OverviewThreatStatus").Text.Contains("1 active"))return 146;
        ShowResults(good,good);ShowThreatSnapshot(new ThreatSnapshot{Available=false});
        if(Get<TextBlock>("HeroHeadline").Text!="Status needs review")return 147;
        DisplayScanState("Mock scan",true,false,"Scanning");
        if(Get<Button>("OverviewScan").IsEnabled || Get<Button>("QuickScanButton").IsEnabled)return 148;
        DisplayScanState("Mock completed",false,false,"Completed");
        if(!Get<Button>("OverviewScan").IsEnabled)return 149;
        return 0;
    }
    static string overviewProtectionState="Checking",overviewThreatState="Checking";
    static void UpdateOverviewHero(){
        string headline,label,color;
        if(overviewThreatState=="Active"){headline="Threats reported";label="REVIEW REQUIRED";color="#FFB5BE";}
        else if(overviewProtectionState=="Warning"){headline="Protection needs attention";label="REVIEW REQUIRED";color="#FFD184";}
        else if(overviewProtectionState=="Checking" || overviewThreatState=="Checking"){headline="Checking your device";label="CHECKING PROTECTION";color="#D7E4F4";}
        else if(overviewProtectionState!="Good" || overviewThreatState!="Clear"){headline="Status needs review";label="CHECKS INCOMPLETE";color="#FFD184";}
        else {headline="You're protected";label="PROTECTION ACTIVE";color="#AEEDD1";}
        Get<TextBlock>("HeroHeadline").Text=headline;
        Get<TextBlock>("HeroStatus").Text=label;
        var brush=(Brush)new BrushConverter().ConvertFromString(color);
        Get<TextBlock>("HeroStatus").Foreground=brush;Get<TextBlock>("HeroIcon").Foreground=brush;UpdateHealthView();
    }
    static void ShowResults(SecurityStatus defender, SecurityStatus firewall) {
        recommendationDefender=defender;recommendationFirewall=firewall;
        overviewProtectionState=defender.State=="Warning" || firewall.State=="Warning"?"Warning":defender.State=="Unknown" || firewall.State=="Unknown"?"Unknown":"Good";
        UpdateOverviewHero();
        Display("Defender",defender); Display("Firewall",firewall);
        RecordProtection("defender","Defender real-time protection",defender); RecordProtection("firewall","Windows Firewall",firewall);
        if(liveUi) {
            string state=defender.State=="Unknown" || firewall.State=="Unknown"?"Unknown":defender.State=="Warning" || firewall.State=="Warning"?"Warning":"Good";
            if(alertTracker.ObserveProtections(defender,firewall)) {
                string details=(defender.State=="Warning"?"Defender protection needs review. ":"")+(firewall.State=="Warning"?"Firewall protection needs review.":"");
                Notify("Quark protection warning",details,true);
            } else if(state=="Unknown" && previousProtectionState!="Unknown")Notify("Quark protection status unavailable","One or more protection checks could not be completed.",true);
            else if(state=="Good" && previousProtectionState!=null && previousProtectionState!="Good")Notify("Quark protection restored","Both monitored protections are now reported enabled.",false);
            previousProtectionState=state;
        }
        ObserveQuickScan(defender);
        trayProtectionText=defender.State=="Warning" || firewall.State=="Warning"?"Protection needs review":defender.State=="Unknown" || firewall.State=="Unknown"?"Status unavailable":"Monitored protections on";
        if(liveUi) UpdateTrayControls();
        if(defender.State=="Warning" || firewall.State=="Warning") summary.Text="Some protection settings need review";
        else if(defender.State=="Unknown" || firewall.State=="Unknown") summary.Text="Some checks could not be completed";
        else summary.Text="Both monitored protections are enabled";
        updated.Text="Last checked: "+DateTime.Now.ToString("dd MMM yyyy, HH:mm:ss")+"  |  Auto-refresh: "+RefreshPreferenceLabel();
        SyncUpdated();
    }
    static ThreatSnapshot ReadCurrentThreats() {
        var snapshot=new ThreatSnapshot();
        try {
            using(var searcher=new ManagementObjectSearcher(@"root\Microsoft\Windows\Defender","SELECT ThreatID, ThreatName, IsActive FROM MSFT_MpThreat"))
            using(var results=searcher.Get()) {
                foreach(ManagementObject threat in results) {
                    using(threat) {
                        try {
                            object active=threat["IsActive"];
                            if(!(active is bool)) { snapshot.Incomplete=true; continue; }
                            if(!(bool)active) continue;
                            string name=ReadField(threat,"ThreatName",false);
                            if(name=="Unknown" || name=="Not recorded") name="Unnamed threat";
                            long? id=null;
                            try {
                                long value;
                                if(Int64.TryParse(Convert.ToString(threat["ThreatID"],CultureInfo.InvariantCulture),NumberStyles.Integer,CultureInfo.InvariantCulture,out value) && value>0) id=value;
                            } catch { /* Fall back to the displayed threat name if the identifier cannot be read. */ }
                            snapshot.AddActive(name,id);
                        } catch { snapshot.Incomplete=true; }
                    }
                }
            }
            snapshot.Available=true;
        } catch { snapshot.Available=false; }
        return snapshot;
    }
    static void ShowThreatSnapshot(ThreatSnapshot snapshot) {
        var title=Get<TextBlock>("ThreatCount");
        var detail=Get<TextBlock>("ThreatNames");
        string color;
        if(!snapshot.Available) {
            if(snapshot.ActiveNames.Count>0) {
                title.Text=snapshot.ActiveNames.Count+" active threat entries reported (partial)";
                detail.Text="Defender did not return a complete threat listing.";
                color="#A65A09";
            } else {
                title.Text="Threat status unavailable";
                detail.Text="Defender did not provide a readable threat listing.";
                color="#64748B";
            }
        } else if(snapshot.ActiveNames.Count>0) {
            title.Text=snapshot.ActiveNames.Count+" active threat "+(snapshot.ActiveNames.Count==1?"entry":"entries")+(snapshot.Incomplete?" (partial)":"");
            int visible=Math.Min(snapshot.ActiveNames.Count,5);
            detail.Text=String.Join("; ",snapshot.ActiveNames.GetRange(0,visible))+(snapshot.ActiveNames.Count>visible?" — and "+(snapshot.ActiveNames.Count-visible)+" more":"");
            color="#B13845";
        } else if(snapshot.Incomplete) {
            title.Text="Threat status incomplete";
            detail.Text="Some Defender threat records could not be read.";
            color="#A65A09";
        } else {
            title.Text="No active threats reported";
            detail.Text="Defender reports no active threat entries at this check.";
            color="#0D7959";
        }
        SetStatusColor(title,color);
        overviewThreatState=snapshot.ActiveNames.Count>0?"Active":!snapshot.Available || snapshot.Incomplete?"Unknown":"Clear";
        Get<TextBlock>("OverviewThreatStatus").Text=title.Text; SetStatusColor(Get<TextBlock>("OverviewThreatStatus"),color); UpdateOverviewHero();
        RecordHistory("Protection","threats",snapshot.ActiveNames.Count>0?"Danger":!snapshot.Available?"Unknown":snapshot.Incomplete?"Warning":"Good",title.Text,"Defender threat status at this check; no threat names or filenames recorded.",true);
        if(liveUi) {
            string state=!snapshot.Available?"Unknown":snapshot.Incomplete?"Partial":snapshot.ActiveNames.Count>0?"Active":"Clear";
            if(alertTracker.ObserveThreats(snapshot)) {
                string alertDetail="Microsoft Defender reported "+snapshot.ActiveNames.Count+" active threat "+(snapshot.ActiveNames.Count==1?"entry.":"entries.")+(snapshot.Incomplete?" Listing incomplete.":"")+" Review Windows Security.";
                Notify("Quark security alert",alertDetail,true);
            } else if((state=="Unknown" || state=="Partial") && state!=previousThreatState)
                Notify("Quark threat status incomplete",state=="Unknown"?"Defender threat status could not be retrieved.":"Some Defender threat records could not be read.",true);
            else if(state=="Clear" && previousThreatState!=null && previousThreatState!="Clear")
                Notify("Quark threat status updated","Defender reports no active threat entries at this check.",false);
            previousThreatState=state;
        }
    }
    static async void StartCheck(object sender, EventArgs args) {
        if(checking || closing) return;
        var auditClock=Object.ReferenceEquals(sender,Get<Button>("HealthRefresh"))?Stopwatch.StartNew():null;
        auditPreparing=false;
        if(liveUi)UpdateNotificationWarning();
        refreshTimer.Stop();
        checking=true; UpdateRefreshButton();
        if(sender==refreshTimer) {
            updated.Text="Refreshing automatically...  |  "+updated.Text;
        } else {
            overviewProtectionState="Checking";overviewThreatState="Checking";UpdateOverviewHero();
            summary.Text="Checking security status...";
            updated.Text="Waiting for Windows";
            Display("Defender",new SecurityStatus("Checking","Reading protection status.","Unknown"));
            Display("Firewall",new SecurityStatus("Checking","Reading firewall profile status.","Unknown"));
        }
        SyncUpdated();
        try {
            var defenderTask=Task.Run(()=>Defender());
            var firewallTask=Task.Run(()=>Firewall());
            var threatsTask=Task.Run(()=>ReadCurrentThreats());
            var query=Task.WhenAll(new Task[]{defenderTask,firewallTask,threatsTask});
            bool timedOut;
            using(var timeout=new System.Threading.CancellationTokenSource()) {
                timedOut=await Task.WhenAny(query,Task.Delay(30000,timeout.Token)) != query; timeout.Cancel();
            }
            if(timedOut && !closing) {
                ShowResults(Unknown("Windows query timed out."),Unknown("Windows query timed out."));
                ShowThreatSnapshot(new ThreatSnapshot());
                updated.Text="Waiting for Windows to finish before refreshing again.";
                SyncUpdated();
            }
            // Never queue more checks while Windows is still processing a slow query.
            await query;
            await PrepareAuditResults(auditClock);
            if(!closing) { ShowResults(defenderTask.Result,firewallTask.Result); ShowThreatSnapshot(threatsTask.Result); reportSnapshot=new SecurityReportSnapshot(defenderTask.Result,firewallTask.Result,threatsTask.Result,DateTime.UtcNow); }
        } catch {
            if(!closing) { reportSnapshot=null; ShowResults(Unknown("Status query failed."),Unknown("Status query failed.")); ShowThreatSnapshot(new ThreatSnapshot()); }
        } finally {
            auditPreparing=false;checking=false;
            if(!closing) {
                UpdateRefreshButton();
                ScheduleNextRefresh();
            }
        }
    }
    [STAThread]
    static int Main(string[] args) {
        #if QUARK_DEVELOPER
        return RunScenarioLab(args);
#else
        QuarkInstance instance=null;
        try {
                        if(args.Length==1 && args[0]=="--standard-mode" && AppFirewall.IsAdministrator()) return 124;
            if(args.Length==1 && args[0]=="--networkcheck") {
                var snapshot=ReadNetworkSnapshot();
                Console.WriteLine("IPv4: "+snapshot.Ipv4+"; IPv6: "+snapshot.Ipv6+"; endpoints: "+snapshot.Rows.Count);
                if(!snapshot.Ipv4) Console.WriteLine("IPv4 error: "+snapshot.Ipv4Error);
                if(!snapshot.Ipv6) Console.WriteLine("IPv6 error: "+snapshot.Ipv6Error);
                return 0;
            }
            if(args.Length==1 && args[0]=="--check") {
                Console.WriteLine("Defender: "+Defender().Label);
                Console.WriteLine("Firewall: "+Firewall().Label);
                return 0;
            }
            if(args.Length==0 || args[0]!="--selftest") {
                elevatedSession=AppFirewall.IsAdministrator(); instance=new QuarkInstance();
                if(!instance.Acquire(elevatedSession)) return 0;
            }
            using(var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("Dashboard.xaml")) {
                window=(Window)XamlReader.Load(stream);
            }
            refresh=Get<Button>("Refresh"); summary=Get<TextBlock>("Summary"); updated=Get<TextBlock>("Updated");
            using(var iconStream=Assembly.GetExecutingAssembly().GetManifestResourceStream("Quark.ico")) {
                var decoder=new IconBitmapDecoder(iconStream,BitmapCreateOptions.PreservePixelFormat,BitmapCacheOption.OnLoad);
                window.Icon=decoder.Frames[decoder.Frames.Count-1];
            }
            if(args.Length==0 || args[0]!="--selftest") preferences=QuarkPreferences.Load();
            RefreshSeconds=preferences.RefreshSeconds;
            ConfigureAutoRefresh(); ApplyTheme(preferences.Dark); UpdateTrayControls();
            UpdateReleaseControls(); SetRiskFilter("All"); UpdateNavigationSelection(); UpdateCategoryControls(); UpdateAlertView(); UpdateHealthView();
            Get<TextBlock>("UpdateStatus").Text=preferences.AutoReleaseChecks?"Startup and daily checks enabled while Quark is open.":"Automatic checks disabled. Manual checks remain available.";
            if(args.Length>=1 && args[0]=="--selftest") {
                if(!BoundedIconCache.SelfTest() || !SnapshotReputationLookup.SelfTest() || !ReputationRangeIndex.SelfTest()) return 92;
                if(!WelcomePolicy.SelfTest() || new QuarkPreferences().WelcomeSeen || !QuarkPreferences.Parse(new QuarkPreferences{WelcomeSeen=true}.Serialize()).WelcomeSeen) return 100;
                if(!StartupSupport.SelfTest() || new QuarkPreferences().StartInTray || !QuarkPreferences.Parse(new QuarkPreferences{TrayMode=true,StartInTray=true}.Serialize()).StartInTray) return 99;
                if(!StandardModePolicy.SelfTest() || !TrayPolicy.SelfTest() || !NotificationReadiness.SelfTest() || new QuarkPreferences().TrayMode || !QuarkPreferences.Parse(new QuarkPreferences{TrayMode=true}.Serialize()).TrayMode) return 84;
                if(!ActivityStore.SelfTest() || QuarkPreferences.Parse("History=Off").HistoryEnabled || QuarkPreferences.Parse(new QuarkPreferences{HistoryEnabled=false}.Serialize()).HistoryEnabled) return 81;
                historyRows.Add(ActivityStore.Make("Scans","scan","Good","Sample scan","",DateTime.UtcNow));
                historyRows.Add(ActivityStore.Make("Protection","defender","Warning","Sample state","",DateTime.UtcNow));
                SelectPage("history");
                if(Get<StackPanel>("HistoryPage").Visibility!=Visibility.Visible || refresh.Visibility!=Visibility.Collapsed || Get<ListBox>("HistoryList").Items.Count!=2) return 82;
                historyFilter="Scans"; UpdateHistoryView();
                if(Get<ListBox>("HistoryList").Items.Count!=1) return 83;
                historyRows.Clear(); historyFilter="All"; SelectPage(false);
                if(Get<TextBlock>("BrandName").Text!="Quark" || window.Title!="Quark" || window.Icon==null) return 13;
                if(window.WindowStyle!=WindowStyle.SingleBorderWindow || window.ResizeMode!=ResizeMode.CanResize || System.Windows.Shell.WindowChrome.GetWindowChrome(window)!=null) return 33;
                if(refreshTimer.Interval!=TimeSpan.FromSeconds(30) || refreshTimer.IsEnabled) return 9;
                ScheduleNextRefresh();
                if(!refreshTimer.IsEnabled) return 10;
                refreshTimer.Stop();
                checking=true; ScheduleNextRefresh();
                if(refreshTimer.IsEnabled) return 11;
                checking=false; closing=true; ScheduleNextRefresh();
                if(refreshTimer.IsEnabled) return 12;
                closing=false;
                var good=new SecurityStatus("On","Test","Good");
                var warning=new SecurityStatus("Off","Test","Warning");
                var unknown=Unknown("Test");
                ShowResults(good,good);
                if(summary.Text!="Both monitored protections are enabled") return 2;
                ShowResults(unknown,good);
                if(summary.Text!="Some checks could not be completed") return 3;
                ShowResults(warning,unknown);
                if(summary.Text!="Some protection settings need review") return 4;
                var enabled = SummarizeFirewall(new[]{Profile(true),Profile(true),Profile(true)});
                var mixed = SummarizeFirewall(new[]{Profile(false),Profile(true),Profile(true)});
                var partial = SummarizeFirewall(new[]{Profile(true),Profile(null),Profile(true)});
                var uncertain = SummarizeFirewall(new[]{Profile(null),Profile(false),Profile(true)});
                if(enabled.State!="Good" || mixed.State!="Warning" || partial.State!="Unknown" || uncertain.State!="Warning") return 5;
                ShowResults(good,mixed);
                if(Get<TextBlock>("DomainStatus").Text!="Off" || Get<TextBlock>("PrivateStatus").Text!="On" || Get<TextBlock>("PublicStatus").Text!="On") return 6;
                ShowResults(good,partial);
                if(Get<TextBlock>("PrivateStatus").Text!="Unknown" || Get<TextBlock>("DomainStatus").Text!="On") return 7;
                ShowResults(good,Unknown("Test"));
                foreach(var name in ProfileNames) if(Get<TextBlock>(name+"Status").Text!="Unknown") return 8;
                var detailMock=new SecurityStatus("On","Microsoft Defender real-time protection is enabled.","Good",null,new[]{"1.415.10.0","19 Dec 2026, 10:00","1.1.24050.5","19 Dec 2026, 09:30","Not recorded"});
                ShowResults(detailMock,mixed);
                if(Get<TextBlock>("SignatureVersion").Text!="1.415.10.0" || Get<TextBlock>("FullScan").Text!="Not recorded") return 14;
                ShowResults(Unknown("Unavailable"),mixed);
                if(Get<TextBlock>("SignatureUpdated").Text!="Unknown" || Get<TextBlock>("ThreatStatus").Text!="Unknown") return 15;
                SelectPage(true);
                if(Get<StackPanel>("DefenderPage").Visibility!=Visibility.Visible || Get<StackPanel>("OverviewPage").Visibility!=Visibility.Collapsed) return 16;
                SelectPage(false);
                if(Get<StackPanel>("OverviewPage").Visibility!=Visibility.Visible || Get<StackPanel>("DefenderPage").Visibility!=Visibility.Collapsed) return 17;
                var requested=DateTime.UtcNow;
                if(IsNewQuickScan(null,null,requested) || IsNewQuickScan(requested.AddMinutes(-1),null,requested)) return 18;
                if(IsNewQuickScan(requested,requested,requested) || !IsNewQuickScan(requested.AddSeconds(1),requested.AddMinutes(-1),requested)) return 19;
                DisplayScanState("Mock scan request",true,false);
                if(Get<Button>("QuickScanButton").IsEnabled || Get<ProgressBar>("QuickScanProgress").Visibility!=Visibility.Visible) return 20;
                scanAwaitingCompletion=true; scanRequestedAtUtc=requested;
                quickScanBeforeRequest=requested.AddMinutes(-2);
                ObserveQuickScan(new SecurityStatus("On","Test","Good",null,null,requested.AddSeconds(1)));
                if(scanAwaitingCompletion || !Get<Button>("QuickScanButton").IsEnabled || Get<ProgressBar>("QuickScanProgress").Visibility!=Visibility.Collapsed) return 21;
                DisplayScanState("Mock failure",false,true);
                if(!Get<Button>("QuickScanButton").IsEnabled) return 22;
                var id=Guid.NewGuid();
                var different=Guid.NewGuid();
                var mockXml="<Event><EventData><Data Name='Scan ID'>"+id+"</Data><Data Name='Scan Parameters Index'>1</Data></EventData></Event>";
                var started=ParseScanEvent(1000,requested.AddSeconds(1),mockXml);
                var finished=ParseScanEvent(1001,requested.AddSeconds(5),mockXml);
                var stopped=ParseScanEvent(1002,requested.AddSeconds(4),mockXml);
                if(started==null || !started.IsQuick || started.ScanId!=id) return 23;
                var records=new List<DefenderScanEvent>{started,new DefenderScanEvent(1001,different,true,requested.AddSeconds(2)),finished};
                if(MatchStart(records,requested)!=started || MatchEnd(records,started)!=finished) return 24;
                if(MatchEnd(new List<DefenderScanEvent>{started,stopped},started)!=stopped) return 25;
                if(MatchStart(new List<DefenderScanEvent>{new DefenderScanEvent(1000,id,false,requested.AddSeconds(1))},requested)!=null) return 26;
                observedStart=started; observedEnd=stopped; scanAwaitingCompletion=true;
                ShowObservedEnd();
                if(scanAwaitingCompletion || Get<TextBlock>("ScanSessionStatus").Text!="Stopped") return 27;
                // Reproduce the user's missing WMI confirmation after a real completion event.
                observedEnd=finished; scanAwaitingCompletion=true;
                ApplyScanReply(String.Empty);
                if(scanAwaitingCompletion || Get<TextBlock>("ScanSessionStatus").Text!="Completed") return 35;
                observedEnd=null; observedStart=started; scanAwaitingCompletion=true;
                lastQuickScanEndUtc=null;
                ApplyScanReply(String.Empty);
                if(!scanAwaitingCompletion || Get<TextBlock>("ScanSessionStatus").Text!="Scanning") return 36;
                observedStart=null; scanAwaitingCompletion=true;
                ApplyScanReply(String.Empty);
                if(!scanAwaitingCompletion || Get<TextBlock>("ScanSessionStatus").Text!="Awaiting status") return 37;
                scanAwaitingCompletion=false;
                observedStart=started; observedEnd=finished; ShowObservedEnd();
                if(Get<TextBlock>("ScanSessionStatus").Text!="Completed") return 28;
                observedStart=null; observedEnd=null;
                Get<TextBlock>("ScanElapsed").Visibility=Visibility.Collapsed;
                DisplayScanState("Microsoft Defender handles detection and remediation.",false,false,"Ready");
                // Native layouts: IPv4 row (24 bytes) and IPv6 row (56 bytes).
                var v4=new byte[28];
                v4[0]=1; v4[4]=5; v4[8]=127;v4[11]=1;v4[12]=0xC0;v4[13]=0x01;
                v4[16]=8;v4[17]=8;v4[18]=8;v4[19]=8;v4[20]=0x01;v4[21]=0xBB;v4[24]=42;
                var four=ParseTcpTable(v4,false)[0];
                if(four.Local!="127.0.0.1:49153" || four.Remote!="8.8.8.8:443" || four.Pid!=42 || four.State!="Established") return 29;
                var v6=new byte[60];
                v6[0]=1;v6[19]=1;v6[24]=0x01;v6[25]=0xBB;v6[52]=2;v6[56]=9;
                var six=ParseTcpTable(v6,true)[0];
                if(six.Local!="[::1]:443" || six.Remote!="—" || six.State!="Listening" || six.Pid!=9) return 30;
                SelectPage("network");
                if(Get<StackPanel>("NetworkPage").Visibility!=Visibility.Visible || Get<StackPanel>("OverviewPage").Visibility!=Visibility.Collapsed) return 31;
                var sample=new NetworkSnapshot {Ipv4=true,Ipv6=true};
                sample.Rows.Add(new TcpConnectionRow {Application="Example browser",Pid=1024,Remote="203.0.113.8:443",Local="192.0.2.1:50142",Protocol="TCP (v4)",State="Established"});
                sample.Rows.Add(new TcpConnectionRow {Application="Example service",Pid=2048,Remote="[::1]:443",Local="[::1]:50141",Protocol="TCP (v6)",State="Established"});
                sample.Rows.Add(new TcpConnectionRow {Application="Example listener",Pid=3072,Remote="—",Local="0.0.0.0:8080",Protocol="TCP (v4)",State="Listening"});
                sample.Rows.Add(new TcpConnectionRow {Application="Example closing",Pid=4096,Remote="203.0.113.15:443",Local="192.0.2.1:50143",Protocol="TCP (v4)",State="Closing"});
                ClassifyConnectionRisk(sample.Rows[0],IPAddress.Parse("192.0.2.1"),IPAddress.Parse("203.0.113.8"));
                ClassifyConnectionRisk(sample.Rows[1],IPAddress.IPv6Loopback,IPAddress.IPv6Loopback);
                ClassifyConnectionRisk(sample.Rows[2],IPAddress.Any,IPAddress.Any);
                ClassifyConnectionRisk(sample.Rows[3],IPAddress.Parse("192.0.2.1"),IPAddress.Parse("203.0.113.15"));
                if(sample.Rows[0].Risk!="Non-public" || sample.Rows[1].Risk!="Local only" || sample.Rows[2].Risk!="Review") return 43;
                if(four.Risk!="Unassessed" || six.Risk!="Local only") return 44;
                var mapped=new TcpConnectionRow {State="Listening"};
                ClassifyConnectionRisk(mapped,IPAddress.Parse("::ffff:127.0.0.1"),IPAddress.IPv6Any);
                if(mapped.Risk!="Local only") return 45;
                // Synthetic fixtures are not reputation claims about any real IP.
                var now=DateTime.UtcNow;
                var stamp=(long)(now-new DateTime(1970,1,1,0,0,0,DateTimeKind.Utc)).TotalSeconds;
                string metadata="{\"timestamp\":"+stamp+",\"copyright\":\"Synthetic test only\"}";
                string ipv4="{\"cidr\":\"8.8.8.0/25\",\"sblid\":\"TEST-V4\"}\n"+metadata;
                string ipv6="{\"cidr\":\"2600:abcd::/33\",\"sblid\":\"TEST-V6\"}\n"+metadata;
                reputation=ReputationDatabase.Parse(ipv4,ipv6,now);
                var testRisk=new TcpConnectionRow{State="Established"};
                ClassifyConnectionRisk(testRisk,IPAddress.Parse("192.168.0.10"),IPAddress.Parse("8.8.8.127"));
                if(testRisk.Risk!="High risk" || !testRisk.RiskReason.Contains("TEST-V4")) return 50;
                ClassifyConnectionRisk(testRisk,IPAddress.Parse("192.168.0.10"),IPAddress.Parse("8.8.8.128"));
                if(testRisk.Risk!="No listing") return 51;
                ClassifyConnectionRisk(testRisk,IPAddress.Parse("192.168.0.10"),IPAddress.Parse("::ffff:8.8.8.10"));
                if(testRisk.Risk!="High risk") return 52;
                ClassifyConnectionRisk(testRisk,IPAddress.IPv6Loopback,IPAddress.Parse("2600:abcd:7fff::1"));
                if(testRisk.Risk!="High risk") return 53;
                ClassifyConnectionRisk(testRisk,IPAddress.IPv6Loopback,IPAddress.Parse("2600:abcd:8000::1"));
                if(testRisk.Risk!="No listing") return 54;
                ClassifyConnectionRisk(testRisk,IPAddress.Parse("192.168.0.10"),IPAddress.Parse("192.168.0.1"));
                if(testRisk.Risk!="Non-public") return 55;
                reputation.V4.TimestampUtc=now.AddDays(-2);
                ClassifyConnectionRisk(testRisk,IPAddress.Parse("192.168.0.10"),IPAddress.Parse("8.8.8.8"));
                if(testRisk.Risk!="Stale match") return 56;
                ClassifyConnectionRisk(testRisk,IPAddress.Parse("192.168.0.10"),IPAddress.Parse("8.8.8.128"));
                if(testRisk.Risk!="Unassessed") return 57;
                bool rejected=false;
                try { ReputationFeed.Parse(ipv4.Replace("/25","/33"),4,now); } catch(InvalidDataException) { rejected=true; }
                if(!rejected) return 58;
                rejected=false;
                try { ReputationFeed.Parse("{\"cidr\":\"8.8.8.0/25\",\"sblid\":\"TEST\"}",4,now); } catch(InvalidDataException) { rejected=true; }
                if(!rejected) return 59;
                reputation=null;
                foreach(var row in sample.Rows) row.Icon=FallbackProcessIcon();
                if(sample.Rows[0].StateColor!="#0D7959" || sample.Rows[2].StateColor!="#8D5D08" || sample.Rows[3].StateColor!="#B13845" || sample.Rows[0].Icon==null) return 38;
                ShowNetworkSnapshot(sample);
                if(!Get<TextBlock>("NetworkCount").Text.Contains("4 TCP endpoints")) return 32;
                if(!ConnectionObservationTracker.SelfTest()) return 81;
                Get<TextBox>("NetworkSearch").Text="browser";RefilterConnections();
                if(Get<DataGrid>("NetworkTable").Items.Count!=1) return 82;
                Get<TextBox>("NetworkSearch").Text="";SetRiskFilter("Review");
                if(Get<DataGrid>("NetworkTable").Items.Count!=1) return 83;
                SetRiskFilter("All");
                Get<DataGrid>("NetworkTable").SelectedItem=sample.Rows[0];connectionDetailsOpen=true;UpdateConnectionDetails();
                if(Get<Border>("ConnectionDetailsCard").Visibility!=Visibility.Visible || Get<TextBlock>("ConnectionRemote").Text!=sample.Rows[0].Remote || Get<Button>("ConnectionFirewall").IsEnabled) return 84;
                ShowNetworkSnapshot(sample);
                if(Get<DataGrid>("NetworkTable").SelectedItem==null || Get<Border>("ConnectionDetailsCard").Visibility!=Visibility.Visible) return 85;
                var unchangedSource=Get<DataGrid>("NetworkTable").ItemsSource;
                var stableSample=new NetworkSnapshot{Ipv4=true,Ipv6=true};
                foreach(var r in sample.Rows) stableSample.Rows.Add(new TcpConnectionRow{Application=r.Application,Pid=r.Pid,Remote=r.Remote,Local=r.Local,Protocol=r.Protocol,State=r.State,Icon=r.Icon,Risk=r.Risk,RiskReason=r.RiskReason,ExecutablePath=r.ExecutablePath,ProcessStartTicks=r.ProcessStartTicks});
                ShowNetworkSnapshot(stableSample);
                if(!Object.ReferenceEquals(unchangedSource,Get<DataGrid>("NetworkTable").ItemsSource) || Get<DataGrid>("NetworkTable").SelectedItem==null) return 93;
                stableSample.Rows[0].State="Closing";
                ShowNetworkSnapshot(stableSample);
                if(Object.ReferenceEquals(unchangedSource,Get<DataGrid>("NetworkTable").ItemsSource) || Get<DataGrid>("NetworkTable").SelectedItem==null) return 94;
                ShowNetworkSnapshot(sample);
                connectionDetailsOpen=false;UpdateConnectionDetails();
                SelectPage(false);
                if(!AppFirewall.OwnershipSelfTest()) return 60;
                SelectPage("apps");
                if(Get<StackPanel>("AppFirewallPage").Visibility!=Visibility.Visible || Get<StackPanel>("NetworkPage").Visibility!=Visibility.Collapsed || Get<TextBlock>("PageTitle").Text!="App firewall") return 61;
                var mockApps=new List<AppFirewallRow>{
                    new AppFirewallRow{Name="Example browser",Path=@"C:\Program Files\Browser\browser.exe",Blocked=false,Icon=FallbackProcessIcon()},
                    new AppFirewallRow{Name="Example media app",Path=@"C:\Program Files\Media\media.exe",Blocked=true,Icon=FallbackProcessIcon()}
                };
                Get<DataGrid>("AppFirewallTable").ItemsSource=mockApps;
                Get<TextBlock>("AppFirewallStatus").Text="2 apps | Read-only preview";
                if(mockApps[0].Status!="No Quark rule" || mockApps[1].Status!="Block rule" || mockApps[1].Color!="#B13845") return 62;
                if(Get<Button>("BlockApp").IsEnabled || Get<Button>("RestoreApp").IsEnabled) return 63;
                var firewallGrid=Get<DataGrid>("AppFirewallTable");
                appFirewallReadable=true;
                firewallGrid.SelectedIndex=0;
                UpdateAppFirewallControls(false);
                if(Get<TextBlock>("AppFirewallAccessStatus").Text!="Administrator access required" || Get<Button>("AppFirewallAdmin").Visibility!=Visibility.Visible || Get<Button>("BlockApp").IsEnabled || Get<Button>("RestoreApp").IsEnabled) return 107;
                UpdateAppFirewallControls(true);
                if(Get<Button>("ReturnStandardFirewall").Visibility!=Visibility.Visible || Get<Button>("ReturnStandardTray").Visibility!=Visibility.Visible || !Get<Button>("ReturnStandardFirewall").IsEnabled) return 125; if(Get<TextBlock>("AppFirewallAccessStatus").Text!="Administrator access enabled" || Get<Button>("AppFirewallAdmin").Visibility!=Visibility.Collapsed || !Get<Button>("BlockApp").IsEnabled || Get<Button>("RestoreApp").IsEnabled) return 108;
                firewallGrid.SelectedIndex=1;
                UpdateAppFirewallControls(true);
                if(Get<Button>("BlockApp").IsEnabled || !Get<Button>("RestoreApp").IsEnabled) return 109;
                appFirewallReadable=false;
                UpdateAppFirewallControls(true);
                if(Get<Button>("BlockApp").IsEnabled || Get<Button>("RestoreApp").IsEnabled) return 110;
                UpdateAppFirewallControls(false);
                                if(Get<Button>("ReturnStandardFirewall").Visibility!=Visibility.Collapsed || Get<Button>("ReturnStandardTray").Visibility!=Visibility.Collapsed) return 126;
                appFirewallBusy=true; UpdateStandardModeControls(true);
                if(Get<Button>("ReturnStandardFirewall").IsEnabled || Get<Button>("ReturnStandardTray").IsEnabled) return 127;
                appFirewallBusy=false; UpdateStandardModeControls(false);
                firewallGrid.SelectedIndex=-1;
                if(Get<System.Windows.Documents.Hyperlink>("ReputationTerms")==null) return 64;
                SelectPage(false);
                var noActive=new ThreatSnapshot{Available=true};
                ShowThreatSnapshot(noActive);
                if(Get<TextBlock>("ThreatCount").Text!="No active threats reported") return 39;
                var active=new ThreatSnapshot{Available=true};
                active.ActiveNames.Add("Example threat");
                ShowThreatSnapshot(active);
                if(Get<TextBlock>("ThreatCount").Text!="1 active threat entry" || !Get<TextBlock>("ThreatNames").Text.Contains("Example threat")) return 40;
                ShowThreatSnapshot(new ThreatSnapshot());
                if(Get<TextBlock>("ThreatCount").Text!="Threat status unavailable") return 41;
                ShowThreatSnapshot(new ThreatSnapshot{Available=true,Incomplete=true});
                if(Get<TextBlock>("ThreatCount").Text!="Threat status incomplete") return 42;
                ShowThreatSnapshot(noActive);
                if(QuarkPreferences.Parse("Theme=Dark\nRefresh=60").RefreshSeconds!=60 || !QuarkPreferences.Parse("Theme=Dark\nRefresh=60").Dark || QuarkPreferences.Parse("Refresh=3").RefreshSeconds!=30) return 70;
                var roundTrip=QuarkPreferences.Parse(new QuarkPreferences{Dark=true,RefreshSeconds=0}.Serialize());
                if(!roundTrip.Dark || roundTrip.RefreshSeconds!=0) return 71;
                SelectPage("settings");
                if(Get<StackPanel>("SettingsPage").Visibility!=Visibility.Visible || refresh.Visibility!=Visibility.Collapsed) return 72;
                preferences.Dark=true; ApplyTheme(true);
                if(((SolidColorBrush)window.Resources["ThemeCanvas"]).Color!=(Color)ColorConverter.ConvertFromString("#0D1C30")) return 73;
                SetRefreshInterval(0,false);
                if(refreshTimer.IsEnabled || RefreshSeconds!=0) return 74;
                SetRefreshInterval(60,false);
                if(!refreshTimer.IsEnabled || refreshTimer.Interval!=TimeSpan.FromSeconds(60)) return 75;
                refreshTimer.Stop(); SetRefreshInterval(30,false); refreshTimer.Stop();
                preferences.Dark=false; ApplyTheme(false); SelectPage(false);
                if(ReleaseSupport.Page()!="https://github.com/QuarkHQ/Quark/releases" || QuarkPreferences.Parse("OfficialUpdateChecks=Off").AutoReleaseChecks || !QuarkPreferences.Parse("ReleaseRepository=other/repo\nAutoReleaseChecks=Off").AutoReleaseChecks) return 76;
                if(window.FindName("UpdateRepository")!=null || window.FindName("SaveUpdateRepository")!=null || !Get<Button>("CheckForUpdates").IsEnabled) return 97;
                var stableOnly=ReleaseSupport.Parse("[{\"tag_name\":\"v9.0.0-beta\",\"draft\":false,\"prerelease\":true},{\"tag_name\":\"v3.1.0\",\"draft\":false,\"prerelease\":false}]",true);
                if(stableOnly==null || stableOnly.Tag!="v3.1.0") return 98;
                var currentVersion=new Version(2,6,0);
                var releases=ReleaseSupport.Parse("[{\"tag_name\":\"v9.0.0\",\"draft\":true,\"prerelease\":false},{\"tag_name\":\"v2.6.0-beta\",\"draft\":false,\"prerelease\":true},{\"tag_name\":\"v2.6.0\",\"draft\":false,\"prerelease\":false}]");
                if(releases==null || releases.Tag!="v2.6.0" || !releases.IsNewer(currentVersion,true) || releases.IsNewer(currentVersion,false)) return 77;
                if(ReleaseSupport.Parse("[]")!=null || ReleaseSupport.Parse("[{\"tag_name\":\"bogus\",\"draft\":false,\"prerelease\":false}]")!=null) return 78;
                var updatePrefs=QuarkPreferences.Parse(new QuarkPreferences{Notifications=true,AutoReleaseChecks=true,LastReleaseAttemptUtc=new DateTime(2026,12,20,0,0,0,DateTimeKind.Utc)}.Serialize());
                if(!updatePrefs.Notifications || !updatePrefs.AutoReleaseChecks || updatePrefs.LastReleaseAttemptUtc.Year!=2026) return 79;
                if(!AlertStore.SelfTest() || !ProtectionAlertTracker.SelfTest() || QuarkNotificationIcon.AlertFlags(false)!=17 || QuarkNotificationIcon.AlertFlags(true)!=2) return 80;
                bool notificationPreference=preferences.Notifications; preferences.Notifications=false; UpdateNotificationWarning(false);
                if(Get<Border>("NotificationWarning").Visibility!=Visibility.Visible || (string)Get<Button>("NotificationWarningAction").Content!="Enable notifications")return 80;
                preferences.Notifications=notificationPreference; UpdateNotificationWarning(false);
                if(Get<TextBlock>("NotificationTestStatus").Visibility!=Visibility.Collapsed) return 120;
                notificationTestPending=true;SetNotificationTestStatus("Waiting for Windows");UpdateNotificationControls();
                if(Get<TextBlock>("NotificationTestStatus").Visibility!=Visibility.Visible || Get<Button>("TestNotification").IsEnabled) return 121;
                FinishNotificationTest("No display confirmation received from Windows.");
                if(notificationTestPending || !Get<TextBlock>("NotificationTestStatus").Text.StartsWith("No display confirmation")) return 122;
                SetNotificationTestStatus(null);
                if(Get<TextBlock>("NotificationTestStatus").Visibility!=Visibility.Collapsed) return 123;
                if(!ReleaseSupport.UpdateFlowSelfTest() || !UpdateDownload.SelfTest()) return 111;
                if(Get<Button>("GetAvailableUpdate").Visibility!=Visibility.Collapsed) return 112;
                availableUpdate=new QuarkRelease{Tag="v4.3.0",Version=new Version(4,3,0),Stable=true};
                UpdateReleaseControls();
                if(Get<Button>("GetAvailableUpdate").Visibility!=Visibility.Visible || !Get<Button>("GetAvailableUpdate").IsEnabled || Get<Border>("UpdateBanner").Visibility!=Visibility.Visible || !Get<TextBlock>("UpdateBannerTitle").Text.Contains("v4.3.0")) return 113;
                releaseChecking=true; UpdateReleaseControls();
                if(Get<Button>("GetAvailableUpdate").IsEnabled) return 114;
                releaseChecking=false; availableUpdate=null; UpdateReleaseControls(); if(Get<Border>("UpdateBanner").Visibility!=Visibility.Collapsed) return 128;
                if(args.Length==2 && args[1]=="--welcome-choice") return WelcomeDialog.TestChoice(window,false) && WelcomeDialog.TestChoice(window,true)?0:101;
                if(args.Length==4 && args[1]=="--welcome-preview") { ApplyTheme(args[3]=="dark"); var preview=new WelcomeDialog(window,WelcomeStartup.Available,null); preview.SavePreview(args[2]); return 0; }
                if(args.Length==2 && args[1]=="--ui-matrix") return TestFocusUi();
                if(args.Length==2 && args[1]=="--new-features") return TestNewFeatures();
                if(args.Length==2 && args[1]=="--recommendations") return TestRecommendations();
                if(args.Length==2 && args[1]=="--reports-history") return TestReportsAndHistory();
                if(args.Length==2 && args[1]=="--update-handoff") return UpdateDownload.HandoffSelfTest() && TestWhatsNew()?0:181;
                if(args.Length==2 && args[1]=="--tray-lifecycle") return TestTrayLifecycle();
                if(args.Length==2 && args[1]=="--network-read") {
                    for(int i=0;i<5;i++) { var read=ReadNetworkSnapshot(); if(!read.Ipv4 && !read.Ipv6) return 95; foreach(var row in read.Rows) if(row.Icon==null || !row.Icon.IsFrozen || String.IsNullOrEmpty(row.Risk)) return 96; } return 0;
                }
                if(args.Length>=2) {
                    ShowResults(new SecurityStatus("On","Microsoft Defender real-time protection is enabled.","Good"),
                        mixed);
                    if(args.Length>=3) { if(args[2]=="history") { historyRows=new List<ActivityEntry>{ActivityStore.Make("Protection","defender","Good","Defender real-time protection: On","Microsoft Defender real-time protection is enabled.",DateTime.UtcNow),ActivityStore.Make("Scans","quick-scan","Good","Quick scan: Completed","Defender reported completion; this does not certify the device is threat-free.",DateTime.UtcNow.AddMinutes(-5)),ActivityStore.Make("Firewall","app-action","Info","Outbound block rule removed","Example app - Quark rule change returned successfully.",DateTime.UtcNow.AddMinutes(-8)),ActivityStore.Make("Protection","firewall","Warning","Windows Firewall: Review","Disabled profiles: Domain",DateTime.UtcNow.AddMinutes(-10))}; SelectPage("history"); } else if(args[2]=="alerts") { alertRows.Clear();CaptureAlert("Quark security alert","Illustrative threat report for layout preview.",true,false);CaptureAlert("Quark scan completed","Illustrative completed scan.",false,false);CaptureAlert("Quark update available","Illustrative update availability.",false,true);SelectPage("alerts"); } else if(args[2]=="health") { ShowResults(new SecurityStatus("On","Test protection status.","Good"),enabled);ShowThreatSnapshot(new ThreatSnapshot{Available=true});SelectPage("health"); } else if(args[2]=="settings" || args[2]=="updates" || args[2]=="update-available") { SelectPage("settings"); } else if(args[2]=="overview" || args[2]=="overview-healthy") { SelectPage(false); ShowThreatSnapshot(new ThreatSnapshot{Available=true}); if(args[2]=="overview-healthy")ShowResults(new SecurityStatus("On","Real-time protection is enabled.","Good"),enabled); } else if(args[2]=="apps") { SelectPage("apps"); UpdateAppFirewallControls(false); } else if(args[2]=="network" || args[2]=="connection") { SelectPage("network"); ShowNetworkSnapshot(sample); if(args[2]=="connection") { Get<DataGrid>("NetworkTable").SelectedItem=sample.Rows[0]; connectionDetailsOpen=true; UpdateConnectionDetails(); } } else { ShowResults(detailMock,mixed); SelectPage(true); } }
                    if(args.Length>=3 && args[2]=="update-available") { availableUpdate=new QuarkRelease {Tag="v4.3.0",Version=new Version(4,3,0),Stable=true}; UpdateReleaseControls(); Get<TextBlock>("UpdateStatus").Text="Illustrative update available: v4.3.0."; }
                                        if(args.Length>=3 && args[2]=="update-banner") {
                        SelectPage(false); availableUpdate=new QuarkRelease{Tag="v4.3.0",Version=new Version(4,3,0),Stable=true,AssetUrl="https://github.com/QuarkHQ/Quark/releases/download/v4.3.0/QuarkSetup-v4.3.0.exe",AssetDigest="sha256:"+new string('a',64),AssetSize=100};
                        UpdateReleaseControls();
                    }
                    if(args.Length>=4 && args[3]=="dark") { preferences.Dark=true; ApplyTheme(true); }
                    var root=(FrameworkElement)window.Content;
                    root.Measure(new Size(874,581)); root.Arrange(new Rect(0,0,874,581)); root.UpdateLayout();
                    if(args.Length>=3 && (args[2]=="updates" || args[2]=="update-available")) { Get<ScrollViewer>("PageScroll").ScrollToEnd(); root.UpdateLayout(); }
                    var bitmap=new RenderTargetBitmap(874,581,96,96,PixelFormats.Pbgra32);
                    bitmap.Render(root);
                    var encoder=new PngBitmapEncoder();encoder.Frames.Add(BitmapFrame.Create(bitmap));
                    using(var file=File.Create(args[1])) encoder.Save(file);
                }
                return 0;
            }
            Get<Button>("NavOverview").Click+=(s,e)=>SelectPage(false);
            Get<Button>("NavDefender").Click+=(s,e)=>SelectPage(true);
            Get<Button>("NavNetwork").Click+=(s,e)=>SelectPage("network");
            Get<TextBox>("NetworkSearch").TextChanged+=(s,e)=>RefilterConnections();
            Get<Button>("NetworkClearSearch").Click+=(s,e)=>Get<TextBox>("NetworkSearch").Text="";
            Get<Button>("RiskAll").Click+=(s,e)=>SetRiskFilter("All");
            Get<Button>("RiskHigh").Click+=(s,e)=>SetRiskFilter("High");
            Get<Button>("RiskReview").Click+=(s,e)=>SetRiskFilter("Review");
            Get<Button>("RiskNoListing").Click+=(s,e)=>SetRiskFilter("NoListing");
            Get<Button>("RiskUnassessed").Click+=(s,e)=>SetRiskFilter("Unassessed");
            Get<Button>("RiskLocal").Click+=(s,e)=>SetRiskFilter("Local");
            Get<DataGrid>("NetworkTable").SelectionChanged+=(s,e)=>UpdateConnectionDetails();
            Get<Button>("ViewConnection").Click+=(s,e)=>OpenConnectionDetails();
            Get<Button>("CloseConnectionDetails").Click+=(s,e)=>{ connectionDetailsOpen=false; UpdateConnectionDetails(); };
            Get<Button>("ConnectionFirewall").Click+=(s,e)=>OpenConnectionFirewall();
            Get<Button>("NavApps").Click+=(s,e)=>SelectPage("apps");
            Get<Button>("NavHistory").Click+=(s,e)=>SelectPage("history");
            foreach(string item in new[]{"All","Protection","Scans","Firewall"}) { string filter=item; Get<Button>("History"+item).Click+=(s,e)=>{historyFilter=filter; UpdateHistoryView();}; }
            Get<Button>("HistoryPause").Click+=(s,e)=>ToggleHistory();
            Get<Button>("HistoryClear").Click+=(s,e)=>ClearHistory();
            Get<Button>("NavSettings").Click+=(s,e)=>SelectPage("settings");
            Get<Button>("LightTheme").Click+=(s,e)=>ChooseTheme(false);
            Get<Button>("DarkTheme").Click+=(s,e)=>ChooseTheme(true);
            Get<Button>("Refresh15").Click+=(s,e)=>SetRefreshInterval(15,true);
            Get<Button>("Refresh30").Click+=(s,e)=>SetRefreshInterval(30,true);
            Get<Button>("Refresh60").Click+=(s,e)=>SetRefreshInterval(60,true);
            Get<Button>("Refresh120").Click+=(s,e)=>SetRefreshInterval(120,true);
            Get<Button>("RefreshManual").Click+=(s,e)=>SetRefreshInterval(0,true);
            Get<Button>("ManageReputation").Click+=(s,e)=>SelectPage("network");
            Get<Button>("ToggleTrayMode").Click+=(s,e)=>ToggleTrayMode();
            Get<Button>("HideToTray").Click+=(s,e)=>HideTrayWindow();
            Get<Button>("OpenWelcomeGuide").Click+=(s,e)=>ShowWelcome(false); Get<Button>("OpenWhatsNew").Click+=(s,e)=>ShowWhatsNew(false);
            Get<Button>("ToggleStartup").Click+=(s,e)=>ToggleStartup();
            Get<Button>("ToggleStartInTray").Click+=(s,e)=>ToggleStartInTray();
            Get<Button>("ToggleNotifications").Click+=(s,e)=>ToggleNotifications();
            Get<Button>("TestNotification").Click+=(s,e)=>StartNotificationTest();
            Get<Button>("NotificationWarningAction").Click+=(s,e)=>NotificationWarningAction();
            window.Activated+=(s,e)=>{if(liveUi)UpdateNotificationWarning();};
            Get<Button>("ToggleAutoUpdateCheck").Click+=(s,e)=>ToggleReleaseChecks();
            Get<Button>("CheckForUpdates").Click+=(s,e)=>CheckUpdates(true);
            Get<Button>("OpenReleasePage").Click+=(s,e)=>OpenReleasePage();
            Get<Button>("GetAvailableUpdate").Click+=(s,e)=>OpenAvailableUpdate(); Get<Button>("UpdateBannerAction").Click+=(s,e)=>OpenAvailableUpdate();
            Get<Button>("SettingsPauseReputation").Click+=(s,e)=>ToggleReputationPreference();
                        Get<Button>("AppFirewallAdmin").Click+=OpenAppFirewallAdmin;
            Get<Button>("ReturnStandardFirewall").Click+=ReturnToStandardMode;
            Get<Button>("ReturnStandardTray").Click+=ReturnToStandardMode;
            Get<Button>("BlockApp").Click+=(s,e)=>ChangeAppFirewall(true);
            Get<Button>("RestoreApp").Click+=(s,e)=>ChangeAppFirewall(false);
            Get<DataGrid>("AppFirewallTable").SelectionChanged+=(s,e)=>UpdateAppFirewallControls();
            Get<Button>("OpenSecurity").Click+=OpenWindowsSecurity;
            Get<Button>("QuickScanButton").Click+=RequestQuickScan;
            Get<Button>("OverviewScan").Click+=(s,e)=>{SelectPage("defender");RequestQuickScan(s,e);};
            Get<Button>("OverviewThreatAction").Click+=(s,e)=>SelectPage("defender");
            Get<Button>("OverviewUpdateAction").Click+=(s,e)=>OpenUpdateSettings();
            refresh.Click+=(s,e)=>{ if(currentPage=="apps") RefreshAppFirewall(); else if(currentPage=="network") RefreshNetwork(); else StartCheck(s,e); };
            
            window.Closing+=HandleTrayClosing;
            window.Closed+=(s,e)=>{ closing=true; refreshTimer.Stop(); scanTimer.Stop(); networkTimer.Stop(); if(releaseTimer!=null) releaseTimer.Stop(); CloseNotifier(); };
            reputation=ReputationDatabase.Load();
            ShowReputationStatus();
            Get<Button>("UpdateReputation").Click+=(s,e)=>UpdateReputation();
            Get<Button>("PauseReputation").Click+=(s,e)=>ToggleReputationPreference();
            foreach(string name in new[]{"ReputationTerms","AboutReputationTerms"}) Get<System.Windows.Documents.Hyperlink>(name).Click+=(s,e)=>{ try { Process.Start(new ProcessStartInfo(ReputationDatabase.Terms){UseShellExecute=true}); } catch {} };
            activityStore=ActivityStore.Default(); LoadHistory(); alertStore=AlertStore.Default();LoadAlerts(); WireFocusFeatures(); WireRecommendations(); WireReportAndHistory();
            liveUi=true; ConfigureNotifications();
            releaseTimer=new DispatcherTimer { Interval=TimeSpan.FromHours(1) };
            releaseTimer.Tick+=(s,e)=>{ CheckUpdates(false); LoadHistory(); }; releaseTimer.Start();
            if(ShouldStartInTray(args)) {
                window.WindowState=WindowState.Minimized;
                bool loaded=false;
                window.Loaded+=(s,e)=>{ if(loaded) return; loaded=true; HideTrayWindow(); if(!trayHidden) window.WindowState=WindowState.Normal; StartCheck(s,e); CheckUpdates(false,true); };
            } else {
                bool rendered=false;
                window.ContentRendered+=(s,e)=>{ if(rendered) return; rendered=true; StartCheck(s,e); window.Dispatcher.BeginInvoke(new Action(()=>{if(WelcomePolicy.ShouldShow(preferences.WelcomeSeen,elevatedSession,args.Length==0)){ShowWelcome(true); if(preferences.WelcomeSeen)RememberWhatsNew();} else ShowWhatsNew(true); CheckUpdates(false,true);})); };
            }
            if(args.Length==1 && args[0]=="--app-firewall") window.ContentRendered+=(s,e)=>SelectPage("apps");
            var app=new Application { ShutdownMode=ShutdownMode.OnMainWindowClose };
            app.SessionEnding+=(s,e)=>{ exitRequested=true; };
            if(instance!=null) instance.Listen(()=>TrayDispatch(RestoreTrayWindow));
            app.Run(window);
            return 0;
        } catch(Exception ex) {
            if(args.Length>0) { Console.Error.WriteLine(ex); return 1; }
            MessageBox.Show("Quark could not start: "+ex.Message,"Quark");
            return 1;
        } finally { if(instance!=null) instance.Dispose(); }
#endif
    }
}


















