using System;
using System.Collections.Generic;
using System.Globalization;

sealed class ConnectionObservationTracker {
    readonly Dictionary<string,DateTime> first=new Dictionary<string,DateTime>(StringComparer.OrdinalIgnoreCase);
    DateTime last=DateTime.MinValue;
    public static string Key(TcpConnectionRow row) {
        return row.Protocol+"|"+row.Pid+"|"+row.Local+"|"+row.Remote+"|"+row.ProcessStartTicks+"|"+row.ExecutablePath+"|"+row.Application;
    }
    public void Reset() { first.Clear();last=DateTime.MinValue; }
    public void Observe(IList<TcpConnectionRow> rows,DateTime now) {
        if(last!=DateTime.MinValue && (now<last || now-last>TimeSpan.FromSeconds(16))) Reset();
        var current=new Dictionary<string,DateTime>(StringComparer.OrdinalIgnoreCase);
        foreach(var row in rows) {
            string key=Key(row); DateTime at;
            if(!first.TryGetValue(key,out at)) at=now;
            row.FirstObservedUtc=at; row.LastObservedUtc=now; current[key]=at;
        }
        first.Clear();foreach(var pair in current) first[pair.Key]=pair.Value;last=now;
    }
    public static bool Match(TcpConnectionRow row,string query,string risk) {
        if(risk=="High" && row.Risk!="High risk") return false;
        if(risk=="Review" && row.Risk!="Review" && row.Risk!="Stale match") return false;
        if(risk=="NoListing" && row.Risk!="No listing") return false;
        if(risk=="Unassessed" && row.Risk!="Unassessed") return false;
        if(risk=="Local" && row.Risk!="Local only" && row.Risk!="Non-public") return false;
        query=(query??"").Trim();
        if(query.Length==0) return true;
        foreach(string value in new[]{row.Application,row.Local,row.Remote,row.Pid.ToString(CultureInfo.InvariantCulture),row.ExecutablePath,row.Protocol,row.State,row.Risk})
            if(value!=null && value.IndexOf(query,StringComparison.OrdinalIgnoreCase)>=0) return true;
        return false;
    }
    public static bool SelfTest() {
        var t=new ConnectionObservationTracker();
        var a=new TcpConnectionRow {Application="Example browser",Pid=25,Local="192.0.2.1:5000",Remote="203.0.113.3:443",Protocol="TCP (v4)",Risk="Stale match",State="Connecting"};
        var b=new TcpConnectionRow {Application=a.Application,Pid=a.Pid,Local=a.Local,Remote=a.Remote,Protocol=a.Protocol,Risk="High risk",State="Established"};
        DateTime now=new DateTime(2026,12,20,0,0,0,DateTimeKind.Utc);
        t.Observe(new[]{a},now); t.Observe(new[]{b},now.AddSeconds(5));
        if(b.FirstObservedUtc!=now || b.LastObservedUtc!=now.AddSeconds(5) || !Match(b,"BROWSER","High") || Match(a,"browser","High") || !Match(a,"203.0.113","Review") || !Match(a,"25","All") || Match(a,"unrelated","All")) return false;
        t.Observe(new TcpConnectionRow[0],now.AddSeconds(10));t.Observe(new[]{b},now.AddSeconds(15));
        if(b.FirstObservedUtc!=now.AddSeconds(15)) return false;
        t.Observe(new[]{b},now.AddSeconds(45));
        if(b.FirstObservedUtc!=now.AddSeconds(45)) return false;
        b.ProcessStartTicks=99;t.Observe(new[]{b},now.AddSeconds(50));
        return b.FirstObservedUtc==now.AddSeconds(50);
    }
}