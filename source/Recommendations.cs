using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;

sealed class SecurityRecommendation {
    public string Title {get;private set;}
    public string Detail {get;private set;}
    public string Action {get;private set;}
    public string Target {get;private set;}
    public SecurityRecommendation(string title,string detail,string action,string target){
        Title=title;Detail=detail;Action=action;Target=target;
    }
}
static class RecommendationPolicy {
    // Advisory thresholds, not Microsoft compliance rules or evidence of infection.
    const int IntelligenceReviewDays=7, ScanReviewDays=14;
    static DateTime? ValidDate(DateTime? value,DateTime now){
        return value.HasValue && value.Value.Year>=2000 && value.Value<=now?value:null;
    }
    public static List<SecurityRecommendation> Evaluate(SecurityStatus defender,SecurityStatus firewall,string threats,DateTime now){
        var rows=new List<SecurityRecommendation>();
        if(threats=="Active")rows.Add(new SecurityRecommendation("Review reported threats","Defender reported active threat entries. Review the reports under Protection.","Review protection","protection"));
        if(defender==null || firewall==null || threats=="Checking")return rows;
        if(defender.State=="Warning")rows.Add(new SecurityRecommendation("Review real-time protection","Defender reports protection is off. Another antivirus may be active.","Open Windows Security","windows"));
        if(firewall.State=="Warning")rows.Add(new SecurityRecommendation("Review firewall protection","One or more Windows Firewall profiles are disabled.","Open Windows Security","windows"));
        if(defender.State=="Unknown" || firewall.State=="Unknown" || threats!="Clear" && threats!="Active")rows.Add(new SecurityRecommendation("Some checks could not be confirmed","Windows did not provide complete protection or threat status.","Review audit","audit"));
        if(defender.State=="Good"){
            var sig=ValidDate(defender.SignatureUpdatedUtc,now);
            var quick=ValidDate(defender.QuickScanEndUtc,now);
            var full=ValidDate(defender.FullScanEndUtc,now);
            var latest=quick.HasValue && (!full.HasValue || quick.Value>full.Value)?quick:full;
            if(sig.HasValue && (now-sig.Value).TotalDays>=IntelligenceReviewDays)
                rows.Add(new SecurityRecommendation("Check security intelligence","Defender's recorded intelligence update is at least seven days old.","Open Windows Security","windows"));
            if(latest.HasValue && (now-latest.Value).TotalDays>=ScanReviewDays)
                rows.Add(new SecurityRecommendation("Consider a quick scan","The latest available recorded quick or full scan is at least 14 days old.","Review scan options","protection"));
            if(!sig.HasValue || !latest.HasValue)
                rows.Add(new SecurityRecommendation("Review available security records","A valid intelligence update timestamp or completed scan date was not available. This does not establish a security problem.","Review protection","protection"));
        }
        return rows;
    }
    public static bool SelfTest(){
        var now=new DateTime(2026,12,23,12,0,0,DateTimeKind.Utc);
        var enabled=new SecurityStatus("On","","Good",null,null,now.AddDays(-2),now.AddDays(-1),now.AddDays(-20));
        var stale=new SecurityStatus("On","","Good",null,null,now.AddDays(-14),now.AddDays(-7),now.AddDays(-20));
        var recentFull=new SecurityStatus("On","","Good",null,null,now.AddDays(-30),now.AddDays(-1),now.AddDays(-1));
        var future=new SecurityStatus("On","","Good",null,null,now.AddDays(1),now.AddDays(1),null);
        var disabled=new SecurityStatus("Off","","Warning");
        var unknown=new SecurityStatus("Unknown","","Unknown");
        var rows=Evaluate(enabled,enabled,"Clear",now);
        if(rows.Count!=0 || Evaluate(recentFull,enabled,"Clear",now).Count!=0)return false;
        rows=Evaluate(stale,enabled,"Clear",now);if(rows.Count!=2 || rows[0].Target!="windows" || rows[1].Target!="protection")return false;
        rows=Evaluate(disabled,disabled,"Active",now);if(rows.Count!=3 || rows[0].Target!="protection")return false;
        rows=Evaluate(future,enabled,"Clear",now);if(rows.Count!=1 || rows[0].Title!="Review available security records")return false;
        if(Evaluate(unknown,enabled,"Unknown",now).Count!=1 || Evaluate(null,null,"Checking",now).Count!=0)return false;
        return Evaluate(null,null,"Active",now).Count==1;
    }
}
partial class Program {
    static SecurityStatus recommendationDefender,recommendationFirewall;
    static string recommendationKey;
    static void UpdateRecommendations(){
        var status=Get<TextBlock>("RecommendationSummary");
        var list=Get<ItemsControl>("RecommendationList");
        bool waiting=checking || overviewThreatState=="Checking" || recommendationDefender==null || recommendationFirewall==null;
        var rows=waiting?new List<SecurityRecommendation>():RecommendationPolicy.Evaluate(recommendationDefender,recommendationFirewall,overviewThreatState,DateTime.UtcNow);
        status.Text=waiting?"Waiting for the latest Windows checks.":rows.Count==0?"No recommendations from the monitored checks. This is not a full security assessment.":rows.Count+" recommendation"+(rows.Count==1?"":"s")+" based on the latest monitored checks.";
        string key=String.Join("|",rows.ConvertAll(r=>r.Title).ToArray());
        if(key!=recommendationKey){recommendationKey=key;list.ItemsSource=rows;}
    }
    static void WireRecommendations(){
        Get<ItemsControl>("RecommendationList").AddHandler(Button.ClickEvent,new RoutedEventHandler((s,e)=>{
            var button=e.OriginalSource as Button;
            var row=button==null?null:button.DataContext as SecurityRecommendation;
            if(row==null || checking)return;
            if(row.Target=="protection")SelectPage("defender");
            else if(row.Target=="audit")SelectPage("health");
            else if(row.Target=="windows")OpenWindowsSecurity(button,e);
        }));
    }
    static Button FindRecommendationButton(DependencyObject node){
        var button=node as Button;if(button!=null)return button;
        for(int i=0;i<System.Windows.Media.VisualTreeHelper.GetChildrenCount(node);i++){
            button=FindRecommendationButton(System.Windows.Media.VisualTreeHelper.GetChild(node,i));
            if(button!=null)return button;
        }
        return null;
    }
    static int TestRecommendations(){
        if(!RecommendationPolicy.SelfTest())return 171;
        var now=DateTime.UtcNow;
        var good=new SecurityStatus("On","","Good",null,null,now.AddDays(-2),now.AddDays(-1),now.AddDays(-3));
        ShowResults(good,good);ShowThreatSnapshot(new ThreatSnapshot{Available=true});
        if(Get<ItemsControl>("RecommendationList").Items.Count!=0 || !Get<TextBlock>("RecommendationSummary").Text.StartsWith("No recommendations"))return 172;
        var bad=new ThreatSnapshot{Available=true};bad.AddActive("Test fixture",null);
        ShowThreatSnapshot(bad);
        if(Get<ItemsControl>("RecommendationList").Items.Count!=1)return 173;
        checking=true;UpdateRecommendations();if(Get<ItemsControl>("RecommendationList").Items.Count!=0)return 174;
        checking=false;UpdateRecommendations();if(Get<ItemsControl>("RecommendationList").Items.Count!=1)return 175;
        ShowThreatSnapshot(new ThreatSnapshot{Available=false});
        if(Get<ItemsControl>("RecommendationList").Items.Count!=1)return 176;
        // Render populated cards in both themes and exercise internal action routing.
        WireRecommendations();
        var root=(FrameworkElement)window.Content;
        foreach(bool dark in new[]{false,true}){
            ApplyTheme(dark);SelectPage("overview");
            ShowThreatSnapshot(bad);
            foreach(var size in new[]{new Size(634,461),new Size(944,641),new Size(1264,801)}){
                root.Measure(size);root.Arrange(new Rect(0,0,size.Width,size.Height));root.UpdateLayout();
                var button=FindRecommendationButton(Get<ItemsControl>("RecommendationList"));
                if(button==null || button.ActualWidth<=0 || button.ActualHeight<=0 || (string)button.Content!="Review protection")return 177;
            }
            var action=FindRecommendationButton(Get<ItemsControl>("RecommendationList"));
            action.RaiseEvent(new RoutedEventArgs(Button.ClickEvent,action));
            if(Get<StackPanel>("DefenderPage").Visibility!=Visibility.Visible)return 178;
            SelectPage("overview");ShowThreatSnapshot(new ThreatSnapshot{Available=false});
            root.Measure(new Size(944,641));root.Arrange(new Rect(0,0,944,641));root.UpdateLayout();
            action=FindRecommendationButton(Get<ItemsControl>("RecommendationList"));
            if(action==null || (string)action.Content!="Review audit")return 179;
            action.RaiseEvent(new RoutedEventArgs(Button.ClickEvent,action));
            if(Get<StackPanel>("HealthPage").Visibility!=Visibility.Visible)return 180;
        }
        return 0;
    }
}
