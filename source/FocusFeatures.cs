using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;

partial class Program {
    static AlertStore alertStore;
    static List<QuarkAlert> alertRows=new List<QuarkAlert>();
    static bool unreadOnly,alertStorageFailed;
    static string CategoryForAlert(string title,bool update){return update?"Updates":title.StartsWith("Quark scan",StringComparison.Ordinal)?"Scans":"Protection";}
    static bool CategoryEnabled(string category){return category=="Updates"?preferences.NotifyUpdates:category=="Scans"?preferences.NotifyScans:preferences.NotifyProtection;}
    static void LoadAlerts(){
        if(alertStore!=null && preferences.HistoryEnabled){
            try{alertRows=alertStore.Load(DateTime.UtcNow);alertStorageFailed=false;}catch{alertStorageFailed=true;}
        }
        UpdateAlertView();
    }
    static void CaptureAlert(string title,string message,bool warning,bool update){
        var now=DateTime.UtcNow;
        var category=CategoryForAlert(title,update);
        string severity=title=="Quark security alert"?"Critical":warning?"Warning":"Info";
        // Alerts contain fixed summaries only; never persist threat names, endpoints, or executable paths.
        if(category=="Scans" && warning)message="Quark could not confirm a completed quick scan. Review protection status.";
        var a=QuarkAlert.Create(category,severity,LimitText(title,120),LimitText(message,260),now);
        if(alertStore!=null && preferences.HistoryEnabled){
            try{alertRows=alertStore.Add(a,now);alertStorageFailed=false;UpdateAlertView();return;}catch{alertStorageFailed=true;}
        }
        alertRows.Add(a);AlertStore.Trim(alertRows,now);UpdateAlertView();
    }
    static void UpdateAlertView(){
        int unread=0; foreach(var alert in alertRows) if(!alert.Read) unread++;
        var bell=Get<Button>("OpenAlerts");
        Get<Border>("AlertBadge").Visibility=unread==0?Visibility.Collapsed:Visibility.Visible;
        string description=unread==0?"Open security alerts":"Open security alerts, "+unread+" unread";
        System.Windows.Automation.AutomationProperties.SetName(bell,description);
        bell.ToolTip=unread==0?"Security alerts":"Unread security alerts";
        if(liveUi && (currentPage!="alerts" || trayHidden)) return;
        var list=Get<ListBox>("AlertList");
        var selected=list.SelectedItem as QuarkAlert;
        var rows=alertRows.FindAll(a=>!unreadOnly || !a.Read);
        list.ItemsSource=rows;
        if(selected!=null)list.SelectedItem=rows.Find(a=>a.Id==selected.Id);
        Get<TextBlock>("AlertCount").Text=unread+" new | "+rows.Count+" shown";
        Get<TextBlock>("AlertEmpty").Visibility=rows.Count==0?Visibility.Visible:Visibility.Collapsed;
        Get<TextBlock>("AlertStorageStatus").Text=alertStorageFailed?"Saved alerts unavailable. New alerts may only appear for this session.":preferences.HistoryEnabled?"Stored locally for up to 30 days (200 alerts).":"History is paused; new alerts are kept in this session only.";
        Get<Button>("AlertAll").Content=unreadOnly?"Show all":"Show unread";
        Get<Button>("AlertMarkAll").IsEnabled=unread>0;
        UpdateAlertActions();
    }
    static void UpdateAlertActions(){
        var selected=Get<ListBox>("AlertList").SelectedItem as QuarkAlert;
        Get<Button>("AlertMarkRead").IsEnabled=selected!=null && !selected.Read;
        Get<Button>("AlertReview").IsEnabled=selected!=null;
    }
    static void MarkAlerts(bool all){
        var selected=Get<ListBox>("AlertList").SelectedItem as QuarkAlert;
        var ids=new HashSet<string>();
        foreach(var a in alertRows)if(!a.Read && (all || (selected!=null && a.Id==selected.Id))){a.Read=true;ids.Add(a.Id);}
        if(ids.Count>0 && alertStore!=null && preferences.HistoryEnabled){
            try{var stored=alertStore.MarkRead(ids,DateTime.UtcNow);alertRows=stored;alertStorageFailed=false;}catch{alertStorageFailed=true;}
        }
        UpdateAlertView();
    }
    static void ReviewAlert(){
        var selected=Get<ListBox>("AlertList").SelectedItem as QuarkAlert;
        if(selected==null)return;
        string category=selected.Category;
        MarkAlerts(false);
        if(category=="Updates")OpenUpdateSettings();else if(selected.Title=="Quark protection warning" || selected.Title=="Quark protection status unavailable" || selected.Title=="Quark protection restored")SelectPage("overview");else SelectPage("defender");
    }
    static void UpdateCategoryControls(){
        Get<CheckBox>("NotifyProtection").IsChecked=preferences.NotifyProtection;
        Get<CheckBox>("NotifyScans").IsChecked=preferences.NotifyScans;
        Get<CheckBox>("NotifyUpdates").IsChecked=preferences.NotifyUpdates;
        Get<CheckBox>("NotifySounds").IsChecked=preferences.NotifySounds;
    }
    static void ReadCategoryControls(){
        preferences.NotifyProtection=Get<CheckBox>("NotifyProtection").IsChecked==true;
        preferences.NotifyScans=Get<CheckBox>("NotifyScans").IsChecked==true;
        preferences.NotifyUpdates=Get<CheckBox>("NotifyUpdates").IsChecked==true;
        preferences.NotifySounds=Get<CheckBox>("NotifySounds").IsChecked==true;
        PersistPreferences();
    }
    static bool auditPreparing;
    const int AuditMinimumMs=1200;
    static int AuditRemainingMilliseconds(long elapsed){return (int)Math.Max(0,AuditMinimumMs-Math.Max(0,elapsed));}
    static async System.Threading.Tasks.Task PrepareAuditResults(System.Diagnostics.Stopwatch elapsed){
        if(elapsed==null || closing)return;
        int remaining=AuditRemainingMilliseconds(elapsed.ElapsedMilliseconds);
        if(remaining<=0)return;
        auditPreparing=true;
        UpdateHealthView();
        await System.Threading.Tasks.Task.Delay(remaining);
    }
    static void UpdateHealthView(){
        UpdateRecommendations();
        Get<TextBlock>("HealthHeadline").Text=auditPreparing?"Preparing audit results":checking?"Checking monitored protections":overviewThreatState=="Active" || overviewProtectionState=="Warning"?"Attention needed":overviewProtectionState=="Checking" || overviewThreatState=="Checking"?"Checking protection":overviewProtectionState=="Good" && overviewThreatState=="Clear"?"Monitored checks passed":"Some checks could not be confirmed";
        Get<TextBlock>("HealthGuidance").Text=auditPreparing?"Windows checks have returned. Quark is preparing the results.":checking?"Quark is reading the latest Windows protection and threat status.":overviewThreatState=="Active"?"Review the reported threats in Protection.":overviewProtectionState=="Warning"?"Review the Defender and firewall status below.":overviewProtectionState=="Good" && overviewThreatState=="Clear"?"Defender and firewall are enabled; no active threats were reported. This is not a full malware scan.":"Refresh the checks or review Windows Security if the information remains unavailable.";
        Get<TextBlock>("HealthChecked").Text=auditPreparing?"Preparing result summary...":updated==null?"Not checked":updated.Text;
        Get<ProgressBar>("AuditProgress").Visibility=checking?Visibility.Visible:Visibility.Collapsed;
        Get<Button>("HealthRefresh").IsEnabled=!checking; RefreshReportControls();
    }
    static void OpenHealthCheck(){SelectPage("health");StartCheck(Get<Button>("HealthRefresh"),EventArgs.Empty);}
    static void WireFocusFeatures(){
        Get<Button>("OpenAlerts").Click+=(s,e)=>{SelectPage("alerts");LoadAlerts();};
        Get<Button>("HealthOpen").Click+=(s,e)=>OpenHealthCheck();
        Get<Button>("HealthRefresh").Click+=(s,e)=>StartCheck(s,e);
        Get<Button>("HealthReview").Click+=(s,e)=>SelectPage("defender");
        Get<Button>("AlertAll").Click+=(s,e)=>{unreadOnly=!unreadOnly;UpdateAlertView();};
        Get<Button>("AlertMarkRead").Click+=(s,e)=>MarkAlerts(false);
        Get<Button>("AlertMarkAll").Click+=(s,e)=>MarkAlerts(true);
        Get<Button>("AlertReview").Click+=(s,e)=>ReviewAlert();
        Get<ListBox>("AlertList").SelectionChanged+=(s,e)=>UpdateAlertActions();
        foreach(string name in new[]{"NotifyProtection","NotifyScans","NotifyUpdates","NotifySounds"})
            Get<CheckBox>(name).Click+=(s,e)=>ReadCategoryControls();
    }
    static int TestNewFeatures(){
        if(!AlertStore.SelfTest())return 151;
        if(AuditRemainingMilliseconds(0)!=1200 || AuditRemainingMilliseconds(300)!=900 || AuditRemainingMilliseconds(1200)!=0 || AuditRemainingMilliseconds(2000)!=0)return 163;
        if((string)Get<Button>("HealthOpen").Content!="Security audit" || (string)Get<Button>("HealthRefresh").Content!="Run security audit")return 164;
        var defaults=QuarkPreferences.Parse("Notifications=On");
        if(!defaults.NotifyProtection || !defaults.NotifyUpdates || !defaults.NotifyScans || !defaults.NotifySounds)return 152;
        var parsed=QuarkPreferences.Parse(new QuarkPreferences{NotifyProtection=false,NotifyScans=false,NotifyUpdates=false,NotifySounds=false}.Serialize());
        if(parsed.NotifyProtection || parsed.NotifyScans || parsed.NotifyUpdates || parsed.NotifySounds)return 153;
        if(CategoryForAlert("Quark scan completed",false)!="Scans" || CategoryForAlert("Quark update available",true)!="Updates" || CategoryForAlert("Quark security alert",false)!="Protection")return 162;
        if(QuarkNotificationIcon.AlertFlags(true,true)!=18 || QuarkNotificationIcon.AlertFlags(false,true)!=17)return 154;
        SelectPage("overview"); alertRows.Clear();UpdateAlertView();var offscreenList=Get<ListBox>("AlertList").ItemsSource;bool original=preferences.Notifications;preferences.Notifications=false;liveUi=true; try{Notify("Quark security alert","Test threat summary",true,false);Notify("Quark scan completed","Test scan summary",false,false);Notify("Quark update available","Test release summary",false,true);}finally{liveUi=false;preferences.Notifications=original;}
        if(!Object.ReferenceEquals(offscreenList,Get<ListBox>("AlertList").ItemsSource) || Get<Border>("AlertBadge").Visibility!=Visibility.Visible)return 194;
        SelectPage("alerts");
        if(alertRows.Count!=3 || Get<ListBox>("AlertList").Items.Count!=3 || !Get<Button>("AlertMarkAll").IsEnabled || Get<Border>("AlertBadge").Visibility!=Visibility.Visible)return 155;
        Get<ListBox>("AlertList").SelectedIndex=0;MarkAlerts(false);
        if(alertRows.FindAll(a=>a.Read).Count!=1)return 156;
        unreadOnly=true;UpdateAlertView();if(Get<ListBox>("AlertList").Items.Count!=2)return 157;
        MarkAlerts(true);if(Get<ListBox>("AlertList").Items.Count!=0 || Get<Button>("AlertMarkAll").IsEnabled || Get<Border>("AlertBadge").Visibility!=Visibility.Collapsed)return 158;
        SelectPage("health");var good=new SecurityStatus("On","","Good");
        ShowResults(good,good);ShowThreatSnapshot(new ThreatSnapshot{Available=true});UpdateHealthView();
        if(Get<TextBlock>("HealthHeadline").Text!="Monitored checks passed")return 159;
        var active=new ThreatSnapshot{Available=true};active.AddActive("Fixture threat",null);ShowThreatSnapshot(active);UpdateHealthView();
        if(Get<TextBlock>("HealthHeadline").Text!="Attention needed")return 160;
        ShowThreatSnapshot(new ThreatSnapshot{Available=false});UpdateHealthView();
        if(Get<TextBlock>("HealthHeadline").Text!="Some checks could not be confirmed")return 161;
        return 0;
    }
}
