using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

static class ConnectionReviewPolicy {
    public static string Guidance(string risk,string state){
        switch(risk){
            case "High risk":return "Review whether the application and connection are expected. Check Windows Security if you are concerned; a listing alone is not proof of malware.";
            case "Stale match":return "Check for current reputation data before drawing conclusions. Do not rely on an expired listing.";
            case "Review":return state=="Listening"?"Check whether the application should accept connections. A listener alone does not confirm that it is reachable from the internet.":"Review whether this connection is expected.";
            case "No listing":return "No action is suggested by this limited reputation check. Continue to evaluate unfamiliar applications normally.";
            case "Local only":case "Non-public":return "Local or non-public endpoints are not assessed by the public reputation dataset. Review unexpected applications as usual.";
            default:return "Reputation could not be assessed. If desired, review the database status in Settings; an unknown result is not evidence of danger or safety.";
        }
    }
}
static class HistorySearchPolicy {
    public static bool Matches(ActivityEntry row,string category,string query,bool attentionOnly) {
        if(row==null || (category!="All" && row.Category!=category))return false;
        if(attentionOnly && row.Severity!="Warning" && row.Severity!="Danger" && row.Severity!="Unknown")return false;
        query=(query??"").Trim();
        return query.Length==0 || Contains(row.Title,query) || Contains(row.Detail,query) || Contains(row.Category,query) || Contains(row.LocalTime,query);
    }
    static bool Contains(string value,string query){return value!=null && value.IndexOf(query,StringComparison.OrdinalIgnoreCase)>=0;}
}

// Fixed, allowlisted statuses only. Never serialize raw Windows data, file names, paths,
// threat names, endpoints, history entries, machine identifiers or preference values.
sealed class SecurityReportSnapshot {
    public readonly DateTime CheckedUtc;
    readonly string defender,firewall,threats,domain,privateProfile,publicProfile;
    readonly DateTime? intelligence,quick,full;
    public SecurityReportSnapshot(SecurityStatus d,SecurityStatus f,ThreatSnapshot t,DateTime checkedUtc){
        CheckedUtc=checkedUtc;
        defender=Status(d);firewall=Status(f);
        domain=Profile(f,0);privateProfile=Profile(f,1);publicProfile=Profile(f,2);
        threats=t==null?"Not confirmed":t.ActiveNames.Count>0?(t.Available && !t.Incomplete?"Active entries reported":"Active entries reported (listing incomplete)"):t.Available && !t.Incomplete?"No active entries reported":"Not confirmed";
        intelligence=d==null?null:d.SignatureUpdatedUtc;quick=d==null?null:d.QuickScanEndUtc;full=d==null?null:d.FullScanEndUtc;
    }
    static string Status(SecurityStatus s){return s==null?"Not confirmed":s.State=="Good"?"Reported enabled":s.State=="Warning"?"Needs review":"Not confirmed";}
    static string Profile(SecurityStatus s,int i){return s==null || s.Profiles==null || s.Profiles.Length<=i?"Not confirmed":Status(s.Profiles[i]);}
    string Date(DateTime? value){return value.HasValue && value.Value.Year>=2000 && value.Value<=CheckedUtc?value.Value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'",CultureInfo.InvariantCulture):"Not confirmed";}
    public string Render(Version version,DateTime generatedUtc){
        return String.Join(Environment.NewLine,new[]{
            "QUARK | SECURITY REPORT","Version: "+version.ToString(3),"Generated: "+generatedUtc.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'",CultureInfo.InvariantCulture),
            "Windows status observed: "+CheckedUtc.ToUniversalTime().ToString("yyyy-MM-dd HH:mm 'UTC'",CultureInfo.InvariantCulture),"",
            "PROTECTION", "Defender real-time protection: "+defender,"Windows Firewall: "+firewall,"  Domain: "+domain,"  Private: "+privateProfile,"  Public: "+publicProfile,"Reported threats: "+threats,"",
            "DEFENDER RECORDS", "Security intelligence updated: "+Date(intelligence),"Last recorded quick scan: "+Date(quick),"Last recorded full scan: "+Date(full),"",
            "LIMITATIONS", "This is a read-only snapshot of Windows-reported status, not a malware scan, independent audit or guarantee of safety.","An unavailable check is not evidence of an infection or of safety.","No device names, usernames, IP addresses, app paths, threat names or raw activity entries are included.","The report is saved only to a location selected by the user; Quark does not upload it."});
    }
}

partial class Program {
    static SecurityReportSnapshot reportSnapshot;
    static void RefreshReportControls(){
        Get<Button>("PreviewSecurityReport").IsEnabled=!checking && reportSnapshot!=null;
        Get<TextBlock>("SecurityReportStatus").Text=checking?"Waiting for the current check to finish.":reportSnapshot==null?"Run a security audit to prepare a report.":"Latest completed check: "+reportSnapshot.CheckedUtc.ToLocalTime().ToString("dd MMM yyyy, HH:mm:ss");
    }
    static void OpenSecurityReport(){
        if(checking || reportSnapshot==null || closing)return;
        var snapshot=reportSnapshot; BuildSecurityReportDialog(snapshot,snapshot.Render(CurrentReleaseVersion(),DateTime.UtcNow)).ShowDialog();
    }
    static Window BuildSecurityReportDialog(SecurityReportSnapshot snapshot,string report){
        var dialog=new Window{Title="Security report",Width=640,Height=620,MinWidth=360,MinHeight=340,MaxHeight=Math.Max(340,SystemParameters.WorkArea.Height-32),WindowStartupLocation=WindowStartupLocation.CenterOwner,ShowInTaskbar=false,Icon=window.Icon,FontFamily=new FontFamily("Segoe UI")};
        if(window.IsVisible)dialog.Owner=window; dialog.Resources.MergedDictionaries.Add(window.Resources); dialog.Background=(Brush)window.Resources["ThemeCanvas"];
        var panel=new DockPanel{Margin=new Thickness(18)};dialog.Content=panel;
        var help=new TextBlock{Text="Preview exactly what will be exported. Save only if you want a local text file.",TextWrapping=TextWrapping.Wrap,Foreground=(Brush)window.Resources["ThemeText"],Margin=new Thickness(0,0,0,12)};DockPanel.SetDock(help,Dock.Top);panel.Children.Add(help);
        var actions=new WrapPanel{HorizontalAlignment=HorizontalAlignment.Right,Margin=new Thickness(0,12,0,0)};DockPanel.SetDock(actions,Dock.Bottom);panel.Children.Add(actions);
        var close=new Button{Content="Close",IsCancel=true,Padding=new Thickness(14,8,14,8),Margin=new Thickness(0,0,8,0)};
        var save=new Button{Content="Save report...",Padding=new Thickness(14,8,14,8)};
        close.Style=save.Style=(Style)window.Resources[typeof(Button)];actions.Children.Add(close);actions.Children.Add(save);close.Click+=(s,e)=>dialog.Close();
        var preview=new TextBox{Text=report,IsReadOnly=true,TextWrapping=TextWrapping.Wrap,VerticalScrollBarVisibility=ScrollBarVisibility.Auto,Background=(Brush)window.Resources["ThemeCard"],Foreground=(Brush)window.Resources["ThemeText"],BorderBrush=(Brush)window.Resources["ThemeBorder"],Padding=new Thickness(10),FontSize=13};
        System.Windows.Automation.AutomationProperties.SetName(preview,"Security report preview");panel.Children.Add(preview);
        save.Click+=(s,e)=>{
            var picker=new Microsoft.Win32.SaveFileDialog{Title="Save Quark security report",Filter="Text files (*.txt)|*.txt",DefaultExt=".txt",AddExtension=true,OverwritePrompt=true,FileName="Quark-security-report-"+snapshot.CheckedUtc.ToString("yyyy-MM-dd",CultureInfo.InvariantCulture)};
            if(picker.ShowDialog(dialog)!=true)return;
            try{File.WriteAllText(picker.FileName,report,new UTF8Encoding(false));MessageBox.Show(dialog,"Security report saved locally.","Quark",MessageBoxButton.OK,MessageBoxImage.Information);}
            catch{MessageBox.Show(dialog,"The report could not be saved. Choose a writable location and try again.","Quark",MessageBoxButton.OK,MessageBoxImage.Warning);}
        };
        return dialog;
    }
    static void WireReportAndHistory(){
        Get<Button>("PreviewSecurityReport").Click+=(s,e)=>OpenSecurityReport();
        Get<TextBox>("HistorySearch").TextChanged+=(s,e)=>UpdateHistoryView();
        Get<Button>("HistoryResetFilters").Click+=(s,e)=>{historyFilter="All";Get<CheckBox>("HistoryAttentionOnly").IsChecked=false;Get<TextBox>("HistorySearch").Text="";UpdateHistoryView();};
        Get<CheckBox>("HistoryAttentionOnly").Click+=(s,e)=>UpdateHistoryView();
    }
    static int TestReportsAndHistory(){
        var now=new DateTime(2026,12,26,12,0,0,DateTimeKind.Utc);
        if(!ConnectionReviewPolicy.Guidance("High risk","Established").Contains("not proof") || !ConnectionReviewPolicy.Guidance("Review","Listening").Contains("does not confirm") || !ConnectionReviewPolicy.Guidance("Unassessed","Established").Contains("not evidence"))return 192;
        if(!QuarkAlert.Create("Protection","Critical","Quark security alert","",now).Recommendation.Contains("Windows Security") || !QuarkAlert.Create("Scans","Warning","Quark scan failed","",now).Recommendation.Contains("does not establish"))return 193;
        var hidden=new SecurityStatus("PRIVATE_LABEL","C:\\private\\fixture.exe","Good",null,null,now.AddDays(-1),now.AddDays(1),null);
        var threat=new ThreatSnapshot{Available=true};threat.AddActive("PRIVATE_THREAT_FIXTURE",null);
        var report=new SecurityReportSnapshot(hidden,hidden,threat,now).Render(new Version(4,2,0),now);
        if(report.Contains("PRIVATE_LABEL") || report.Contains("fixture.exe") || report.Contains("PRIVATE_THREAT_FIXTURE") || !report.Contains("Active entries reported") || !report.Contains("Security intelligence updated: Not confirmed"))return 182;
        var partial=new SecurityReportSnapshot(null,null,new ThreatSnapshot{Available=true,Incomplete=true},now).Render(new Version(4,2,0),now);
        if(!partial.Contains("Reported threats: Not confirmed") || partial.Contains("No active entries reported"))return 183;
        var rows=new List<ActivityEntry>{ActivityStore.Make("Scans","scan","Good","Sample scan","Completed",now),ActivityStore.Make("Protection","defender","Warning","Status review","Check Defender",now),ActivityStore.Make("Firewall","rule","Unknown","Rule state","Not confirmed",now)};
        if(!HistorySearchPolicy.Matches(rows[1],"Protection"," DEFENDER ",true) || HistorySearchPolicy.Matches(rows[0],"All","",true) || HistorySearchPolicy.Matches(rows[1],"Scans","review",false))return 184;
        historyRows=rows;historyFilter="All";WireReportAndHistory();SelectPage("history");
        Get<TextBox>("HistorySearch").Text="defender";if(Get<ListBox>("HistoryList").Items.Count!=1)return 185;
        Get<TextBox>("HistorySearch").Text="";Get<CheckBox>("HistoryAttentionOnly").IsChecked=true;UpdateHistoryView();if(Get<ListBox>("HistoryList").Items.Count!=2)return 186;
        Get<Button>("HistoryResetFilters").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));if(Get<ListBox>("HistoryList").Items.Count!=3 || Get<CheckBox>("HistoryAttentionOnly").IsChecked==true || Get<TextBox>("HistorySearch").Text!="")return 190; historyRows.Clear();UpdateHistoryView();
        reportSnapshot=null;RefreshReportControls();if(Get<Button>("PreviewSecurityReport").IsEnabled)return 187;
        reportSnapshot=new SecurityReportSnapshot(hidden,hidden,threat,now);RefreshReportControls();if(!Get<Button>("PreviewSecurityReport").IsEnabled)return 188;
        checking=true;RefreshReportControls();if(Get<Button>("PreviewSecurityReport").IsEnabled)return 189;checking=false;
        foreach(bool dark in new[]{false,true}){
            ApplyTheme(dark);var dialog=BuildSecurityReportDialog(reportSnapshot,report);var root=(FrameworkElement)dialog.Content;
            foreach(var size in new[]{new Size(360,340),new Size(620,580)}){root.Measure(size);root.Arrange(new Rect(0,0,size.Width,size.Height));root.UpdateLayout();if(root.ActualWidth<=0 || root.ActualHeight<=0)return 191;}
        }
        reportSnapshot=null;RefreshReportControls();return 0;
    }
}
