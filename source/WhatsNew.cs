using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

static class WhatsNewPolicy {
    public static bool ShouldShow(bool welcomeSeen,bool elevated,bool visible,string last,Version current){
        if(!welcomeSeen || elevated || !visible || current==null)return false;
        Version seen;return !Version.TryParse(last,out seen) || seen<current;
    }
}

sealed class WhatsNewDialog : Window {
    readonly Window source;
    readonly StackPanel body=new StackPanel();
    public WhatsNewDialog(Window owner,string version){
        source=owner;Title="What's new in Quark";Width=540;SizeToContent=SizeToContent.Height;
        MaxHeight=Math.Max(320,SystemParameters.WorkArea.Height-32);
        WindowStartupLocation=WindowStartupLocation.CenterOwner;ResizeMode=ResizeMode.NoResize;ShowInTaskbar=false;Icon=owner.Icon;
        Resources.MergedDictionaries.Add(owner.Resources);
        Background=BrushFor("ThemeCanvas");FontFamily=new FontFamily("Segoe UI");
        var scroll=new ScrollViewer{VerticalScrollBarVisibility=ScrollBarVisibility.Auto,HorizontalScrollBarVisibility=ScrollBarVisibility.Disabled,Content=body};Content=scroll;
        body.Margin=new Thickness(24);
        body.Children.Add(Label("What's new in Quark "+version,25,true,"ThemeText",0,12));
        AddRow("Security reports","Preview and save a privacy-friendly local summary of the latest completed security check.");
        AddRow("Activity history search","Find recorded events by text or date, filter by category and show items needing attention.");
        AddRow("Clearer security guidance","Connection details and alerts explain what was observed and suggest appropriate next steps.");
        var done=new Button{Content="Done",IsDefault=true,IsCancel=true,HorizontalAlignment=HorizontalAlignment.Right,Padding=new Thickness(19,9,19,9),Margin=new Thickness(0,8,0,0)};
        done.Style=(Style)owner.Resources[typeof(Button)];done.Click+=(s,e)=>Close();body.Children.Add(done);
    }
    Brush BrushFor(string key){return (Brush)source.Resources[key];}
    TextBlock Label(string text,double size,bool bold,string color,double top,double bottom){
        return new TextBlock{Text=text,FontSize=size,FontWeight=bold?FontWeights.SemiBold:FontWeights.Normal,Foreground=BrushFor(color),TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,top,0,bottom)};
    }
    void AddRow(string title,string description){
        var panel=new StackPanel();panel.Children.Add(Label(title,16,true,"ThemeText",0,4));panel.Children.Add(Label(description,13,false,"ThemeMuted",0,0));
        body.Children.Add(new Border{Child=panel,Background=BrushFor("ThemeCard"),BorderBrush=BrushFor("ThemeBorder"),BorderThickness=new Thickness(1),CornerRadius=new CornerRadius(10),Padding=new Thickness(14),Margin=new Thickness(0,0,0,8)});
    }
}
partial class Program {
    static bool whatsNewOpen;
    static void RememberWhatsNew(){
        var version=CurrentReleaseVersion();Version saved;
        if(!Version.TryParse(preferences.LastWhatsNewVersion,out saved) || saved<version){preferences.LastWhatsNewVersion=version.ToString(3);PersistPreferences();}
    }
    static void ShowWhatsNew(bool automatic){
        if(whatsNewOpen || closing || exitRequested || !window.IsVisible || trayHidden)return;
        if(automatic && !WhatsNewPolicy.ShouldShow(preferences.WelcomeSeen,elevatedSession,window.IsVisible,preferences.LastWhatsNewVersion,CurrentReleaseVersion()))return;
        whatsNewOpen=true;
        try{
            var dialog=new WhatsNewDialog(window,CurrentReleaseVersion().ToString(3));dialog.Owner=window;dialog.ShowDialog();RememberWhatsNew();
        }catch{}finally{whatsNewOpen=false;}
    }
    static bool TestWhatsNew(){
        var version=new Version(4,2,0);
        if(!WhatsNewPolicy.ShouldShow(true,false,true,"",version) || !WhatsNewPolicy.ShouldShow(true,false,true,"4.0.0",version) ||
            !WhatsNewPolicy.ShouldShow(true,false,true,"4.1.0",version) || WhatsNewPolicy.ShouldShow(true,false,true,"4.2.0",version) ||
            WhatsNewPolicy.ShouldShow(false,false,true,"",version) || WhatsNewPolicy.ShouldShow(true,true,true,"",version) ||
            WhatsNewPolicy.ShouldShow(true,false,false,"",version))return false;
        var saved=new QuarkPreferences{LastWhatsNewVersion="4.1.0"};
        if(QuarkPreferences.Parse(saved.Serialize()).LastWhatsNewVersion!="4.1.0" || QuarkPreferences.Parse("WhatsNewSeen=invalid").LastWhatsNewVersion!="")return false;
        foreach(bool dark in new[]{false,true}){
            ApplyTheme(dark);var dialog=new WhatsNewDialog(window,"4.2.0");
            var root=(FrameworkElement)dialog.Content;root.Measure(new Size(520,700));root.Arrange(new Rect(0,0,520,700));root.UpdateLayout();
            if(root.ActualWidth<=0 || root.ActualHeight<=0)return false;
        }
        return true;
    }
}
