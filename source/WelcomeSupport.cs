using System;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;

enum WelcomeStartup { Available, Registered, ExistingEntry, Unavailable, TutorialOnly }
static class WelcomePolicy {
    public static bool ShouldShow(bool seen,bool elevated,bool manual) { return !seen && !elevated && manual; }
    public static bool CanEnable(WelcomeStartup state,bool explicitRequest) { return state==WelcomeStartup.Available && explicitRequest; }
    public static bool SelfTest() {
        return ShouldShow(false,false,true) && !ShouldShow(true,false,true) && !ShouldShow(false,true,true) && !ShouldShow(false,false,false) &&
            CanEnable(WelcomeStartup.Available,true) && !CanEnable(WelcomeStartup.Available,false) &&
            !CanEnable(WelcomeStartup.Registered,true) && !CanEnable(WelcomeStartup.ExistingEntry,true) && !CanEnable(WelcomeStartup.Unavailable,true);
    }
}
sealed class WelcomeDialog : Window {
    readonly StackPanel body=new StackPanel();
    readonly Window source;
    readonly WelcomeStartup state;
    readonly Action enable;
    TextBlock status; Button skipButton,enableButton;
    public WelcomeDialog(Window owner,WelcomeStartup startup,Action register) {
        source=owner; state=startup; enable=register;
        Title="Welcome to Quark"; Width=590; SizeToContent=SizeToContent.Height; MaxHeight=Math.Max(420,SystemParameters.WorkArea.Height-32);
        WindowStartupLocation=WindowStartupLocation.CenterOwner; ResizeMode=ResizeMode.NoResize; ShowInTaskbar=false; Icon=owner.Icon;
        Resources.MergedDictionaries.Add(owner.Resources);
        Background=BrushFor("ThemeCanvas"); FontFamily=new FontFamily("Segoe UI Variable Text, Segoe UI");
        var scroller=new ScrollViewer{Background=BrushFor("ThemeCanvas"),VerticalScrollBarVisibility=ScrollBarVisibility.Auto,HorizontalScrollBarVisibility=ScrollBarVisibility.Disabled};
        scroller.Content=body; body.Margin=new Thickness(24,20,24,20); Content=scroller;
        body.Children.Add(Label("Welcome to Quark",27,true,"ThemeText",0,0));
        body.Children.Add(Label("Your Windows Security and network companion.",14,false,"ThemeMuted",4,14));
        AddRow("Overview","Check Defender and Firewall status. Use the refresh icon to update manually.");
        AddRow("Virus & threat protection","Request a Defender quick scan and review its reported result.");
        AddRow("Network activity","View active connections and optional local IP reputation checks.");
        AddRow("App firewall","Review or restore Quark firewall rules for supported apps. Changes require administrator approval.");
        AddRow("Activity history & settings","Review protection events, choose a theme and manage tray or startup options.");
        body.Children.Add(Label("Quark uses Windows Security; it is not a separate antivirus.",12,false,"ThemeMuted",2,12));
        var card=new Border{Background=BrushFor("ThemeCard"),BorderBrush=BrushFor("ThemeBorder"),BorderThickness=new Thickness(1),CornerRadius=new CornerRadius(9),Padding=new Thickness(15)};
        var panel=new StackPanel();card.Child=panel;
        if(state==WelcomeStartup.TutorialOnly) {
            panel.Children.Add(Label("You're ready",17,true,"ThemeText",0,5));
            panel.Children.Add(Label("Revisit this guide any time in Settings.",13,false,"ThemeMuted",0,10));
        } else {
            panel.Children.Add(Label("Start Quark with Windows?",17,true,"ThemeText",0,5));
            string description=state==WelcomeStartup.Available?"Optional: launch Quark when you sign in. You can change this later in Settings. Quark will open its window unless you enable tray startup separately.":
              state==WelcomeStartup.Registered?"Startup is already registered for this account. Your existing choice will be kept.":
              state==WelcomeStartup.ExistingEntry?"A different startup registration already exists. Manage it in Settings; this guide will not replace it.":
              "Automatic startup is available from Settings in a normally installed Quark session.";
            panel.Children.Add(Label(description,13,false,"ThemeMuted",0,12));
        }
        var controls=new WrapPanel{HorizontalAlignment=HorizontalAlignment.Right};
        var dismiss=skipButton=MakeButton(state==WelcomeStartup.Available?"Not now":"Done",true);
        dismiss.IsDefault=true; dismiss.IsCancel=true; dismiss.Click+=(s,e)=>Close();
        controls.Children.Add(dismiss);
        if(state==WelcomeStartup.Available) {
            var accept=enableButton=MakeButton("Enable startup",false);
            accept.Click+=(s,e)=>{
                try {
                    if(!WelcomePolicy.CanEnable(state,true) || enable==null) return;
                    enable(); Close();
                } catch {status.Text="Could not enable startup. You can try again in Settings or choose Not now.";status.Visibility=Visibility.Visible;}
            };
            controls.Children.Add(accept);
        }
        panel.Children.Add(controls);
        status=Label("",12,false,"ThemeWarning",8,0);status.Visibility=Visibility.Collapsed;panel.Children.Add(status);
        body.Children.Add(card);
    }
    Brush BrushFor(string key) { return (Brush)source.Resources[key]; }
    TextBlock Label(string text,double size,bool bold,string color,double top,double bottom) {
        return new TextBlock{Text=text,FontSize=size,FontWeight=bold?FontWeights.Bold:FontWeights.Medium,
            Foreground=BrushFor(color),TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,top,0,bottom),
            FontFamily=new FontFamily(bold?"Century Gothic, Segoe UI":"Segoe UI Variable Text, Segoe UI")};
    }
    void AddRow(string heading,string detail) {
        var card=new Border{Background=BrushFor("ThemeCard"),BorderBrush=BrushFor("ThemeBorder"),BorderThickness=new Thickness(1),
            CornerRadius=new CornerRadius(8),Padding=new Thickness(12,8,12,9),Margin=new Thickness(0,0,0,7)};
        var p=new StackPanel();p.Children.Add(Label(heading,14,true,"ThemeText",0,2));p.Children.Add(Label(detail,12,false,"ThemeMuted",0,0));card.Child=p;body.Children.Add(card);
    }
    Button MakeButton(string label,bool secondary) {
        var b=new Button{Content=label,FontSize=13,Padding=new Thickness(14,9,14,9),Margin=new Thickness(7,0,0,0),MinWidth=96};
        b.Style=(Style)source.Resources[typeof(Button)];
        if(secondary){b.Background=BrushFor("ThemeBanner");b.Foreground=BrushFor("ThemeText");b.MouseEnter+=(s,e)=>b.Foreground=Brushes.White;b.MouseLeave+=(s,e)=>b.Foreground=BrushFor("ThemeText");}
        else b.Background=BrushFor("ThemeButton");
        return b;
    }
    public static bool TestChoice(Window owner,bool accept) {
        int registrations=0;
        var popup=new WelcomeDialog(owner,WelcomeStartup.Available,()=>registrations++);
        popup.WindowStartupLocation=WindowStartupLocation.Manual;
        popup.Left=-10000;popup.Top=-10000;
        popup.Loaded+=(s,e)=>popup.Dispatcher.BeginInvoke(new Action(()=>{
            var choice=accept?popup.enableButton:popup.skipButton;
            choice.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        }));
        popup.ShowDialog();
        return registrations==(accept?1:0);
    }
    public void SavePreview(string path) {
        var root=(FrameworkElement)Content;
        root.Measure(new Size(574,1000));var h=(int)Math.Ceiling(root.DesiredSize.Height);
        root.Arrange(new Rect(0,0,574,h));root.UpdateLayout();
        var bitmap=new RenderTargetBitmap(574,h,96,96,PixelFormats.Pbgra32);
        bitmap.Render(root);var encoder=new PngBitmapEncoder();encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using(var stream=File.Create(path)) encoder.Save(stream);
    }
}
