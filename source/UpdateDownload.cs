using System;
using System.IO;
using System.Diagnostics;
using System.Net;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

// Downloads verified release assets. Explicitly approved interactive setup uses the normal Windows shell.
static class UpdateDownload {
    const long MaxSize=64L*1024*1024;
    public static string AssetName(QuarkRelease r) { return r==null || r.Version==null?"":"QuarkSetup-v"+r.Version.ToString(3)+".exe"; }
    static string ExpectedUrl(QuarkRelease r) {
        return "https://github.com/"+ReleaseSupport.OfficialRepository+"/releases/download/"+r.Tag+"/"+AssetName(r);
    }
    static bool ValidTag(QuarkRelease r) {
        return r!=null && r.Stable && r.Version!=null && r.Version.Build>=0 &&
            Regex.IsMatch(r.Tag??"", @"\Av?\d{1,3}\.\d{1,3}\.\d{1,5}\z",RegexOptions.IgnoreCase) &&
            String.Equals(r.Tag.TrimStart('v','V'),r.Version.ToString(3),StringComparison.Ordinal);
    }
    public static bool CanDownload(QuarkRelease r) {
        return ValidTag(r) && r.AssetSize>0 && r.AssetSize<=MaxSize &&
            Regex.IsMatch(r.AssetDigest??"", @"\Asha256:[0-9a-fA-F]{64}\z") &&
            String.Equals(r.AssetUrl,ExpectedUrl(r),StringComparison.Ordinal);
    }
    public static void ReadAsset(Dictionary<string,object> row,QuarkRelease r) {
        if(!ValidTag(r)) return;
        object raw; if(!row.TryGetValue("assets",out raw)) return;
        var assets=raw as object[]; if(assets==null) return;
        bool seen=false;
        foreach(var item in assets) {
            var asset=item as Dictionary<string,object>; if(asset==null) continue;
            object name,url,digest,size,state;
            if(!asset.TryGetValue("name",out name) || !String.Equals(name as string,AssetName(r),StringComparison.Ordinal)) continue;
            if(seen) {r.AssetSize=0; r.AssetUrl=null; r.AssetDigest=null; return;}
            seen=true;
            if(!asset.TryGetValue("browser_download_url",out url) || !asset.TryGetValue("digest",out digest) ||
               !asset.TryGetValue("size",out size) || !asset.TryGetValue("state",out state) ||
               !String.Equals(state as string,"uploaded",StringComparison.Ordinal) || !(size is int || size is long)) continue;
            r.AssetUrl=url as string; r.AssetDigest=digest as string; r.AssetSize=Convert.ToInt64(size,CultureInfo.InvariantCulture);
        }
        if(!CanDownload(r)) {r.AssetSize=0;r.AssetUrl=null;r.AssetDigest=null;}
    }
    static bool AllowedRedirect(Uri u) {
        return u!=null && u.IsAbsoluteUri && u.Scheme=="https" && u.IsDefaultPort && String.IsNullOrEmpty(u.UserInfo) &&
            (u.Host=="release-assets.githubusercontent.com" || u.Host=="objects.githubusercontent.com");
    }
    static string Hash(Stream stream) {
        using(var sha=SHA256.Create()) return "sha256:"+BitConverter.ToString(sha.ComputeHash(stream)).Replace("-","").ToLowerInvariant();
    }
    static bool Verified(Stream stream,long size,string digest) {
        if(stream.Length!=size) return false;
        stream.Position=0; return String.Equals(Hash(stream),digest,StringComparison.OrdinalIgnoreCase);
    }
    // Preserve the Internet security zone; fail closed if the destination cannot store it.
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern SafeFileHandle CreateFile(string name,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    static void MarkInternet(string path) {
        using(var handle=CreateFile(path+":Zone.Identifier",0x40000000,0,IntPtr.Zero,1,0x80,IntPtr.Zero)) {
            if(handle.IsInvalid) throw new IOException("Could not record Internet security zone.");
            using(var stream=new FileStream(handle,FileAccess.Write)) {
                var bytes=System.Text.Encoding.ASCII.GetBytes("[ZoneTransfer]\r\nZoneId=3\r\n");
                stream.Write(bytes,0,bytes.Length); stream.Flush();
            }
        }
    }
    public static void Save(QuarkRelease release,string destination) {
        if(!CanDownload(release) || !Path.IsPathRooted(destination) || !String.Equals(Path.GetExtension(destination),".exe",StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Invalid update metadata or destination.");
        if(File.Exists(destination)) throw new IOException("Destination already exists.");
        // Unique temporary file in the chosen destination folder; never replace user files.
        string part=Path.Combine(Path.GetDirectoryName(destination),".quark-"+Guid.NewGuid().ToString("N")+".part");
        bool owned=false;
        try {
            Uri url=new Uri(release.AssetUrl);
            var clock=System.Diagnostics.Stopwatch.StartNew();
            ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
            using(var sink=new FileStream(part,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None)) {
                owned=true;
                for(int redirects=0;;redirects++) {
                    var request=(HttpWebRequest)WebRequest.Create(url);
                    request.Method="GET"; request.UserAgent="Quark/4.1.0"; request.AllowAutoRedirect=false; request.Timeout=12000;request.ReadWriteTimeout=8000;
                    using(var response=(HttpWebResponse)request.GetResponse()) {
                        int code=(int)response.StatusCode;
                        if(code==301 || code==302 || code==303 || code==307 || code==308) {
                            Uri next;
                            if(redirects>=3 || !Uri.TryCreate(url,response.Headers["Location"],out next) || !AllowedRedirect(next)) throw new IOException("Untrusted update redirect.");
                            url=next; continue;
                        }
                        if(code!=200 || (response.ContentLength>=0 && response.ContentLength!=release.AssetSize)) throw new IOException("Unexpected download size or status.");
                        using(var stream=response.GetResponseStream()) {
                            byte[] bytes=new byte[16384]; int read;
                            while((read=stream.Read(bytes,0,bytes.Length))>0) {
                                if(sink.Length+read>release.AssetSize || clock.Elapsed>TimeSpan.FromMinutes(2)) throw new IOException("Download limit exceeded.");
                                sink.Write(bytes,0,read);
                            }
                        }
                        if(!Verified(sink,release.AssetSize,release.AssetDigest)) throw new InvalidDataException("Installer digest mismatch.");
                        sink.Flush(); break;
                    }
                }
            }
            MarkInternet(part);
            File.Move(part,destination);
            owned=false;
        } finally { if(owned) try {File.Delete(part);} catch {} }
    }
    public static string StageLocation(QuarkRelease release) {
        if(!CanDownload(release))throw new InvalidDataException("Invalid update metadata.");
        string dir=Path.Combine(Path.GetTempPath(),"QuarkUpdate-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        if((File.GetAttributes(dir)&FileAttributes.ReparsePoint)!=0)throw new IOException("Invalid staging directory.");
        return Path.Combine(dir,AssetName(release));
    }
    public static bool CanHandoff(QuarkRelease release,Version current,bool installed,bool elevated,bool busy) {
        return installed && !elevated && !busy && CanDownload(release) && current!=null && release.Version>current;
    }
    // Hold a read-only, no-write/no-delete handle through ShellExecute; preserve Windows' normal prompts.
    public static bool OpenVerified(QuarkRelease release,string path,Func<ProcessStartInfo,bool> launcher=null) {
        if(!CanDownload(release) || !Path.IsPathRooted(path) || !String.Equals(Path.GetFileName(path),AssetName(release),StringComparison.OrdinalIgnoreCase))return false;
        if((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0)return false;
        using(var guard=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read)){
            if(!Verified(guard,release.AssetSize,release.AssetDigest))return false;
            var start=new ProcessStartInfo(path){UseShellExecute=true,WorkingDirectory=Environment.SystemDirectory};
            if(launcher!=null)return launcher(start);
            using(var process=Process.Start(start))return process!=null;
        }
    }
    public static bool HandoffSelfTest() {
        var release=new QuarkRelease{Tag="v4.2.0",Version=new Version(4,2,0),Stable=true,AssetSize=3};
        release.AssetUrl=ExpectedUrl(release);
        using(var stream=new MemoryStream(new byte[]{4,5,6}))release.AssetDigest=Hash(stream);
        var current=new Version(4,1,0);
        if(!CanHandoff(release,current,true,false,false) || CanHandoff(release,current,false,false,false) ||
            CanHandoff(release,current,true,true,false) || CanHandoff(release,current,true,false,true) ||
            CanHandoff(release,release.Version,true,false,false))return false;
        string path=StageLocation(release);int launches=0;
        try{
            File.WriteAllBytes(path,new byte[]{4,5,6});
            if(!OpenVerified(release,path,start=>{launches++;return start.UseShellExecute && String.IsNullOrEmpty(start.Arguments) && String.IsNullOrEmpty(start.Verb) && start.FileName==path;}))return false;
            if(launches!=1)return false;
            File.WriteAllBytes(path,new byte[]{4,5,7});
            if(OpenVerified(release,path,start=>{launches++;return true;}))return false;
            return launches==1;
        }finally{if(File.Exists(path))File.Delete(path);Directory.Delete(Path.GetDirectoryName(path));}
    }
    public static bool SelfTest() {
        var r=new QuarkRelease{Tag="3.2.0",Version=new Version(3,2,0),Stable=true};
        r.AssetUrl=ExpectedUrl(r); r.AssetSize=3;
        using(var stream=new MemoryStream(new byte[]{1,2,3})) {
            r.AssetDigest=Hash(stream);
            if(!CanDownload(r) || !Verified(stream,3,r.AssetDigest) || Verified(stream,2,r.AssetDigest) ||
               Verified(stream,3,"sha256:"+new string('0',64))) return false;
        }
                var row=new Dictionary<string,object>();
        var asset=new Dictionary<string,object>{{"name",AssetName(r)},{"browser_download_url",r.AssetUrl},{"digest",r.AssetDigest},{"size",3},{"state","uploaded"}};
        row["assets"]=new object[]{asset};
        var parsed=new QuarkRelease{Tag=r.Tag,Version=r.Version,Stable=true};
        ReadAsset(row,parsed); if(!CanDownload(parsed)) return false;
        row["assets"]=new object[]{asset,asset}; ReadAsset(row,parsed); if(CanDownload(parsed)) return false;
        row["assets"]=new object[]{asset}; asset["digest"]=null; ReadAsset(row,parsed); if(CanDownload(parsed)) return false;
        r.AssetUrl="https://example.com/file.exe"; if(CanDownload(r)) return false;
        r.AssetUrl=ExpectedUrl(r); r.AssetSize=MaxSize+1; if(CanDownload(r)) return false;
        r.AssetSize=3; r.Stable=false; if(CanDownload(r)) return false;
        return AllowedRedirect(new Uri("https://release-assets.githubusercontent.com/foo")) &&
            !AllowedRedirect(new Uri("http://release-assets.githubusercontent.com/foo")) &&
            !AllowedRedirect(new Uri("https://release-assets.githubusercontent.com.example.com/foo")) &&
            !AllowedRedirect(new Uri("https://release-assets.githubusercontent.com:8443/foo"));
    }
}
