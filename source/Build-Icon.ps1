param([string]$OutputDir=$PSScriptRoot)
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Drawing
$family=[Drawing.FontFamily]::new('Century Gothic')
if($family.Name -ne 'Century Gothic' -or !$family.IsStyleAvailable([Drawing.FontStyle]::Bold)){throw 'Century Gothic Bold is required.'}
function New-QuarkBitmap([int]$size,[bool]$tile) {
 $b=[Drawing.Bitmap]::new($size,$size,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
 $g=[Drawing.Graphics]::FromImage($b)
 $g.SmoothingMode=[Drawing.Drawing2D.SmoothingMode]::AntiAlias
 $g.PixelOffsetMode=[Drawing.Drawing2D.PixelOffsetMode]::HighQuality
 $g.ScaleTransform($size/64.0,$size/64.0)
 $navy=[Drawing.SolidBrush]::new([Drawing.ColorTranslator]::FromHtml('#053262'))
 if($tile){
  $path=[Drawing.Drawing2D.GraphicsPath]::new()
  $path.AddArc(0,0,24,24,180,90);$path.AddArc(40,0,24,24,270,90);$path.AddArc(40,40,24,24,0,90);$path.AddArc(0,40,24,24,90,90);$path.CloseFigure()
  $g.FillPath($navy,$path);$path.Dispose()
 }
 $glyph=[Drawing.Drawing2D.GraphicsPath]::new()
 $glyph.AddString('Q',$family,[int][Drawing.FontStyle]::Bold,64,[Drawing.PointF]::new(0,0),[Drawing.StringFormat]::GenericTypographic)
 $bounds=$glyph.GetBounds()
 $max=if($tile){43.5}else{56.0}
 $scale=$max/[Math]::Max($bounds.Width,$bounds.Height)
 $m=[Drawing.Drawing2D.Matrix]::new()
 $m.Translate([single](32-($bounds.X+$bounds.Width/2)*$scale),[single](32-($bounds.Y+$bounds.Height/2)*$scale))
 $m.Scale([single]$scale,[single]$scale)
 $glyph.Transform($m)
 $g.FillPath([Drawing.Brushes]::White,$glyph)
 $m.Dispose();$glyph.Dispose();$navy.Dispose();$g.Dispose()
 return $b
}
$mark=New-QuarkBitmap 256 $false
$mark.Save((Join-Path $OutputDir 'QuarkMark.png'),[Drawing.Imaging.ImageFormat]::Png)
$mark.Dispose()
$frames=@()
foreach($size in 16,24,32,48,64,128,256){$b=New-QuarkBitmap $size $true;$ms=[IO.MemoryStream]::new();$b.Save($ms,[Drawing.Imaging.ImageFormat]::Png);$frames+=,@{Size=$size;Bytes=$ms.ToArray()};$ms.Dispose();$b.Dispose()}
$fs=[IO.File]::Create((Join-Path $OutputDir 'Quark.ico'));$wr=[IO.BinaryWriter]::new($fs)
$wr.Write([uint16]0);$wr.Write([uint16]1);$wr.Write([uint16]$frames.Count)
$offset=6+16*$frames.Count
foreach($f in $frames){$w=if($f.Size -eq 256){0}else{$f.Size};$wr.Write([byte]$w);$wr.Write([byte]$w);$wr.Write([byte]0);$wr.Write([byte]0);$wr.Write([uint16]1);$wr.Write([uint16]32);$wr.Write([uint32]$f.Bytes.Length);$wr.Write([uint32]$offset);$offset+=$f.Bytes.Length}
foreach($f in $frames){$wr.Write([byte[]]$f.Bytes)};$wr.Dispose();$family.Dispose()