# Disegna l'icona di THE CODE VERIFIER e la salva in finestra\assets\icona.png e icona.ico
# (misure 256, 64, 48, 32, 24, 16). Si rilancia solo per cambiare il disegno: i due file stanno nel
# repository. Lo stesso disegno dell'icona di THE QUANT (desktop\strumenti\icona.ps1 di quel progetto):
# il quadrato nero con il filo bianco, e al posto della Q rossa il segno di spunta rosso.
Add-Type -AssemblyName System.Drawing
$out = Join-Path (Split-Path $PSScriptRoot -Parent) 'assets'
New-Item -ItemType Directory -Force $out | Out-Null

function Disegna([int]$s) {
  $bmp = New-Object System.Drawing.Bitmap $s, $s
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode = 'AntiAlias'; $g.PixelOffsetMode = 'HighQuality'
  $g.Clear([System.Drawing.Color]::Transparent)
  $u = $s / 256.0
  # fondo: quadrato nero con gli angoli arrotondati e il filo bianco dell'interfaccia
  $r = 52 * $u; $d = 2 * $r; $m = 8 * $u; $w = $s - 2 * $m
  $p = New-Object System.Drawing.Drawing2D.GraphicsPath
  $p.AddArc($m, $m, $d, $d, 180, 90); $p.AddArc($m + $w - $d, $m, $d, $d, 270, 90)
  $p.AddArc($m + $w - $d, $m + $w - $d, $d, $d, 0, 90); $p.AddArc($m, $m + $w - $d, $d, $d, 90, 90); $p.CloseFigure()
  $g.FillPath((New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 10, 10, 10))), $p)
  if ($s -ge 48) { $g.DrawPath((New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(255, 255, 255, 255)), ([Math]::Max(1, 5 * $u))), $p) }
  # la spunta rossa (#ff1f1f, il rosso dell'interfaccia)
  $penna = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(255, 255, 31, 31)), ([Math]::Max(2, 30 * $u))
  $penna.StartCap = 'Round'; $penna.EndCap = 'Round'; $penna.LineJoin = 'Round'
  $punti = @(
    (New-Object System.Drawing.PointF (70 * $u), (132 * $u)),
    (New-Object System.Drawing.PointF (112 * $u), (174 * $u)),
    (New-Object System.Drawing.PointF (188 * $u), (88 * $u))
  )
  $g.DrawLines($penna, $punti)
  $g.Dispose()
  return $bmp
}

$misure = 256, 64, 48, 32, 24, 16
$png = foreach ($s in $misure) { $b = Disegna $s; $ms = New-Object IO.MemoryStream; $b.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png); if ($s -eq 256) { $b.Save((Join-Path $out 'icona.png')) }; , $ms.ToArray() }
# file .ico: intestazione, elenco delle immagini, poi i PNG uno dopo l'altro
$fs = [IO.File]::Create((Join-Path $out 'icona.ico')); $bw = New-Object IO.BinaryWriter $fs
$bw.Write([uint16]0); $bw.Write([uint16]1); $bw.Write([uint16]$misure.Count)
$offset = 6 + 16 * $misure.Count
for ($i = 0; $i -lt $misure.Count; $i++) {
  $s = $misure[$i]
  $bw.Write([byte]($(if ($s -ge 256) { 0 } else { $s }))); $bw.Write([byte]($(if ($s -ge 256) { 0 } else { $s })))
  $bw.Write([byte]0); $bw.Write([byte]0); $bw.Write([uint16]1); $bw.Write([uint16]32)
  $bw.Write([uint32]$png[$i].Length); $bw.Write([uint32]$offset); $offset += $png[$i].Length
}
foreach ($dati in $png) { $bw.Write($dati) }
$bw.Close()
