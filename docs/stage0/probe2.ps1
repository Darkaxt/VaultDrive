# Stage 0 probe 2 (throwaway data under the given Drive folder):
#  A) a file held open for writing: 32 MiB written+flushed, handle held HoldSeconds, then 32 MiB more and close
#  B) rename right after writing a 256 MiB file (rename during upload)
param([Parameter(Mandatory)][string]$Root, [int]$HoldSeconds = 150)
$ErrorActionPreference = 'Stop'
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$chunk = New-Object byte[] 32768; $rng.GetBytes($chunk)
function Stamp($m) { "{0:HH:mm:ss.fff}Z {1}" -f [DateTime]::UtcNow, $m }

# B first so its upload runs while A holds its handle
$b = Join-Path $Root 'rename-src.c9r'
$fs = [IO.File]::Open($b, 'Create', 'ReadWrite', 'Read'); for ($i=0; $i -lt 8192; $i++) { $fs.Write($chunk,0,$chunk.Length) }; $fs.Dispose()
Stamp "B wrote 256 MiB rename-src.c9r"
Start-Sleep -Milliseconds 1500
Rename-Item $b 'rename-dst.c9r'
Stamp "B renamed to rename-dst.c9r"

$a = Join-Path $Root 'held-open.c9r'
$fs = [IO.File]::Open($a, 'Create', 'ReadWrite', 'Read')
for ($i=0; $i -lt 1024; $i++) { $fs.Write($chunk,0,$chunk.Length) }; $fs.Flush($true)
Stamp "A wrote+flushed 32 MiB, holding handle $HoldSeconds s"
Start-Sleep -Seconds $HoldSeconds
for ($i=0; $i -lt 1024; $i++) { $fs.Write($chunk,0,$chunk.Length) }; $fs.Dispose()
Stamp "A wrote 32 MiB more and closed (final 64 MiB)"
