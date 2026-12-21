# VaultDrive Stage 0 probe: compare a Cryptomator-shaped ciphertext tree on a Drive for Desktop
# location against a plain local NTFS folder. Throwaway data only; prints JSON results.
param(
    [Parameter(Mandatory)] [string] $DriveRoot,   # a throwaway folder inside My Drive
    [Parameter(Mandatory)] [string] $LocalRoot,   # a throwaway folder on a local NTFS disk
    [int] $Files = 500
)
$ErrorActionPreference = 'Stop'
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
function New-Name([int]$bytes) {
    $b = New-Object byte[] $bytes; $rng.GetBytes($b)
    [Convert]::ToBase64String($b).TrimEnd('=').Replace('+','-').Replace('/','_')
}
function Probe([string]$root) {
    $r = [ordered]@{ root = $root }
    New-Item -ItemType Directory -Force -Path $root | Out-Null
    # Cryptomator layout: d/<2>/<30>/<name>.c9r, each file has a 68-byte header + chunks
    $dir = Join-Path $root ('d\' + 'AB' + '\' + ('C' * 30))
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $payload = New-Object byte[] 4096
    $sw = [Diagnostics.Stopwatch]::StartNew()
    for ($i = 0; $i -lt $Files; $i++) {
        $rng.GetBytes($payload)
        [IO.File]::WriteAllBytes((Join-Path $dir ((New-Name 40) + '.c9r')), $payload)
    }
    $r.create_ms = $sw.ElapsedMilliseconds
    $sw.Restart(); $n = ([IO.Directory]::EnumerateFiles($dir) | Measure-Object).Count; $r.list_cold_ms = $sw.ElapsedMilliseconds; $r.listed = $n
    $sw.Restart(); $null = [IO.Directory]::GetFiles($dir); $r.list_warm_ms = $sw.ElapsedMilliseconds
    $first = [IO.Directory]::EnumerateFiles($dir) | Select-Object -First 1
    $sw.Restart(); for ($k = 0; $k -lt 50; $k++) { $null = [IO.File]::ReadAllBytes($first) }; $r.read4k_x50_ms = $sw.ElapsedMilliseconds
    # Long path: shortened-name threshold 220 -> deepest ciphertext path ~268 chars below root
    $long = Join-Path $root ('d\ZZ\' + ('Y' * 30) + '\' + ('n' * 220) + '.c9r')
    $r.long_rel_len = $long.Length - $root.Length
    $r.long_abs_len = $long.Length
    try { New-Item -ItemType Directory -Force -Path (Split-Path $long) | Out-Null; [IO.File]::WriteAllBytes($long, $payload); $r.long_plain = 'ok' } catch { $r.long_plain = $_.Exception.GetType().Name + ': ' + $_.Exception.Message }
    try { [IO.File]::WriteAllBytes('\\?\' + $long + '.x', $payload); $r.long_prefixed = 'ok' } catch { $r.long_prefixed = $_.Exception.GetType().Name + ': ' + $_.Exception.Message }
    # Large sequential write/read (64 MiB) in 32 KiB chunks, like Cryptomator chunk I/O
    $big = Join-Path $root 'big.c9r'; $chunk = New-Object byte[] 32768; $rng.GetBytes($chunk)
    $sw.Restart(); $fs = [IO.File]::Open($big, 'Create', 'ReadWrite', 'Read')
    for ($c = 0; $c -lt 2048; $c++) { $fs.Write($chunk, 0, $chunk.Length) }; $fs.Flush($true); $fs.Dispose()
    $r.write64m_ms = $sw.ElapsedMilliseconds
    $sw.Restart(); $fs = [IO.File]::OpenRead($big); while ($fs.Read($chunk, 0, $chunk.Length) -gt 0) {}; $fs.Dispose(); $r.read64m_ms = $sw.ElapsedMilliseconds
    # In-place chunk overwrite at an offset (Cryptomator writes chunks in place)
    $sw.Restart(); $fs = [IO.File]::Open($big, 'Open', 'ReadWrite', 'Read'); $fs.Seek(32768 * 1000, 'Begin') | Out-Null; $fs.Write($chunk, 0, $chunk.Length); $fs.Flush($true); $fs.Dispose(); $r.inplace_ms = $sw.ElapsedMilliseconds
    # Exclusive open while the sync client may be reading it
    try { $fs = [IO.File]::Open($big, 'Open', 'ReadWrite', 'None'); $fs.Dispose(); $r.exclusive_open = 'ok' } catch { $r.exclusive_open = $_.Exception.Message }
    # Attributes the sync client sets (offline / recall-on-access / pinned)
    $r.attrs = ([IO.File]::GetAttributes($first)).ToString()
    [pscustomobject]$r
}
$out = @(Probe $LocalRoot; Probe $DriveRoot)
$out | ConvertTo-Json -Depth 4
