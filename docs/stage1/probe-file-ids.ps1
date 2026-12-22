# Measures whether a folder's file system reports stable file IDs (Stage 1, vaultdrive-storage).
# Usage: pwsh -NoProfile -File probe-file-ids.ps1 -Root <existing folder> [-UploadWaitSeconds 45]
# Creates and removes its own subfolder only.
param([Parameter(Mandatory)][string]$Root, [int]$UploadWaitSeconds = 45)
$ErrorActionPreference = 'Stop'
$dir = Join-Path $Root ("vaultdrive-idprobe-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $dir | Out-Null
function Get-Id([string]$Path) {
    $out = (& fsutil.exe file queryFileID $Path 2>&1 | Out-String).Trim()
    if ($out -match '0x[0-9a-fA-F]+') { $Matches[0] } else { "ERR: $out" }
}
function Show([string]$Step, [string]$Path) { '{0,-46} {1}' -f $Step, (Get-Id $Path) }
try {
    $a = Join-Path $dir 'a.bin'; $b = Join-Path $dir 'b.bin'; $c = Join-Path $dir 'c.bin'
    [IO.File]::WriteAllBytes($a, [byte[]]::new(100000))
    Show 'created' $a
    Show 'queried again' $a
    $f = [IO.File]::Open($a, 'Open', 'ReadWrite', 'ReadWrite,Delete')
    Show 'while a handle is open' $a
    $f.Seek(0, 'End') | Out-Null; $f.Write([byte[]]::new(50000), 0, 50000); $f.Flush($true)
    Show 'after an append, handle open' $a
    $f.Dispose()
    Show 'after close' $a
    Move-Item -LiteralPath $a -Destination $b
    Show 'after a rename' $b
    Start-Sleep -Seconds $UploadWaitSeconds
    Show "after $UploadWaitSeconds s (upload done)" $b
    [IO.File]::WriteAllBytes($c, [byte[]]::new(100000))
    Show 'second file' $c
    # Replace b by c while b is open, the way a sync client or an editor does.
    $f = [IO.File]::Open($b, 'Open', 'Read', 'ReadWrite,Delete')
    try { [IO.File]::Move($c, $b, $true); Show 'replaced by the second file, old handle open' $b }
    catch { 'replace while open REFUSED: ' + $_.Exception.InnerException.Message }
    $f.Dispose()
    Show 'after the old handle closed' $b
    # Move without replace onto an existing name must fail.
    [IO.File]::WriteAllBytes($c, [byte[]]::new(10))
    try { [IO.File]::Move($c, $b, $false); 'move without replace onto an existing file: REPLACED (bad)' }
    catch { 'move without replace onto an existing file: refused (good)' }
    # Delete while open: does the name disappear at once?
    $f = [IO.File]::Open($c, 'Open', 'Read', 'ReadWrite,Delete')
    try { [IO.File]::Delete($c); 'delete while open: name still visible = ' + [IO.File]::Exists($c) }
    catch { 'delete while open REFUSED: ' + $_.Exception.InnerException.Message }
    $f.Dispose()
    'after closing: name still visible = ' + [IO.File]::Exists($c)
}
finally { Remove-Item -Recurse -Force -LiteralPath $dir }
