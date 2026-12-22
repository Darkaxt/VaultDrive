# What a handle and its path report after the file was replaced or deleted under it.
# Usage: pwsh -NoProfile -File probe-open-handles.ps1 -Root <folder>
param([Parameter(Mandatory)][string]$Root)
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class N {
  [StructLayout(LayoutKind.Sequential, Pack=4)] public struct Info { public uint Attr; public long C, A, W; public uint Vol, SizeHi, SizeLo, Links, IdHi, IdLo; }
  [DllImport("kernel32", SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h, out Info i);
  [DllImport("kernel32", SetLastError=true)] static extern bool GetFileSizeEx(SafeFileHandle h, out long s);
  [StructLayout(LayoutKind.Sequential)] public struct Std { public long Alloc, End; public uint Links; public byte DeletePending, Dir; }
  [DllImport("kernel32", SetLastError=true)] static extern bool GetFileInformationByHandleEx(SafeFileHandle h, int c, out Std i, int n);
  [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)] static extern SafeFileHandle CreateFileW(string p, uint a, uint s, IntPtr x, uint d, uint f, IntPtr t);
  [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)] public static extern bool MoveFileExW(string a, string b, uint f);
  [DllImport("kernel32", SetLastError=true)] static extern bool SetFileInformationByHandle(SafeFileHandle h, int c, byte[] b, int n);
  // FileRenameInfoEx with POSIX semantics, what Rust's std::fs::rename does.
  public static string PosixMove(string a, string b) {
    var name = System.Text.Encoding.Unicode.GetBytes(b); var buf = new byte[20 + name.Length + 2];
    BitConverter.GetBytes(3u).CopyTo(buf, 0); BitConverter.GetBytes(name.Length).CopyTo(buf, 16); name.CopyTo(buf, 20);
    using (var h = CreateFileW(a, 0x00010000, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero))
      return h.IsInvalid ? "open error " + Marshal.GetLastWin32Error() : SetFileInformationByHandle(h, 22, buf, buf.Length) ? "ok" : "error " + Marshal.GetLastWin32Error();
  }
  public static string ByHandle(SafeFileHandle h) { Info i; return GetFileInformationByHandle(h, out i) ? "id " + i.IdHi.ToString("x") + ":" + i.IdLo.ToString("x") + " links " + i.Links + " size " + i.SizeLo : "error " + Marshal.GetLastWin32Error(); }
  public static string Standard(SafeFileHandle h) { Std i; return GetFileInformationByHandleEx(h, 1, out i, Marshal.SizeOf<Std>()) ? "end " + i.End + " links " + i.Links + " pending " + i.DeletePending : "error " + Marshal.GetLastWin32Error(); }
  public static string Size(SafeFileHandle h) { long s; return GetFileSizeEx(h, out s) ? "" + s : "error " + Marshal.GetLastWin32Error(); }
  public static string ByPath(string p) { using (var h = CreateFileW(p, 0x80, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero)) return h.IsInvalid ? "open error " + Marshal.GetLastWin32Error() : ByHandle(h); }
}
'@
$dir = Join-Path $Root ("probe-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
[void](New-Item -ItemType Directory $dir)
function Report($label, $fs, $path) {
    $buf = [byte[]]::new(16)
    $read = try { $fs.Position = 0; [Text.Encoding]::ASCII.GetString($buf, 0, $fs.Read($buf, 0, 16)) } catch { "error " + $_.Exception.InnerException.Message }
    "{0,-26} handle: {1} | std: {2} | size: {3} | read: {4} | path: {5}" -f $label, [N]::ByHandle($fs.SafeFileHandle), [N]::Standard($fs.SafeFileHandle), [N]::Size($fs.SafeFileHandle), $read, [N]::ByPath($path)
}
try {
    foreach ($access in 'Read', 'ReadWrite') {
        foreach ($change in 'replace', 'posix-replace', 'delete') {
            $p = Join-Path $dir "$access-$change"; $q = "$p.incoming"
            [IO.File]::WriteAllText($p, 'old'); [IO.File]::WriteAllText($q, 'newer')
            $fs = [IO.FileStream]::new($p, 'Open', $access, 'ReadWrite,Delete', 1)
            Report "$access open" $fs $p
            if ($change -eq 'replace') { if (-not [N]::MoveFileExW($q, $p, 1)) { "move failed " + [ComponentModel.Win32Exception]::new().Message } }
            elseif ($change -eq 'posix-replace') { "posix move: " + [N]::PosixMove($q, $p) }
            else { [IO.File]::Delete($p) }
            Report "$access $change" $fs $p
            Start-Sleep -Milliseconds 1500
            Report "$access $change +1.5s" $fs $p
            $fs.Dispose()
            "{0,-26} path: {1}" -f "$access $change closed", [N]::ByPath($p)
        }
    }
} finally { Remove-Item -Recurse -Force $dir }
