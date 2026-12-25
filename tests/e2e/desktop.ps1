# Looks at the real windows of one process and answers its dialogs, for desktop.mjs.
param([int]$ProcessId, [string]$Action, [string]$Title, [string]$Value = '')
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices; using System.Text;
public static class Desktop {
  public delegate bool Each(IntPtr window, IntPtr unused);
  [StructLayout(LayoutKind.Sequential)] public struct Rect { public int Left, Top, Right, Bottom; }
  [StructLayout(LayoutKind.Sequential)] public struct Placement { public int Length, Flags, Show; public int MinX, MinY, MaxX, MaxY; public Rect Normal; }
  [StructLayout(LayoutKind.Sequential)] public struct Monitor { public int Size; public Rect All, Work; public int Flags; }
  [DllImport("user32.dll")] static extern bool EnumWindows(Each each, IntPtr unused);
  [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr parent, Each each, IntPtr unused);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr window);
  [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr window);
  [DllImport("user32.dll")] public static extern bool IsZoomed(IntPtr window);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr window, out Rect rect);
  [DllImport("user32.dll")] public static extern bool GetWindowPlacement(IntPtr window, ref Placement placement);
  [DllImport("user32.dll")] public static extern IntPtr MonitorFromWindow(IntPtr window, int flags);
  [DllImport("user32.dll")] public static extern bool GetMonitorInfo(IntPtr monitor, ref Monitor info);
  [DllImport("user32.dll")] public static extern int GetDpiForWindow(IntPtr window);
  [DllImport("user32.dll")] public static extern IntPtr GetDlgItem(IntPtr dialog, int id);
  [DllImport("user32.dll")] public static extern int GetDlgCtrlID(IntPtr control);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr window, StringBuilder text, int size);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr window, StringBuilder text, int size);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr SendMessage(IntPtr window, int message, IntPtr wide, string text);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr SendMessage(IntPtr window, int message, IntPtr wide, StringBuilder text);
  [DllImport("user32.dll")] public static extern IntPtr SendMessage(IntPtr window, int message, IntPtr wide, IntPtr text);
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr window, int message, IntPtr wide, IntPtr text);
  [DllImport("user32.dll")] public static extern bool SetProcessDpiAwarenessContext(IntPtr context);
  public static string Text(IntPtr window) { var text = new StringBuilder(4000); SendMessage(window, 0x000D, (IntPtr)4000, text); return text.ToString(); }
  public static string Class(IntPtr window) { var text = new StringBuilder(200); GetClassName(window, text, 200); return text.ToString(); }
  public static List<IntPtr> Of(uint wanted) {
    var found = new List<IntPtr>();
    EnumWindows((window, unused) => { uint owner; GetWindowThreadProcessId(window, out owner); if (owner == wanted) found.Add(window); return true; }, IntPtr.Zero);
    return found;
  }
  public static List<IntPtr> Children(IntPtr parent) {
    var found = new List<IntPtr>();
    EnumChildWindows(parent, (window, unused) => { found.Add(window); return true; }, IntPtr.Zero);
    return found;
  }
}
'@
[void][Desktop]::SetProcessDpiAwarenessContext([IntPtr](-4))
function Find-Window([string]$class) {
  for ($try = 0; $try -lt 100; $try++) {
    foreach ($window in [Desktop]::Of($ProcessId)) {
      if ((-not $class -or [Desktop]::Class($window) -eq $class) -and (-not $Title -or [Desktop]::Text($window) -eq $Title)) { return $window }
    }
    Start-Sleep -Milliseconds 100
  }
  throw "No window '$Title'"
}
switch ($Action) {
  'window' {
    $window = Find-Window ''
    $rect = New-Object Desktop+Rect; [void][Desktop]::GetWindowRect($window, [ref]$rect)
    $place = New-Object Desktop+Placement; $place.Length = 44; [void][Desktop]::GetWindowPlacement($window, [ref]$place)
    $info = New-Object Desktop+Monitor; $info.Size = 40; [void][Desktop]::GetMonitorInfo([Desktop]::MonitorFromWindow($window, 2), [ref]$info)
    $size = { param($r) @(($r.Right - $r.Left), ($r.Bottom - $r.Top)) }
    [pscustomobject]@{ visible = [Desktop]::IsWindowVisible($window); enabled = [Desktop]::IsWindowEnabled($window)
      maximized = [Desktop]::IsZoomed($window); scale = [Desktop]::GetDpiForWindow($window) / 96
      size = & $size $rect; normal = & $size $place.Normal; work = & $size $info.Work } | ConvertTo-Json -Compress
  }
  # Answers a message box with the button number in Value and returns what it showed.
  'answer' {
    $dialog = Find-Window '#32770'
    $default = [Desktop]::SendMessage($dialog, 0x0400, [IntPtr]::Zero, [IntPtr]::Zero).ToInt64() -band 0xffff
    $text = [Desktop]::Text([Desktop]::GetDlgItem($dialog, 0xffff))
    [void][Desktop]::PostMessage([Desktop]::GetDlgItem($dialog, [int]$Value), 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero)
    [pscustomobject]@{ text = $text; default = $default } | ConvertTo-Json -Compress
  }
  # Types a path into a file dialog and confirms it. An empty Value cancels.
  'file' {
    $dialog = Find-Window '#32770'
    Start-Sleep -Milliseconds 700
    if ($Value) {
      $edit = [Desktop]::Children($dialog) | Where-Object { [Desktop]::Class($_) -eq 'Edit' -and [Desktop]::GetDlgCtrlID($_) -in 1148, 1001 } | Select-Object -First 1
      if (-not $edit) { $edit = [Desktop]::Children($dialog) | Where-Object { [Desktop]::Class($_) -eq 'Edit' } | Select-Object -First 1 }
      [void][Desktop]::SendMessage($edit, 0x000C, [IntPtr]::Zero, $Value)
      Start-Sleep -Milliseconds 200
      [void][Desktop]::PostMessage([Desktop]::GetDlgItem($dialog, 1), 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero)
    } else { [void][Desktop]::PostMessage([Desktop]::GetDlgItem($dialog, 2), 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero) }
    '{}'
  }
  # What Windows sends to the app for a left click on its tray icon.
  'tray' {
    $tray = [Desktop]::Of($ProcessId) | Where-Object { [Desktop]::Class($_) -eq 'tray_icon_app' } | Select-Object -First 1
    if (-not $tray) { throw 'No tray icon' }
    foreach ($message in 0x0201, 0x0202) { [void][Desktop]::PostMessage($tray, 6002, [IntPtr]1, [IntPtr]$message) }
    '{}'
  }
}
