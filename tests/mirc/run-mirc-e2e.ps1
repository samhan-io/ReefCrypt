#Requires -Version 7
<#
.SYNOPSIS
End-to-end regression test: two real mIRC clients talk through a local IRC server.

.DESCRIPTION
Copies a clean mIRC install into two fresh portable folders (alice, bob), installs a
ReefCrypt build in each, starts a throwaway IRC server (ircd.py) and runs the scenarios
described in tests/mirc/README.md. The raw network traffic is captured in wire.log and
checked for plaintext leaks. Exits non-zero if any check fails.

.PARAMETER Mirc
Folder containing a clean mIRC install (mirc.exe and its support files). It is only copied.

.PARAMETER Build
Folder with fish_10.dll, fish_inject.dll, fish_10.mrc, libcrypto-3.dll, libssl-3.dll and
libcrypto-legacy.dll. Used by alice.

.PARAMETER PeerBuild
Same layout, used by bob. Defaults to -Build. Point it at an older release to test
cross-version compatibility.

.PARAMETER Port
TCP port of the local IRC server (default 16667).

.PARAMETER Work
Work directory. Default: a new folder under the temp directory. It is deleted after a
fully passing run when it was created automatically, otherwise it is kept for diagnosis.

.PARAMETER Only
Run only these scenarios, for example S16,S19. A complete run is needed before a release.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Mirc,
    [Parameter(Mandatory)][string]$Build,
    [string]$PeerBuild,
    [int]$Port = 16667,
    [string]$Work,
    [switch]$KeepWork,
    [string[]]$Only
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$Net = 'TestNet'
$Only = @($Only -split ',' | Where-Object { $_ }) # "pwsh -File" passes a list as one word.
$Mirc = (Resolve-Path -LiteralPath $Mirc).Path
$Build = (Resolve-Path -LiteralPath $Build).Path
$PeerBuild = if ($PeerBuild) { (Resolve-Path -LiteralPath $PeerBuild).Path } else { $Build }
if (-not (Test-Path -LiteralPath (Join-Path $Mirc 'mirc.exe'))) { throw "No mirc.exe in -Mirc '$Mirc'." }
foreach ($b in $Build, $PeerBuild) {
    foreach ($f in 'fish_10.dll', 'fish_inject.dll', 'fish_10.mrc') {
        if (-not (Test-Path -LiteralPath (Join-Path $b $f))) { throw "$f is missing in build folder '$b'." }
    }
}
$ownWork = -not $Work
if ($ownWork) { $Work = Join-Path ([IO.Path]::GetTempPath()) "reefcrypt-mirc-e2e-$([Guid]::NewGuid().ToString('N').Substring(0, 8))" }
New-Item -ItemType Directory -Force -Path $Work | Out-Null
$Work = (Resolve-Path -LiteralPath $Work).Path
$WireLog = Join-Path $Work 'wire.log'

# ---------------------------------------------------------------- Win32 dialog clicker
if (-not ('E2EWin' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class E2EWin {
    delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc f, IntPtr l);
    [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr p, EnumProc f, IntPtr l);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);

    static string Text(IntPtr h) { var s = new StringBuilder(256); GetWindowText(h, s, 256); return s.ToString(); }
    static string Cls(IntPtr h) { var s = new StringBuilder(128); GetClassName(h, s, 128); return s.ToString(); }

    // The dialog for the master password is driven by its scenarios and never clicked away.
    const string PasswordTitle = "ReefCrypt master password";
    [DllImport("user32.dll")] static extern IntPtr GetDlgItem(IntPtr h, int id);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "SendMessageW")] static extern IntPtr SendText(IntPtr h, uint m, IntPtr w, string l);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "SendMessageW")] static extern IntPtr ReadText(IntPtr h, uint m, IntPtr w, StringBuilder l);

    public static IntPtr PasswordDialog(uint pid) {
        IntPtr found = IntPtr.Zero;
        EnumWindows((h, l) => {
            uint p; GetWindowThreadProcessId(h, out p);
            if (p == pid && IsWindowVisible(h) && Cls(h) == "#32770" && Text(h) == PasswordTitle) found = h;
            return true;
        }, IntPtr.Zero);
        return found;
    }
    public static void ClearControl(IntPtr dialog, int id) { SendText(GetDlgItem(dialog, id), 0x000C, IntPtr.Zero, ""); }
    // One character message for each letter, like the keyboard.
    public static void TypeInto(IntPtr dialog, int id, string text) {
        var field = GetDlgItem(dialog, id);
        SendText(field, 0x000C, IntPtr.Zero, "");
        foreach (var c in text) SendMessage(field, 0x0102, (IntPtr)c, (IntPtr)1);
    }
    public static string ReadControl(IntPtr dialog, int id) {
        var s = new StringBuilder(512); ReadText(GetDlgItem(dialog, id), 0x000D, (IntPtr)512, s); return s.ToString();
    }
    public static void Check(IntPtr dialog, int id) { SendMessage(GetDlgItem(dialog, id), 0x00F1, (IntPtr)1, IntPtr.Zero); }
    public static void Press(IntPtr dialog, int id) { PostMessage(GetDlgItem(dialog, id), 0x00F5, IntPtr.Zero, IntPtr.Zero); }

    // Clicks one button of the first visible dialog-like top-level window of the process.
    // 'prefer' lists button captions in priority order. Returns the caption clicked, or "".
    // Seen keeps the texts of the dialogs that were clicked away.
    public static readonly List<string> Seen = new List<string>();
    // Leaves every dialog open.
    public static bool Hold = false;
    public static string Click(uint pid, string[] prefer) {
        if (Hold) return "";
        var tops = new List<IntPtr>();
        EnumWindows((h, l) => {
            uint p; GetWindowThreadProcessId(h, out p);
            if (p == pid && IsWindowVisible(h) && !Cls(h).StartsWith("mIRC") && Text(h) != PasswordTitle) tops.Add(h);
            return true;
        }, IntPtr.Zero);
        foreach (var t in tops) {
            var buttons = new Dictionary<string, IntPtr>();
            EnumChildWindows(t, (h, l) => {
                if (Cls(h) == "Button") { var c = Text(h).Replace("&", ""); if (!buttons.ContainsKey(c)) buttons[c] = h; }
                return true;
            }, IntPtr.Zero);
            foreach (var want in prefer) {
                IntPtr b;
                if (buttons.TryGetValue(want, out b)) {
                    EnumChildWindows(t, (h, l) => {
                        var s = new StringBuilder(2048); ReadText(h, 0x000D, (IntPtr)2048, s); // WM_GETTEXT
                        if (s.Length > 0) Seen.Add(s.ToString());
                        return true;
                    }, IntPtr.Zero);
                    PostMessage(b, 0x00F5, IntPtr.Zero, IntPtr.Zero); return want;
                }
            }
        }
        return "";
    }

    delegate bool ClassFilter(IntPtr h);
    [StructLayout(LayoutKind.Sequential)] struct RECT { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] struct POINT { public int X, Y; }
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string cls, string title);
    [DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint flags);
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] static extern bool GetCursorPos(out POINT p);
    [DllImport("user32.dll")] static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] static extern IntPtr WindowFromPoint(POINT p);
    [DllImport("user32.dll")] static extern void mouse_event(uint flags, int x, int y, uint data, IntPtr extra);
    [DllImport("user32.dll")] static extern int GetMenuItemCount(IntPtr menu);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetMenuString(IntPtr menu, uint item, StringBuilder s, int n, uint flags);
    [DllImport("user32.dll")] static extern IntPtr GetSubMenu(IntPtr menu, int item);

    static void Walk(IntPtr menu, string prefix, List<string> lines) {
        for (int i = 0; i < GetMenuItemCount(menu); i++) {
            var s = new StringBuilder(512); GetMenuString(menu, (uint)i, s, 512, 0x400);
            var label = s.ToString();
            if (label.Length > 0) lines.Add(prefix + label);
            var sub = GetSubMenu(menu, i);
            if (sub != IntPtr.Zero) Walk(sub, prefix + label + " > ", lines);
        }
    }

    [DllImport("user32.dll")] static extern int GetDlgCtrlID(IntPtr h);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr SendMessage(IntPtr h, uint m, IntPtr w, StringBuilder l);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr SendMessage(IntPtr h, uint m, IntPtr w, string l);

    // Appends text to the topic in the channel dialog (/channel) of the process and presses OK.
    // Returns the topic that the dialog showed, or null without such a dialog.
    public static string EditTopic(uint pid, string append) {
        IntPtr dialog = IntPtr.Zero, edit = IntPtr.Zero;
        EnumWindows((h, l) => {
            uint p; GetWindowThreadProcessId(h, out p);
            if (p == pid && IsWindowVisible(h) && Text(h).StartsWith("mIRC Channel Central")) dialog = h;
            return true;
        }, IntPtr.Zero);
        if (dialog == IntPtr.Zero) return null;
        EnumChildWindows(dialog, (h, l) => { if (Cls(h) == "Edit" && GetDlgCtrlID(h) == 1001) edit = h; return true; }, IntPtr.Zero);
        if (edit == IntPtr.Zero) return null;
        var shown = new StringBuilder(1024);
        SendMessage(edit, 0x000D, (IntPtr)1024, shown); // WM_GETTEXT
        SendMessage(edit, 0x00B1, (IntPtr)shown.Length, (IntPtr)shown.Length); // EM_SETSEL
        SendMessage(edit, 0x00C2, IntPtr.Zero, append); // EM_REPLACESEL
        PostMessage(dialog, 0x0111, (IntPtr)1, IntPtr.Zero); // WM_COMMAND, IDOK
        return shown.ToString();
    }

    // Right-clicks the active mIRC window of the process and returns the entries of the popup menu
    // as "Menu > Entry" lines, or null when that window could not be brought under the mouse.
    // mIRC only opens popups for real mouse input, so the pointer is moved for a moment.
    public static string[] PopupMenu(uint pid, char choose) {
        IntPtr main = IntPtr.Zero;
        EnumWindows((h, l) => {
            uint p; GetWindowThreadProcessId(h, out p);
            if (p == pid && Cls(h) == "mIRC") main = h;
            return true;
        }, IntPtr.Zero);
        var client = FindWindowEx(main, IntPtr.Zero, "MDIClient", null);
        var child = SendMessage(client, 0x0229, IntPtr.Zero, IntPtr.Zero); // WM_MDIGETACTIVE
        IntPtr view = IntPtr.Zero; long area = 0;
        EnumChildWindows(child, (h, l) => {
            RECT r; GetWindowRect(h, out r);
            long a = (long)(r.Right - r.Left) * (r.Bottom - r.Top);
            if (Cls(h) == "Static" && a > area) { view = h; area = a; }
            return true;
        }, IntPtr.Zero);
        if (view == IntPtr.Zero) return null;

        SetWindowPos(main, (IntPtr)(-1), 0, 0, 0, 0, 0x0043); // topmost, keeping size and position
        SetForegroundWindow(main);
        System.Threading.Thread.Sleep(300);
        POINT old; GetCursorPos(out old);
        IntPtr popup = IntPtr.Zero;
        try {
            RECT rc; GetWindowRect(view, out rc);
            var at = new POINT { X = rc.Left + 40, Y = rc.Bottom - 40 };
            uint owner; GetWindowThreadProcessId(WindowFromPoint(at), out owner);
            if (owner != pid) return null;
            SetCursorPos(at.X, at.Y);
            mouse_event(0x0008, 0, 0, 0, IntPtr.Zero);
            mouse_event(0x0010, 0, 0, 0, IntPtr.Zero);
            for (int i = 0; i < 30 && popup == IntPtr.Zero; i++) {
                System.Threading.Thread.Sleep(100);
                IntPtr h = IntPtr.Zero;
                while ((h = FindWindowEx(IntPtr.Zero, h, "#32768", null)) != IntPtr.Zero) {
                    uint p; GetWindowThreadProcessId(h, out p);
                    if (p == pid && IsWindowVisible(h)) { popup = h; break; }
                }
            }
            if (popup == IntPtr.Zero) return null;
            var lines = new List<string>();
            Walk(SendMessage(popup, 0x01E1, IntPtr.Zero, IntPtr.Zero), "", lines); // MN_GETHMENU
            if (choose == '\0') PostMessage(popup, 0x0100, (IntPtr)0x1B, IntPtr.Zero); // Escape
            else PostMessage(popup, 0x0102, (IntPtr)choose, IntPtr.Zero); // the entry that starts with it
            return lines.ToArray();
        }
        finally {
            SetCursorPos(old.X, old.Y);
            SetWindowPos(main, (IntPtr)(-2), 0, 0, 0, 0, 0x0043);
        }
    }
}
'@
}
# Caption priority: confirm prompts (/load) -> Yes, the Options dialog -> Cancel, About -> OK.
$DialogButtons = [string[]]@('Yes', 'Cancel', 'OK')

# ---------------------------------------------------------------- results
$Results = [System.Collections.Generic.List[string]]::new()
$script:Sc = ''
$script:hit = $null
$script:tmp = $null
$script:Markers = [System.Collections.Generic.List[string]]::new()
$script:MarkerSeq = 0
function Report([string]$Status, [string]$Message) {
    $line = '{0,-5} [{1}] {2}' -f $Status, $script:Sc, $Message
    $Results.Add($line)
    $color = switch ($Status) { 'PASS' { 'Green' } 'FAIL' { 'Red' } default { 'Yellow' } }
    Write-Host $line -ForegroundColor $color
}

# ---------------------------------------------------------------- tools
function Find-Python {
    foreach ($n in 'python', 'python3', 'py') {
        $c = Get-Command $n -ErrorAction SilentlyContinue
        if ($c) {
            & $c.Source -c 'import sys; sys.exit(0 if sys.version_info[0] == 3 else 1)' 2>$null
            if ($LASTEXITCODE -eq 0) { return $c.Source }
        }
    }
    throw 'Python 3 was not found on PATH.'
}

function Get-McmdExe {
    # Not a shared folder: another run would replace the file while this one uses it.
    $tools = Join-Path $Work 'tools'
    New-Item -ItemType Directory -Force -Path $tools | Out-Null
    $exe = Join-Path $tools 'mcmd.exe'
    $src = Join-Path $PSScriptRoot 'mcmd.cpp'
    if ((Test-Path $exe) -and ((Get-Item $exe).LastWriteTimeUtc -gt (Get-Item $src).LastWriteTimeUtc)) { return $exe }
    if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
        $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
        $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        if (-not $vs) { throw 'The Visual Studio C++ tools for x86 are required to build mcmd.exe.' }
        & (Join-Path $vs 'Common7\Tools\Launch-VsDevShell.ps1') -Arch x86 -HostArch amd64 -SkipAutomaticLocation | Out-Null
    }
    Push-Location $tools
    try {
        & cl.exe /nologo /EHsc /W4 /D_CRT_SECURE_NO_WARNINGS /Fe:mcmd.exe /Fo:mcmd.obj $src user32.lib | Out-Host
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $exe)) { throw 'mcmd.cpp did not compile.' }
    } finally { Pop-Location }
    return $exe
}

# ---------------------------------------------------------------- mIRC driving
function Invoke-Mc($Inst, [string]$Text, [switch]$Eval, [int]$TimeoutSec = 25) {
    # Runs mcmd; while it waits, keeps clicking away dialogs (a modal dialog would block the call).
    $psi = [Diagnostics.ProcessStartInfo]::new($script:McmdExe)
    if ($Eval) { $psi.ArgumentList.Add('-e') }
    $psi.ArgumentList.Add("pid:$($Inst.Pid)")
    $psi.ArgumentList.Add($Text)
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.Environment['MCMD_INDEX'] = [string]$script:McIndex
    $p = [Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEndAsync()
    $err = $p.StandardError.ReadToEndAsync()
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while (-not $p.WaitForExit(200)) {
        [void][E2EWin]::Click([uint32]$Inst.Pid, $DialogButtons)
        if ($sw.Elapsed.TotalSeconds -gt $TimeoutSec) { try { $p.Kill() } catch {}; return $null }
    }
    $p.WaitForExit()
    if ($p.ExitCode -ne 0) { return $null }
    $o = $out.Result.Trim()
    if ($Eval) { return $o } else { return 'ok' }
}

function Pump { foreach ($i in $script:Insts) { [void][E2EWin]::Click([uint32]$i.Pid, $DialogButtons) } }

function Wait-Until([scriptblock]$Cond, [int]$TimeoutSec = 10) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    do {
        if (& $Cond) { return $true }
        Pump
        Start-Sleep -Milliseconds 150
    } while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec)
    return $false
}

function Read-Lines([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return [string[]]@() }
    try {
        $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
        $sr = [IO.StreamReader]::new($fs, [Text.Encoding]::Latin1)
        try { $t = $sr.ReadToEnd() } finally { $sr.Dispose() }
    } catch { return [string[]]@() }
    return [string[]]@($t -split "`r?`n" | Where-Object { $_ })
}
function Get-Events($Inst) { Read-Lines (Join-Path $Inst.Dir 'events.log') }
function Get-WireOut { [string[]]@(Read-Lines $WireLog | Where-Object { $_ -match '^\S+ >> ' }) }

# Waits for an events.log line (written after line index $From) matching "^\S+ <Match>".
function Wait-Event($Inst, [int]$From, [string]$Match, [int]$TimeoutSec = 12) {
    $found = $null
    [void](Wait-Until {
            $ev = @(Get-Events $Inst)
            for ($k = $From; $k -lt $ev.Count; $k++) { if ($ev[$k] -match "^\S+ $Match") { $script:hit = $ev[$k]; return $true } }
            return $false
        } $TimeoutSec)
    if ($script:hit) { $found = $script:hit; $script:hit = $null }
    return $found
}

function New-Marker([string]$Tag, [switch]$Plain) {
    $script:MarkerSeq++
    $m = 'mk{0:D2}{1}{2}' -f $script:MarkerSeq, $Tag, (-join ((1..4) | ForEach-Object { 'abcdefghjkmnpqrstuvwxyz'[(Get-Random -Maximum 23)] }))
    if (-not $Plain) { $script:Markers.Add($m) }
    return $m
}

# Sends $Cmd from $Sender and waits until $Receiver's testhook logged a line matching $Match.
function Send-Expect([string]$Label, $Sender, [string]$Cmd, $Receiver, [string]$Match, [string]$Also = '', [string]$Not = '', [int]$TimeoutSec = 12) {
    $from = @(Get-Events $Receiver).Count
    if ($null -eq (Invoke-Mc $Sender $Cmd)) { Report FAIL "$Label (command failed: $Cmd)"; return $null }
    $hit = Wait-Event $Receiver $from $Match $TimeoutSec
    if (-not $hit) { Report FAIL "$Label (nothing matching '$Match' arrived at $($Receiver.Nick))"; return $null }
    if ($Also -and $hit -notmatch $Also) { Report FAIL "$Label (arrived but without '$Also': $hit)"; return $hit }
    if ($Not -and $hit -match $Not) { Report FAIL "$Label (arrived but unexpectedly matches '$Not': $hit)"; return $hit }
    Report PASS $Label
    return $hit
}

function Wire-Since([int]$From) { @(Get-WireOut | Select-Object -Skip $From) }

function Check-Leaks {
    if ($script:Markers.Count -eq 0) { return }
    Start-Sleep -Milliseconds 400
    $wire = Get-WireOut
    $leaks = @()
    foreach ($m in $script:Markers) { if ($wire | Where-Object { $_.Contains($m) }) { $leaks += $m } }
    if ($leaks) { Report FAIL "plaintext leaked on the wire: $($leaks -join ', ')" }
    else { Report PASS "no plaintext marker on the wire ($($script:Markers.Count) markers checked)" }
}

function Scenario([string]$Name, [scriptblock]$Body) {
    if ($Only -and ($Name -split ' ')[0] -notin $Only) { return }
    $script:Sc = $Name
    $script:Markers.Clear()
    Write-Host "`n== $Name" -ForegroundColor Cyan
    try { & $Body } catch { Report FAIL "exception: $($_.Exception.Message)" }
    try { Check-Leaks } catch { Report FAIL "leak check failed: $($_.Exception.Message)" }
}

function Get-KeyValue($Inst, [string]$Target) { Invoke-Mc $Inst ('$dll(%FiSH_dll,FiSH_GetKey10,' + "$Net $Target" + ')') -Eval }
function Wait-Key($Inst, [string]$Target, [string]$Changed = $null) {
    Wait-Until {
        $v = Get-KeyValue $Inst $Target
        if ($Changed) { return ($v -and $v -ne $Changed) } else { return ($v -and $v.Length -gt 1) }
    } 10
}
function Set-LegacyKey($Inst, [string]$Target, [string]$Key) {
    $old = Get-KeyValue $Inst $Target
    [void](Invoke-Mc $Inst "/FiSH.setkey $Target $Key")
    return (Wait-Key $Inst $Target $old)
}
function Join-Chan([string]$Chan) {
    foreach ($i in $script:A, $script:B) { [void](Invoke-Mc $i "/join $Chan") }
    return (Wait-Until {
            foreach ($i in $script:A, $script:B) { if ((Invoke-Mc $i ('$nick(' + $Chan + ',0)') -Eval) -ne '2') { return $false } }
            return $true
        } 15)
}
function Test-Export([string]$Dir, [string]$Name) {
    $b = [IO.File]::ReadAllBytes((Join-Path $Dir 'fish_10.dll'))
    return [Text.Encoding]::Latin1.GetString($b).Contains($Name)
}

# Removes the crypt mark of blow.ini-EXAMPLE and all spaces from a logged message.
function Get-PlainText([string]$Logged) { $Logged -replace ' ?[\x02\x03]*12\xC2\xB7[\x02\x03]*$', '' -replace ' ', '' }

# Generates an AEAD key on alice for $TargetA and installs it on bob for $TargetB.
function Share-AeadKey([string]$TargetA, [string]$TargetB) {
    $key = Invoke-Mc $script:A ('$dll(%FiSH_dll,FiSH_GenAeadKey10,' + "$Net $TargetA" + ')') -Eval
    return ($key -match '^[0-9a-fA-F]{64}$' -and (Invoke-Mc $script:B ('$dll(%FiSH_dll,FiSH_WriteAeadKey10,' + "$Net $TargetB $key" + ')') -Eval) -eq 'ok')
}

# ---------------------------------------------------------------- AEAD key exchange helpers
# "<12 digits> verified|unverified" or "none".
function Get-Code($Inst, [string]$Target) { Invoke-Mc $Inst ('$dll(%FiSH_dll,FiSH_AeadVerify,' + "$Net $Target" + ')') -Eval }
# Rules for ircd.py, for example 'drop DHAEAD1_REPLY'. No argument: deliver everything.
function Set-Filter([string]$Rule = '') { [IO.File]::WriteAllText("$WireLog.filter", $Rule, [Text.Encoding]::ASCII) }
function Send-Raw([string[]]$Lines) {
    # The server sends these lines to Alice as they are. It must have taken the lines before them.
    if (-not (Wait-Until { -not (Test-Path -LiteralPath "$WireLog.play") } 10)) { throw 'the server does not send the raw lines' }
    [IO.File]::WriteAllText("$WireLog.tmp", (($Lines | ForEach-Object { "Alice $_`n" }) -join ''), [Text.Encoding]::Latin1)
    [IO.File]::Move("$WireLog.tmp", "$WireLog.play", $true)
}
function Expect-Raw([string]$Label, [string]$Line, [string]$Match) {
    $from = @(Get-Events $script:A).Count
    Send-Raw $Line
    if (Wait-Event $script:A $from "$Match$") { Report PASS $Label; return }
    Report FAIL "$Label (wanted '$Match', got '$(@(Get-Events $script:A | Select-Object -Skip $from) -join ' / ')')"
}
function Set-Option($Inst, [string]$Name, [int]$Value) { [void](Invoke-Mc $Inst "//.dll %FiSH_dll INI_SetBool $Name $Value") }
function Clear-QueryKeys {
    foreach ($pair in @(@($script:A, $script:B.Nick), @($script:B, 'Alice'))) {
        $inst = $pair[0]; $peer = $pair[1]
        [void](Invoke-Mc $inst ('$dll(%FiSH_dll,FiSH_DelAeadKey10,' + "$Net $peer" + ')') -Eval)
        [void](Invoke-Mc $inst "/FiSH.removekey $peer")
        if (-not (Wait-Until {
                    $k = Get-KeyValue $inst $peer
                    (-not $k -or $k.Length -le 1) -and (Invoke-Mc $inst ('$dll(%FiSH_dll,FiSH_HasAeadKey10,' + $peer + ')') -Eval) -ne '1'
                } 5)) { return $false }
    }
    return $true
}
# Runs an exchange started by alice that bob accepts automatically. Returns both codes.
function Invoke-Exchange {
    $fromA = @(Get-Events $script:A).Count; $fromB = @(Get-Events $script:B).Count
    [void](Invoke-Mc $script:A "/FiSH.aeadkeyx $($script:B.Nick)")
    $a = Wait-Event $script:A $fromA "AEADKX installed $($script:B.Nick) \d{12}"
    $b = Wait-Event $script:B $fromB 'AEADKX installed Alice \d{12}'
    if (-not $a -or -not $b) { Report FAIL "the exchange did not complete (alice '$a', bob '$b')"; return $null }
    Report PASS 'the exchange completed without any action by bob'
    return @(($a -split ' ')[-1], ($b -split ' ')[-1])
}
function Set-Hybrid($Inst, [string]$Mode) {
    [void](Invoke-Mc $Inst ('//writeini -n $qt(%blow_ini) FiSH aead_keyx_hybrid ' + $Mode))
    if (-not (Wait-Until { (Invoke-Mc $Inst '$dll(%FiSH_dll,FiSH_AeadKx_Hybrid,x)' -Eval) -like "available $Mode *" } 5)) { throw "$($Inst.Name) did not take aead_keyx_hybrid=$Mode" }
}
function Get-Method($Inst, [string]$Peer) { Invoke-Mc $Inst ('$dll(%FiSH_dll,FiSH_AeadKx_Method,$cid ' + $Peer + ')') -Eval }
# The tokens of the exchange notices in a list of wire lines. An encrypted notice is returned whole.
function Get-KxTokens([string[]]$Wire) { @($Wire | Where-Object { $_ -match ' NOTICE ' } | ForEach-Object { if ($_ -match ' NOTICE \S+ :(\S+) [A-Za-z0-9_-]+$') { $Matches[1] } else { $_ } }) }
# True if the active window shows a line matching the mIRC wildcard text.
function Test-Shown($Inst, [string]$Wildcard) { Wait-Until { [int](Invoke-Mc $Inst ('$fline($active,' + $Wildcard + ',0)') -Eval) -ge 1 } 5 }
function Test-NoKey([string]$What) {
    if ((Get-Code $script:A $script:B.Nick) -eq 'none' -and (Get-Code $script:B 'Alice') -eq 'none') { Report PASS "${What}: no key was installed on either side" }
    else { Report FAIL "${What}: a key was installed" }
}
function Test-AeadQuery {
    $w0 = @(Get-WireOut).Count
    $m = New-Marker 'kxalice'; [void](Send-Expect 'query alice -> bob' $script:A "/msg $($script:B.Nick) hello $m" $script:B "TEXT Alice query .*$m" -Also '\[AEAD\]')
    $m = New-Marker 'kxbob'; [void](Send-Expect 'query bob -> alice' $script:B "/msg Alice hello $m" $script:A "TEXT $($script:B.Nick) query .*$m" -Also '\[AEAD\]')
    if (@(Wire-Since $w0 | Where-Object { $_ -match ' PRIVMSG \S+ :\+FISH-AEAD1 ' }).Count -ge 2) { Report PASS 'messages are "+FISH-AEAD1 ..." on the wire' }
    else { Report FAIL 'messages were not AEAD frames on the wire' }
}

# ---------------------------------------------------------------- key sharing helpers
# A new AEAD key made by $Inst for $Target. Returns "<hex> <code>".
function New-AeadKey($Inst, [string]$Target) {
    $hex = Invoke-Mc $Inst ('$dll(%FiSH_dll,FiSH_GenAeadKey10,' + "$Net $Target" + ')') -Eval
    if ($hex -notmatch '^[0-9a-f]{64}$') { throw "no AEAD key for $Target" }
    $script:SharedKeys.Add($hex)
    return "$hex $((-split (Get-Code $Inst $Target))[0])"
}
# Marks the key that $Inst has for a contact as verified, as after comparing the code.
function Set-Verified($Inst, [string]$Target) {
    [void](Invoke-Mc $Inst "/FiSH.aeadverify $Target confirm $((-split (Get-Code $Inst $Target))[0])")
    if ((Get-Code $Inst $Target) -notmatch ' verified$') { throw "$($Inst.Nick) did not mark the key for $Target as verified" }
}
# Runs a command and waits for an event of the key sharing.
function Expect-Share([string]$Label, $Inst, [string]$Command, $Watch, [string]$Match) {
    $from = @(Get-Events $Watch).Count
    [void](Invoke-Mc $Inst $Command)
    if (Wait-Event $Watch $from "AEADSHARE $Match$") { Report PASS $Label; return $true }
    Report FAIL "$Label (wanted '$Match', got '$(@(Get-Events $Watch | Select-Object -Skip $from) -join ' / ')')"
    return $false
}
# A private key that both sides use for each other and have verified, and a channel with both of them.
function Initialize-Share([string]$Chan) {
    if (-not (Clear-QueryKeys)) { throw 'could not clear the query keys' }
    if (-not (Join-Chan $Chan)) { throw "both clients did not join $Chan" }
    if (-not (Share-AeadKey $B.Nick 'Alice')) { throw 'could not install the AEAD key of the query' }
}
# No key as text or bytes in anything that was sent, shown, logged or saved by the mIRC of the test, except blow.ini.
function Test-NoKeyLeak {
    $files = @($WireLog) + @(foreach ($i in $A, $B) {
            [void](Invoke-Mc $i "/savebuf -s $(Join-Path $i.Dir 'status-window.txt')"); [void](Invoke-Mc $i '/flushini mirc.ini'); [void](Invoke-Mc $i '/saveini')
            Get-ChildItem -LiteralPath $i.Dir -Recurse -File | Where-Object { $_.Extension -in '.log', '.txt', '.ini' -and $_.Name -ne 'blow.ini' } | ForEach-Object FullName
        })
    $needles = foreach ($hex in $script:SharedKeys) {
        $hex
        # Base64 of the key at each of the three positions, without the letters that depend on what is next to it.
        $bytes = [Convert]::FromHexString($hex)
        foreach ($shift in 0..2) { [Convert]::ToBase64String([byte[]](@(0) * $shift + $bytes)).Substring(4, 36); [Convert]::ToBase64String([byte[]](@(0) * $shift + $bytes)).Substring(4, 36).Replace('+', '-').Replace('/', '_') }
    }
    $found = @(foreach ($f in $files) { $text = @(Read-Lines $f) -join "`n"; foreach ($n in $needles) { if ($text.Contains($n, [StringComparison]::OrdinalIgnoreCase)) { Split-Path -Leaf $f } } })
    if ($found) { Report FAIL "a channel key was found in $($found -join ', ')" } else { Report PASS "no channel key on the wire, in a log, a setting or a window ($($files.Count) files)" }
}

# ---------------------------------------------------------------- master password helpers
# Control numbers of fish_10/src/master_ids.h.
$Pw = @{ OK = 1; Cancel = 2; Password = 2001; New = 2002; Repeat = 2003; Understood = 2004; Status = 2007 }
function Get-MasterStatus($Inst) { Invoke-Mc $Inst '$dll(%FiSH_dll,FiSH_Master_Status,x)' -Eval }
function Wait-PasswordDialog($Inst) {
    [void](Wait-Until { $script:tmp = [E2EWin]::PasswordDialog([uint32]$Inst.Pid); $script:tmp -ne [IntPtr]::Zero } 15)
    if ($script:tmp -eq [IntPtr]::Zero) { throw 'the password dialog did not open' }
    return $script:tmp
}
function Wait-NoPasswordDialog($Inst) { Wait-Until { [E2EWin]::PasswordDialog([uint32]$Inst.Pid) -eq [IntPtr]::Zero } 20 }
# Types into the dialog and presses its button. Returns the message in the dialog, or '' when it closed.
function Submit-Password($Inst, $Dialog, [string]$Password, [string]$New) {
    if ($Password) { [E2EWin]::TypeInto($Dialog, $Pw.Password, $Password) }
    if ($New) {
        foreach ($id in $Pw.New, $Pw.Repeat) { [E2EWin]::TypeInto($Dialog, $id, $New) }
        [E2EWin]::Check($Dialog, $Pw.Understood)
    }
    # The message of the last try is still there until the button is handled.
    [E2EWin]::ClearControl($Dialog, $Pw.Status)
    [E2EWin]::Press($Dialog, $Pw.OK)
    [void](Wait-Until {
            if ([E2EWin]::PasswordDialog([uint32]$Inst.Pid) -eq [IntPtr]::Zero) { $script:tmp = ''; return $true }
            $script:tmp = [E2EWin]::ReadControl($Dialog, $Pw.Status)
            return ($script:tmp -and $script:tmp -ne 'Please wait...')
        } 20)
    return $script:tmp
}
function Read-BlowIni($Inst) { [IO.File]::ReadAllText((Join-Path $Inst.Dir 'blow.ini'), [Text.Encoding]::Latin1) }
# Both directions in every channel of the master password scenarios.
function Test-MasterChannels([string]$When) {
    foreach ($chan in $script:MasterChans) {
        $m = New-Marker 'mpa'; [void](Send-Expect "${When}: alice -> bob in $chan" $script:A "/msg $chan hello $m" $script:B "TEXT Alice $chan .*$m")
        $m = New-Marker 'mpb'; [void](Send-Expect "${When}: bob -> alice in $chan" $script:B "/msg $chan hello $m" $script:A "TEXT $($script:B.Nick) $chan .*$m")
    }
}

# ---------------------------------------------------------------- instances
function New-Instance([string]$Name, [string]$BuildDir, [string]$Nick) {
    $dir = Join-Path $Work $Name
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    Copy-Item -Path (Join-Path $Mirc '*') -Destination $dir -Recurse -Force
    foreach ($f in 'fish_10.dll', 'fish_inject.dll', 'fish_10.mrc', 'libcrypto-3.dll', 'libssl-3.dll', 'libcrypto-legacy.dll') {
        $src = Join-Path $BuildDir $f
        if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination $dir -Force }
    }
    # The update check asks the local web server, and takes the installed version from %e2e.version.
    $mrcFile = Join-Path $dir 'fish_10.mrc'
    $mrcText = [IO.File]::ReadAllText($mrcFile, [Text.Encoding]::Latin1)
    $mrcText = $mrcText.Replace('https://api.github.com/repos/samhan-io/ReefCrypt/releases/latest', $script:UpdateUrl)
    $mrcText = $mrcText.Replace('var %installed = $dll(%FiSH_dll,FiSH_GetReleaseVersion,$null)', 'var %installed = %e2e.version')
    # S50 opens the question of the menu, which is a local alias.
    # S51 opens the question about the code.
    $mrcText += "`r`nalias e2e.menuverify fish10.menu.aeadverify `$1`r`n"
    if ($mrcText.Contains('alias -l fish10.menu.share.answer')) { $mrcText += "`r`nalias e2e.answer fish10.menu.share.answer `$1`r`n" }
    [IO.File]::WriteAllText($mrcFile, $mrcText, [Text.Encoding]::Latin1)
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'testhook.mrc') -Destination $dir -Force
    New-Item -ItemType File -Force -Path (Join-Path $dir 'events.log') | Out-Null

    # blow.ini: the build's example (or the repository's), with NOTICE and ACTION encryption enabled.
    $example = Join-Path $BuildDir 'blow.ini-EXAMPLE'
    if (-not (Test-Path -LiteralPath $example)) { $example = Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'blow.ini-EXAMPLE' }
    $ini = [IO.File]::ReadAllText($example, [Text.Encoding]::Latin1)
    foreach ($k in 'encrypt_notice', 'encrypt_action') {
        if ($ini -match "(?m)^$k=") { $ini = $ini -replace "(?m)^$k=.*$", "$k=1" }
        else { $ini = $ini -replace '(?m)^\[FiSH\]', "[FiSH]`r`n$k=1" }
    }
    # Short key exchange timeout. Older versions ignore it. S10 to S16 cover the exchange of 1.2;
    # S30 to S32 turn the hybrid one on.
    $ini = $ini -replace '(?m)^\[FiSH\]', "[FiSH]`r`naead_keyx_timeout=30`r`naead_keyx_hybrid=off"
    [IO.File]::WriteAllText((Join-Path $dir 'blow.ini'), $ini, [Text.Encoding]::Latin1)

    # mirc.ini: portable mode, OpenSSL support on (FiSH needs it), our nick, no startup scripts.
    # Every instance has its own ports for DCC, or runs at the same time would connect to each other.
    $dcc = 20000 + ($Port % 1000) * 20 + $script:Insts.Count * 10
    $mircIni = @"
[about]
portable=yes
show=no

[mirc]
user=$Name
email=$Name@example.invalid
nick=$Nick
anick=${Nick}_

[rfiles]
n0=remote.ini

[options]
n4=1,1,1,0,0,3,9999,0,0,1,0,0,$dcc,1,1,99,60,0,0,1,1,1,1,0,0,$($dcc + 9),1,5,0,0,3,0,1,1,0,1,1

[ssl]
load=1
ca=$script:CertFile
"@
    [IO.File]::WriteAllText((Join-Path $dir 'mirc.ini'), ($mircIni -replace "`r?`n", "`r`n"), [Text.Encoding]::ASCII)

    $inst = [pscustomobject]@{ Name = $Name; Dir = $dir; Pid = 0; Nick = $Nick; Build = $BuildDir }
    Start-Mirc $inst
    $script:Insts.Add($inst)
    return $inst
}

function Start-Mirc($Inst) {
    $exe = Join-Path $Inst.Dir 'mirc.exe'
    $script:tmp = $null
    Start-Process -FilePath $exe -ArgumentList '-portable' -WorkingDirectory $Inst.Dir | Out-Null
    [void](Wait-Until { $script:tmp = Get-Process mirc -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $exe } | Select-Object -First 1; [bool]$script:tmp } 20)
    if (-not $script:tmp) { throw "mIRC for $($Inst.Name) did not start." }
    $Inst.Pid = $script:tmp.Id
    # Wait until mIRC answers (the About / Options dialogs are clicked away meanwhile).
    $ok = Wait-Until { (Invoke-Mc $Inst '$version' -Eval -TimeoutSec 4) -match '^\d' } 40
    if (-not $ok) { throw "mIRC for $($Inst.Name) never became ready." }
}

# Ends mIRC like a user does and starts it again in the same folder.
function Restart-Mirc($Inst) {
    $old = Get-Process -Id $Inst.Pid
    [void](Invoke-Mc $Inst '/exit -n' -TimeoutSec 5)
    if (-not $old.WaitForExit(15000)) { throw "mIRC for $($Inst.Name) did not exit." }
    Start-Mirc $Inst
    # The start event of the script comes after the About window was closed.
    if (-not (Wait-Until { [int](Invoke-Mc $Inst '$dll(0)' -Eval) -ge 2 } 20)) { throw "$($Inst.Name): ReefCrypt did not start with mIRC." }
}

# A throwaway certificate for hostile.py on 127.0.0.1. Only the mIRC copies of this run trust it.
function New-TestCertificate {
    $rsa = [Security.Cryptography.RSA]::Create(2048)
    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=127.0.0.1', $rsa, 'SHA256', [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $names = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
    $names.AddIpAddress([Net.IPAddress]::Loopback); $names.AddDnsName('localhost'); $names.AddDnsName('127.0.0.1')
    $request.CertificateExtensions.Add($names.Build())
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    $cert = $request.CreateSelfSigned([DateTimeOffset]::Now.AddDays(-1), [DateTimeOffset]::Now.AddDays(2))
    $script:CertFile = Join-Path $Work 'test-cert.pem'
    [IO.File]::WriteAllText($CertFile, $cert.ExportCertificatePem() + "`n")
    [IO.File]::WriteAllText("$CertFile.key", $cert.ExportCertificatePem() + "`n" + $rsa.ExportPkcs8PrivateKeyPem() + "`n")
}

function Initialize-FiSH($Inst) {
    # Scripts replaced outside mIRC are not trusted from rfiles at startup, so load them explicitly.
    if ($null -eq (Invoke-Mc $Inst '/load -rs fish_10.mrc')) { throw "$($Inst.Name): /load fish_10.mrc failed" }
    if ($null -eq (Invoke-Mc $Inst '/load -rs testhook.mrc')) { throw "$($Inst.Name): /load testhook.mrc failed" }
    [void](Wait-Until { [int](Invoke-Mc $Inst '$script(0)' -Eval) -ge 2 } 10)
    if ([int](Invoke-Mc $Inst '$dll(0)' -Eval) -lt 2) {
        # Fallback: the ON START init did not run after /load, replicate it.
        [void](Invoke-Mc $Inst '//set %blow_ini $shortfn($nofile($mircexe) $+ blow.ini) | set %FiSH_dll $qt($nofile($mircexe) $+ fish_10.dll) | .dll $qt($nofile($mircexe) $+ fish_inject.dll) _callMe | .dll %FiSH_dll _callMe | .dll %FiSH_dll FiSH_SetIniPath %blow_ini | hadd -m reefcrypt.fish.runtime initialized 1')
        Write-Host "  $($Inst.Name): manual init fallback used" -ForegroundColor DarkGray
    }
    $dlls = [int](Invoke-Mc $Inst '$dll(0)' -Eval)
    $scripts = [int](Invoke-Mc $Inst '$script(0)' -Eval)
    if ($dlls -lt 2 -or $scripts -lt 2) { throw "$($Inst.Name): FiSH did not load (scripts=$scripts dlls=$dlls)" }
}

function Connect-Inst($Inst) {
    [void](Invoke-Mc $Inst "/nick $($Inst.Nick)")
    [void](Invoke-Mc $Inst "/server 127.0.0.1 $Port")
    $ok = Wait-Until { (Invoke-Mc $Inst '$network $me' -Eval) -eq "$Net $($Inst.Nick)" } 30
    if (-not $ok) { throw "$($Inst.Name) did not connect to the test server." }
}

# ---------------------------------------------------------------- main
$script:Insts = [System.Collections.Generic.List[object]]::new()
$script:McIndex = 1000 + (Get-Random -Maximum 8000)
$ircd = $null
$web = $null
$hostile = $null
$failed = $true
try {
    $py = Find-Python
    $script:McmdExe = Get-McmdExe
    $mrc = $Build, $PeerBuild
    Write-Host "Work dir : $Work"
    Write-Host "Alice    : $Build"
    Write-Host "Bob      : $PeerBuild"

    # The test server must be ours: refuse to continue if something already listens on the port.
    $probe = [Net.Sockets.TcpClient]::new()
    try { $probe.Connect('127.0.0.1', $Port); throw "Port $Port is already in use; pass another -Port." }
    catch [Net.Sockets.SocketException] { } finally { $probe.Dispose() }
    $ircd = Start-Process -FilePath $py -ArgumentList @('-u', "`"$(Join-Path $PSScriptRoot 'ircd.py')`"", "`"$WireLog`"", '--port', $Port) `
        -WindowStyle Hidden -PassThru
    $up = Wait-Until {
        $c = [Net.Sockets.TcpClient]::new()
        try { $c.Connect('127.0.0.1', $Port); return $true } catch { return $false } finally { $c.Dispose() }
    } 10
    if (-not $up) { throw 'ircd.py did not start.' }

    # Stands in for the GitHub API in S18. New-Instance points the script copies at it.
    $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0); $l.Start(); $webPort = $l.LocalEndpoint.Port; $l.Stop()
    $script:WebDir = Join-Path $Work 'www'
    New-Item -ItemType Directory -Force -Path $WebDir | Out-Null
    $script:UpdateUrl = "http://127.0.0.1:$webPort/latest.json"
    $web = Start-Process -FilePath $py -ArgumentList @('-m', 'http.server', $webPort, '--bind', '127.0.0.1', '--directory', "`"$WebDir`"") `
        -WindowStyle Hidden -PassThru

    New-TestCertificate
    $script:A = New-Instance 'alice' $Build 'Alice'
    $script:B = New-Instance 'bob' $PeerBuild 'Bob'
    Initialize-FiSH $A
    Initialize-FiSH $B
    Connect-Inst $A
    Connect-Inst $B
    $script:Sc = 'setup'
    Write-Host ("mIRC {0}; alice scripts/dlls ok, bob scripts/dlls ok" -f (Invoke-Mc $A '$version' -Eval))

    $aeadBoth = (Test-Export $Build 'FiSH_GenAeadKey10') -and (Test-Export $Build 'FiSH_WriteAeadKey10') `
        -and (Test-Export $PeerBuild 'FiSH_GenAeadKey10') -and (Test-Export $PeerBuild 'FiSH_WriteAeadKey10')
    $aliceHasAead = Test-Export $Build 'FiSH_HasAeadKey10'
    $aliceCopyAead = Test-Export $Build 'FiSH_CopyAeadKey10'
    $aliceHasKx = Test-Export $Build 'FiSH_AeadKx_Start'
    $kxBoth = $aliceHasKx -and (Test-Export $PeerBuild 'FiSH_AeadKx_Start')
    $aliceHybrid = Test-Export $Build 'FiSH_AeadKx_Next'
    $hybridBoth = $aliceHybrid -and (Test-Export $PeerBuild 'FiSH_AeadKx_Next')
    # AEAD notices, and actions with them.
    $aliceSealsNotices = Test-Export $Build '+FISH-AEAD1N '
    $bobSealsNotices = Test-Export $PeerBuild '+FISH-AEAD1N '
    $aliceSealsTopics = Test-Export $Build '+FISH-AEAD1T '
    $bobSealsTopics = Test-Export $PeerBuild '+FISH-AEAD1T '
    $aliceShares = Test-Export $Build 'FiSH_AeadShare_Offer'
    $bobShares = Test-Export $PeerBuild 'FiSH_AeadShare_Offer'

    # ---- 1
    Scenario 'S1 channel ECB' {
        if (-not (Join-Chan '#ecb')) { Report FAIL 'both clients joined #ecb'; return }
        foreach ($i in $A, $B) { if (-not (Set-LegacyKey $i '#ecb' 'ecb:ecbtestkey123')) { Report FAIL "$($i.Nick) stored the ECB key"; return } }
        $m = New-Marker 'ecbalice'; [void](Send-Expect 'alice -> bob decrypted' $A "/msg #ecb hello $m" $B "TEXT Alice #ecb .*$m")
        $m = New-Marker 'ecbbob'; [void](Send-Expect 'bob -> alice decrypted' $B "/msg #ecb hello $m" $A "TEXT Bob #ecb .*$m")
    }

    # ---- 2
    Scenario 'S2 channel CBC, ACTION, NOTICE' {
        if (-not (Join-Chan '#cbc')) { Report FAIL 'both clients joined #cbc'; return }
        foreach ($i in $A, $B) { if (-not (Set-LegacyKey $i '#cbc' 'cbc:cbcchankey456')) { Report FAIL "$($i.Nick) stored the CBC key"; return } }
        $w0 = @(Get-WireOut).Count
        $m = New-Marker 'cbcalice'; [void](Send-Expect 'CBC alice -> bob' $A "/msg #cbc hello $m" $B "TEXT Alice #cbc .*$m")
        $m = New-Marker 'cbcbob'; [void](Send-Expect 'CBC bob -> alice' $B "/msg #cbc hello $m" $A "TEXT Bob #cbc .*$m")
        $m = New-Marker 'actalice'; [void](Send-Expect 'CBC ACTION alice -> bob' $A "/describe #cbc waves $m" $B "ACTION Alice #cbc .*$m")
        $m = New-Marker 'actbob'; [void](Send-Expect 'CBC ACTION bob -> alice' $B "/describe #cbc waves $m" $A "ACTION Bob #cbc .*$m")
        $m = New-Marker 'ntcalice'; [void](Send-Expect 'CBC NOTICE alice -> bob' $A "/notice #cbc hello $m" $B "NOTICE Alice .*$m")
        $m = New-Marker 'ntcbob'; [void](Send-Expect 'CBC NOTICE bob -> alice' $B "/notice #cbc hello $m" $A "NOTICE Bob .*$m")
        $w = Wire-Since $w0
        if (@($w | Where-Object { $_ -match 'PRIVMSG #cbc :\+OK \*' }).Count -ge 2) { Report PASS 'channel traffic is +OK * (CBC) on the wire' }
        else { Report FAIL 'no "+OK *" CBC lines found on the wire' }
    }

    # ---- 3
    Scenario 'S3 +p plaintext prefix' {
        # Typed input (on INPUT must run), in the CBC channel whose key is set on both sides.
        $m = New-Marker 'plainp' -Plain
        $w0 = @(Get-WireOut).Count
        [void](Send-Expect '+p message arrives in clear' $A "/editbox -n #cbc +p hello $m" $B "TEXT Alice #cbc .*$m" -Not '\+OK')
        $w = Wire-Since $w0
        $line = $w | Where-Object { $_.Contains($m) } | Select-Object -First 1
        if ($line -and $line -match "PRIVMSG #cbc :hello $m") { Report PASS 'plaintext (prefix stripped) is on the wire on purpose' }
        else { Report FAIL "expected plaintext line for the +p message on the wire, got: $line" }
        # A normal typed message right after must be encrypted again.
        $m2 = New-Marker 'afterp'
        [void](Send-Expect 'typed message after +p is encrypted again' $A "/editbox -n #cbc hello $m2" $B "TEXT Alice #cbc .*$m2")
    }

    # ---- 4
    Scenario 'S4 DH1080 key exchange, query' {
        [void](Invoke-Mc $A '/keyx Bob')
        if (-not ((Wait-Key $A 'Bob') -and (Wait-Key $B 'Alice'))) { Report FAIL 'DH1080 did not produce a key on both sides'; return }
        Report PASS 'DH1080 key present on both sides'
        $m = New-Marker 'qalice'; [void](Send-Expect 'query alice -> bob' $A "/msg Bob hello $m" $B "TEXT Alice query .*$m")
        $m = New-Marker 'qbob'; [void](Send-Expect 'query bob -> alice' $B "/msg Alice hello $m" $A "TEXT Bob query .*$m")
    }

    # ---- 5
    Scenario 'S5 nick change keeps the query encrypted' {
        $from = @(Get-Events $A).Count
        [void](Invoke-Mc $B '/nick Bobby'); $B.Nick = 'Bobby'
        if (-not (Wait-Event $A $from 'NICK Bob Bobby')) { Report FAIL 'alice saw the nick change'; return }
        if (-not (Wait-Key $A 'Bobby')) { Report FAIL 'key followed Bob to the new nick on alice'; return }
        Report PASS 'key followed the nick change'
        $m = New-Marker 'nalice'; [void](Send-Expect 'alice -> Bobby' $A "/msg Bobby hello $m" $B "TEXT Alice query .*$m")
        $m = New-Marker 'nbob'; [void](Send-Expect 'Bobby -> alice' $B "/msg Alice hello $m" $A "TEXT Bobby query .*$m")
    }

    # ---- 6
    Scenario 'S6 wrong key shows garbage, never plaintext' {
        if (-not (Join-Chan '#wk')) { Report FAIL 'both clients joined #wk'; return }
        foreach ($i in $A, $B) { if (-not (Set-LegacyKey $i '#wk' 'cbc:sharedwkkey789')) { Report FAIL "$($i.Nick) stored the key"; return } }
        $m = New-Marker 'wkok'; [void](Send-Expect 'sanity: matching keys decrypt' $A "/msg #wk hello $m" $B "TEXT Alice #wk .*$m")
        if (-not (Set-LegacyKey $B '#wk' 'cbc:WRONGKEYWRONG')) { Report FAIL 'bob stored the wrong key'; return }
        $m = New-Marker 'wka'
        $from = @(Get-Events $B).Count
        [void](Invoke-Mc $A "/msg #wk hello $m")
        $hit = Wait-Event $B $from 'TEXT Alice #wk '
        if (-not $hit) { Report FAIL 'bob received the message at all' }
        elseif ($hit.Contains($m)) { Report FAIL "bob (wrong key) saw the plaintext: $hit" }
        else { Report PASS 'bob (wrong key) saw undecryptable text only' }
        $m = New-Marker 'wkb'
        $from = @(Get-Events $A).Count
        [void](Invoke-Mc $B "/msg #wk hello $m")
        $hit = Wait-Event $A $from 'TEXT Bobby #wk '
        if (-not $hit) { Report FAIL 'alice received the message at all' }
        elseif ($hit.Contains($m)) { Report FAIL "alice (wrong key on peer) saw the plaintext: $hit" }
        else { Report PASS 'alice (peer used a wrong key) saw undecryptable text only' }
    }

    # ---- 7
    Scenario 'S7 AEAD channel and query, actions, replay, tamper' {
        if (-not $aeadBoth) { Report SKIP 'a build lacks AEAD (no FiSH_GenAeadKey10 / FiSH_WriteAeadKey10 export)'; return }
        if (-not (Join-Chan '#aead')) { Report FAIL 'both clients joined #aead'; return }
        $key = Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_GenAeadKey10,' + "$Net #aead" + ')') -Eval
        if ($key -notmatch '^[0-9a-fA-F]{64}$') { Report FAIL "FiSH_GenAeadKey10 did not return 64 hex characters (got '$key')"; return }
        $wr = Invoke-Mc $B ('$dll(%FiSH_dll,FiSH_WriteAeadKey10,' + "$Net #aead $key" + ')') -Eval
        if ($wr -ne 'ok') { Report FAIL "FiSH_WriteAeadKey10 on bob returned '$wr'"; return }
        Report PASS 'AEAD channel key generated on alice and installed on bob'

        $w0 = @(Get-WireOut).Count
        $m = New-Marker 'aeadalice'
        [void](Send-Expect 'channel alice -> bob' $A "/msg #aead hello $m" $B "TEXT Alice #aead .*$m" -Also '\[AEAD\]')
        $m = New-Marker 'aeadbob'
        [void](Send-Expect 'channel bob -> alice' $B "/msg #aead hello $m" $A "TEXT Bobby #aead .*$m" -Also '\[AEAD\]')
        $w = Wire-Since $w0
        $frames = @($w | Where-Object { $_ -match 'PRIVMSG #aead :\+FISH-AEAD1 \S+$' })
        if ($frames.Count -ge 2) { Report PASS 'channel messages are "+FISH-AEAD1 ..." on the wire' } else { Report FAIL 'no "+FISH-AEAD1" frames on the wire' }

        # Query: alice talks to Bobby, bob to Alice, with a new shared key.
        $qkey = Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_GenAeadKey10,' + "$Net Bobby" + ')') -Eval
        $wr = Invoke-Mc $B ('$dll(%FiSH_dll,FiSH_WriteAeadKey10,' + "$Net Alice $qkey" + ')') -Eval
        if ($qkey -notmatch '^[0-9a-fA-F]{64}$' -or $wr -ne 'ok') { Report FAIL 'could not provision the AEAD query key'; return }
        $w0 = @(Get-WireOut).Count
        $m = New-Marker 'aeadqa'; [void](Send-Expect 'query alice -> Bobby' $A "/msg Bobby hello $m" $B "TEXT Alice query .*$m" -Also '\[AEAD\]')
        $m = New-Marker 'aeadqb'; [void](Send-Expect 'query Bobby -> alice' $B "/msg Alice hello $m" $A "TEXT Bobby query .*$m" -Also '\[AEAD\]')
        $w = Wire-Since $w0
        if (@($w | Where-Object { $_ -match 'PRIVMSG (Bobby|Alice) :\+FISH-AEAD1 ' }).Count -ge 2) { Report PASS 'query messages are "+FISH-AEAD1 ..." on the wire' }
        else { Report FAIL 'query messages were not AEAD frames on the wire' }

        # /me and /describe to an AEAD target travel as ordinary frames. Versions before 1.3 refuse them.
        if ($aliceSealsNotices) {
            $w0 = @(Get-WireOut).Count
            $mm = New-Marker 'aeadme'; [void](Send-Expect '/me to an AEAD channel' $A "/editbox -n #aead /me waves $mm" $B "\S+ Alice #aead .*waves $mm" -Also '\[AEAD\]')
            $md = New-Marker 'aeaddesc'; [void](Send-Expect '/describe to an AEAD channel' $A "/editbox -n #aead /describe #aead waves $md" $B "\S+ Alice #aead .*waves $md" -Also '\[AEAD\]')
            $w = @(Wire-Since $w0 | Where-Object { $_ -match ' PRIVMSG ' })
            if ($w.Count -eq 2 -and -not ($w | Where-Object { $_ -notmatch ' PRIVMSG #aead :\+FISH-AEAD1 \S+$' })) { Report PASS 'both actions look like messages on the wire' }
            else { Report FAIL "actions on the wire: $($w -join ' / ')" }
        } elseif ($aliceHasAead) {
            $mm = New-Marker 'aeadme'; $md = New-Marker 'aeaddesc'
            $w0 = @(Get-WireOut).Count
            [void](Invoke-Mc $A "/editbox -n #aead /me waves $mm")
            [void](Invoke-Mc $A "/editbox -n #aead /describe #aead waves $md")
            $canary = New-Marker 'aeadcanary'
            $from = @(Get-Events $B).Count
            [void](Send-Expect 'canary after refused actions arrives' $A "/msg #aead hello $canary" $B "TEXT Alice #aead .*$canary")
            $w = Wire-Since $w0
            if (@($w | Where-Object { $_.Contains($mm) -or $_.Contains($md) -or $_ -match 'ACTION' }).Count -eq 0) { Report PASS '/me and /describe to an AEAD target put nothing on the wire' }
            else { Report FAIL '/me or /describe to an AEAD target reached the wire' }
            $ev = @(Get-Events $B | Select-Object -Skip $from)
            if (@($ev | Where-Object { $_.Contains($mm) -or $_.Contains($md) }).Count -eq 0) { Report PASS 'peer saw neither refused action' }
            else { Report FAIL 'peer saw a refused action' }
        } else { Report SKIP 'alice build has no FiSH_HasAeadKey10: /me refusal not checked' }

        # Without a legacy key, a topic is sealed since 1.3 and refused before. S33 covers the rest.
        $mt = New-Marker 'aeadtopic'
        $w0 = @(Get-WireOut).Count
        [void](Invoke-Mc $A "/topic #aead secret $mt")
        $canary = New-Marker 'aeadcanary3'
        [void](Send-Expect 'canary after the topic arrives' $A "/msg #aead hello $canary" $B "TEXT Alice #aead .*$canary")
        $w = @(Wire-Since $w0 | Where-Object { $_ -match 'TOPIC #aead' })
        if ($aliceSealsTopics) {
            if ($w.Count -eq 1 -and $w[0] -match ' TOPIC #aead :\+FISH-AEAD1T \S+$') { Report PASS 'TOPIC to an AEAD channel is encrypted' } else { Report FAIL "topic on the wire: $($w -join ' / ')" }
        }
        elseif ($w.Count -eq 0) { Report PASS 'TOPIC to an AEAD channel without a legacy key put nothing on the wire' }
        else { Report FAIL 'TOPIC to an AEAD channel without a legacy key reached the wire' }

        # Replay and tamper: a third client injects a captured frame and an altered copy.
        $captured = ($frames | Select-Object -First 1)
        $frame = [regex]::Match($captured, '\+FISH-AEAD1 \S+$').Value
        $fromA = @(Get-Events $A).Count; $fromB = @(Get-Events $B).Count
        $mal = Start-Process -FilePath $py -ArgumentList @("`"$(Join-Path $PSScriptRoot 'mallory.py')`"", $Port, '#aead', "`"$frame`"") -WindowStyle Hidden -PassThru
        if (-not $mal.WaitForExit(20000)) { try { $mal.Kill() } catch {}; Report FAIL 'mallory.py timed out'; return }
        if ($mal.ExitCode -ne 0) { Report FAIL "mallory.py failed (exit $($mal.ExitCode)); frame was [$frame]"; return }
        $canary = New-Marker 'aeadcanary2'
        [void](Send-Expect 'canary after injected frames arrives' $A "/msg #aead hello $canary" $B "TEXT Alice #aead .*$canary")
        Start-Sleep -Milliseconds 500
        foreach ($side in @(@($B, $fromB), @($A, $fromA))) {
            $inst = $side[0]
            $mev = @(Get-Events $inst | Select-Object -Skip $side[1] | Where-Object { $_ -match ' TEXT Mallory #aead ' })
            $accepted = @($mev | Where-Object { $_ -match '\[AEAD\]' })
            if ($accepted.Count -eq 0) { Report PASS "$($inst.Name) rejected the replayed and the tampered frame ($($mev.Count) shown as unauthenticated text)" }
            else { Report FAIL "$($inst.Name) accepted an injected frame: $($accepted -join ' | ')" }
        }
    }

    # ---- 8
    Scenario 'S8 AEAD key follows a nick change' {
        if (-not $aeadBoth) { Report SKIP 'a build lacks AEAD'; return }
        if (-not $aliceCopyAead) { Report SKIP 'alice build has no FiSH_CopyAeadKey10 (nick tracking for AEAD keys)'; return }
        $from = @(Get-Events $A).Count
        [void](Invoke-Mc $B '/nick Bobbo'); $B.Nick = 'Bobbo'
        if (-not (Wait-Event $A $from 'NICK Bobby Bobbo')) { Report FAIL 'alice saw the nick change'; return }
        $ok = Wait-Until { (Invoke-Mc $A '$dll(%FiSH_dll,FiSH_HasAeadKey10,Bobbo)' -Eval) -eq '1' } 10
        if ($ok) { Report PASS 'alice now has an AEAD key for the new nick' } else { Report FAIL 'alice has no AEAD key for the new nick'; return }
        $w0 = @(Get-WireOut).Count
        $m = New-Marker 'nkalice'; [void](Send-Expect 'alice -> Bobbo' $A "/msg Bobbo hello $m" $B "TEXT Alice query .*$m" -Also '\[AEAD\]')
        $m = New-Marker 'nkbob'; [void](Send-Expect 'Bobbo -> alice' $B "/msg Alice hello $m" $A "TEXT Bobbo query .*$m" -Also '\[AEAD\]')
        $w = Wire-Since $w0
        if (@($w | Where-Object { $_ -match 'PRIVMSG (Bobbo|Alice) :\+FISH-AEAD1 ' }).Count -ge 2) { Report PASS 'both directions are "+FISH-AEAD1 ..." on the wire after the nick change' }
        else { Report FAIL 'messages after the nick change were not AEAD frames' }
    }
    # ---- 9
    Scenario 'S9 diagnostics' {
        # An error such as "/dll: invalid parameters" halts fishdebug before its last line.
        [void](Invoke-Mc $A '/fishdebug')
        $ok = Wait-Until { [int](Invoke-Mc $A '$fline(Status Window,*ReefCrypt Test result passed*,0)' -Eval) -ge 1 } 10
        if ($ok) { Report PASS "fishdebug ran to the end (mIRC folder: $($A.Dir))" }
        else { Report FAIL 'fishdebug stopped before its self-test result' }
    }
    # ---------------------------------------------------------- AEAD key exchange (1.2)
    # ---- 10
    Scenario 'S10 AEAD key exchange, query' {
        if (-not $kxBoth) { Report SKIP 'a build lacks the AEAD key exchange'; return }
        if (-not (Clear-QueryKeys)) { Report FAIL 'could not remove the existing query keys'; return }
        $w0 = @(Get-WireOut).Count
        $codes = Invoke-Exchange
        if (-not $codes) { return }
        if ($codes[0] -eq $codes[1]) { Report PASS 'both sides show the same 12-digit code' } else { Report FAIL "codes differ: $codes" }
        $kx = @(Wire-Since $w0 | Where-Object { $_ -match ' NOTICE ' } | ForEach-Object { if ($_ -match ' NOTICE \S+ :(\S+) [A-Za-z0-9_-]+$') { $Matches[1] } else { $_ } })
        if (($kx -join ' ') -eq 'DHAEAD1_INIT DHAEAD1_REPLY DHAEAD1_REVEAL DHAEAD1_CONFIRM') { Report PASS 'the exchange is exactly four public notices' }
        else { Report FAIL "unexpected notices: $($kx -join ' ')" }
        Test-AeadQuery
        if ((Get-Code $A $B.Nick) -eq "$($codes[0]) unverified") { Report PASS 'a new key starts unverified' } else { Report FAIL 'the new key is not unverified' }
        [void](Invoke-Mc $A "/FiSH.aeadverify $($B.Nick) confirm")
        if (Wait-Until { (Get-Code $A $B.Nick) -eq "$($codes[0]) verified" } 5) { Report PASS 'aeadverify confirm marks the key verified' } else { Report FAIL 'the key was not marked verified' }
    }

    # ---- 11
    Scenario 'S11 existing AEAD key needs consent' {
        if (-not $kxBoth) { Report SKIP 'a build lacks the AEAD key exchange'; return }
        $old = (Get-Code $B 'Alice') -split ' ' | Select-Object -First 1
        $fromB = @(Get-Events $B).Count
        [void](Invoke-Mc $A "/FiSH.aeadkeyx $($B.Nick)")   # the harness answers Yes to the replace dialog
        if (-not (Wait-Event $B $fromB 'AEADKX ask Alice aead')) { Report FAIL 'bob was not asked'; return }
        Start-Sleep -Seconds 1
        if ((Get-Code $B 'Alice') -like "$old *") { Report PASS 'the existing key is kept until bob accepts' } else { Report FAIL 'the key changed without consent' }
        $fromA = @(Get-Events $A).Count
        [void](Invoke-Mc $B '/FiSH.aeadaccept Alice')
        if (-not (Wait-Event $A $fromA "AEADKX installed $($B.Nick)")) { Report FAIL 'no key after aeadaccept'; return }
        $codeA = Get-Code $A $B.Nick; $codeB = Get-Code $B 'Alice'
        if ($codeA -eq $codeB -and $codeA -match '^\d{12} unverified$' -and $codeA -notlike "$old *") { Report PASS 'both sides have the new key and the verified mark is gone' }
        else { Report FAIL "unexpected state: alice '$codeA', bob '$codeB', old $old" }
        Test-AeadQuery
    }

    # ---- 12
    Scenario 'S12 AEAD key exchange over a legacy key' {
        if (-not $kxBoth) { Report SKIP 'a build lacks the AEAD key exchange'; return }
        if (-not (Clear-QueryKeys)) { Report FAIL 'could not remove the existing query keys'; return }
        if (-not ((Set-LegacyKey $A $B.Nick 'cbc:legacyquerykey') -and (Set-LegacyKey $B 'Alice' 'cbc:legacyquerykey'))) { Report FAIL 'could not set the legacy keys'; return }
        $w0 = @(Get-WireOut).Count
        $fromA = @(Get-Events $A).Count; $fromB = @(Get-Events $B).Count
        [void](Invoke-Mc $A "/FiSH.aeadkeyx $($B.Nick)")
        if (-not (Wait-Event $B $fromB 'AEADKX ask Alice legacy')) { Report FAIL 'bob was not asked'; return }
        Report PASS 'bob is asked because a legacy key exists'
        [void](Invoke-Mc $B '/FiSH.aeadaccept Alice')
        if (-not (Wait-Event $A $fromA "AEADKX installed $($B.Nick)")) { Report FAIL 'no key after aeadaccept'; return }
        if (@(Wire-Since $w0 | Where-Object { $_ -match ' NOTICE \S+ :\+OK' }).Count -eq 0) { Report PASS 'the exchange was not Blowfish-encrypted (encrypt_notice=1)' }
        else { Report FAIL 'an exchange notice was Blowfish-encrypted' }
        Test-AeadQuery
        $w0 = @(Get-WireOut).Count
        $m = New-Marker 'kxnotice'; [void](Send-Expect 'NOTICE still uses the legacy key' $A "/notice $($B.Nick) hello $m" $B "NOTICE Alice .*$m" -Also $(if ($bobSealsNotices) { '\[UNAUTHENTICATED\]' }))
        if (@(Wire-Since $w0 | Where-Object { $_ -match ' NOTICE \S+ :\+OK \*' }).Count -ge 1) { Report PASS 'NOTICE is +OK * on the wire' } else { Report FAIL 'NOTICE was not CBC-encrypted' }
    }

    # ---- 13
    Scenario 'S13 stripped exchange messages' {
        if (-not $kxBoth) { Report SKIP 'a build lacks the AEAD key exchange'; return }
        if (-not (Clear-QueryKeys)) { Report FAIL 'could not remove the existing query keys'; return }
        $w0 = @(Get-WireOut).Count
        Set-Filter 'drop DHAEAD1_REPLY'
        $fromA = @(Get-Events $A).Count
        [void](Invoke-Mc $A "/FiSH.aeadkeyx $($B.Nick)")
        if (Wait-Event $A $fromA "AEADKX timeout $($B.Nick) wait_reply" 45) { Report PASS 'a lost REPLY ends in a visible timeout' } else { Report FAIL 'no timeout was reported' }
        if ((Get-Code $A $B.Nick) -eq 'none' -and (Get-Code $B 'Alice') -eq 'none') { Report PASS 'no key was installed on either side' } else { Report FAIL 'a key was installed' }
        if (@(Wire-Since $w0 | Where-Object { $_ -match 'DH1080_' }).Count -eq 0) { Report PASS 'there is no fallback to DH1080' } else { Report FAIL 'DH1080 was started' }

        Set-Filter 'drop DHAEAD1_CONFIRM'
        $fromA = @(Get-Events $A).Count; $fromB = @(Get-Events $B).Count
        [void](Invoke-Mc $A "/FiSH.aeadkeyx $($B.Nick)")
        $t = Wait-Event $A $fromA "AEADKX timeout $($B.Nick) wait_confirm" 45
        $r = Wait-Event $B $fromB 'AEADKX peer_abort_installed Alice timeout'
        if ($t -and $r) { Report PASS 'a lost CONFIRM is reported on both sides' } else { Report FAIL "lost CONFIRM: alice '$t', bob '$r'" }
        if ((Get-Code $A $B.Nick) -eq 'none') { Report PASS 'alice installed nothing without CONFIRM' } else { Report FAIL 'alice installed an unconfirmed key' }
        Set-Filter
    }

    # ---- 14
    Scenario 'S14 tampered exchange' {
        if (-not $kxBoth) { Report SKIP 'a build lacks the AEAD key exchange'; return }
        if (-not (Clear-QueryKeys)) { Report FAIL 'could not remove the existing query keys'; return }
        Set-Filter 'tamper DHAEAD1_REVEAL'
        $fromA = @(Get-Events $A).Count; $fromB = @(Get-Events $B).Count
        [void](Invoke-Mc $A "/FiSH.aeadkeyx $($B.Nick)")
        $f = Wait-Event $B $fromB 'AEADKX failed Alice confirmation_failed'
        $p = Wait-Event $A $fromA "AEADKX peer_abort $($B.Nick) confirmation_failed"
        if ($f -and $p) { Report PASS 'both sides report the failed confirmation' } else { Report FAIL "tampering: bob '$f', alice '$p'" }
        if ((Get-Code $A $B.Nick) -eq 'none' -and (Get-Code $B 'Alice') -eq 'none') { Report PASS 'no key was installed on either side' } else { Report FAIL 'a key was installed' }
        Set-Filter
    }

    # ---- 15
    Scenario 'S15 simultaneous start, nick change' {
        if (-not $kxBoth) { Report SKIP 'a build lacks the AEAD key exchange'; return }
        if (-not (Clear-QueryKeys)) { Report FAIL 'could not remove the existing query keys'; return }
        Set-Filter 'delay DHAEAD1_INIT'
        $w0 = @(Get-WireOut).Count
        $fromA = @(Get-Events $A).Count; $fromB = @(Get-Events $B).Count
        [void](Invoke-Mc $A "/FiSH.aeadkeyx $($B.Nick)")
        [void](Invoke-Mc $B '/FiSH.aeadkeyx Alice')
        $hitA = Wait-Event $A $fromA "AEADKX installed $($B.Nick)" 20
        $hitB = Wait-Event $B $fromB 'AEADKX installed Alice' 20
        $inits = @(Wire-Since $w0 | Where-Object { $_ -match 'DHAEAD1_INIT' }).Count
        if ($hitA -and $hitB -and $inits -eq 2 -and (Get-Code $A $B.Nick) -eq (Get-Code $B 'Alice')) { Report PASS 'two crossing starts give one shared key' }
        else { Report FAIL "simultaneous start: alice '$hitA', bob '$hitB', $inits INIT" }
        Test-AeadQuery

        # A running exchange is cancelled when the peer changes nick.
        if (-not (Clear-QueryKeys)) { Report FAIL 'could not remove the existing query keys'; return }
        Set-Filter 'drop DHAEAD1_REPLY'
        $fromA = @(Get-Events $A).Count
        $old = $B.Nick
        [void](Invoke-Mc $A "/FiSH.aeadkeyx $old")
        [void](Invoke-Mc $B '/nick Robin'); $B.Nick = 'Robin'
        if (Wait-Event $A $fromA "AEADKX cancel $old nick") { Report PASS 'a nick change cancels the exchange' } else { Report FAIL 'the exchange survived a nick change' }
        Set-Filter
    }

    # ---- 16
    Scenario 'S16 peer without the key exchange' {
        if (-not $aliceHasKx -or $kxBoth) { Report SKIP 'needs a -PeerBuild without the AEAD key exchange'; return }
        if (-not (Clear-QueryKeys)) { Report FAIL 'could not remove the existing query keys'; return }
        $w0 = @(Get-WireOut).Count
        $fromA = @(Get-Events $A).Count; $fromB = @(Get-Events $B).Count
        [void](Invoke-Mc $A "/FiSH.aeadkeyx $($B.Nick)")
        if (Wait-Event $B $fromB 'NOTICE Alice DHAEAD1_INIT ') { Report PASS 'the old client shows an ordinary notice' } else { Report FAIL 'the old client did not show the notice' }
        if (Wait-Event $A $fromA "AEADKX timeout $($B.Nick) wait_reply" 45) { Report PASS 'alice reports the timeout' } else { Report FAIL 'no timeout was reported' }
        if (@(Wire-Since $w0 | Where-Object { $_ -match " >> $($B.Nick): NOTICE" }).Count -eq 0) { Report PASS 'the old client answered nothing' } else { Report FAIL 'the old client answered' }
        [void](Invoke-Mc $A "/keyx $($B.Nick)")
        if ((Wait-Key $A $B.Nick) -and (Wait-Key $B 'Alice')) { Report PASS 'DH1080 with the old client still works' } else { Report FAIL 'DH1080 failed after the attempt'; return }
        $m = New-Marker 'oldalice'; [void](Send-Expect 'query alice -> old client' $A "/msg $($B.Nick) hello $m" $B "TEXT Alice query .*$m")
        $m = New-Marker 'oldbob'; [void](Send-Expect 'query old client -> alice' $B "/msg Alice hello $m" $A "TEXT $($B.Nick) query .*$m")
    }

    # ---- 17
    Scenario 'S17 long AEAD messages' {
        if (-not $aeadBoth) { Report SKIP 'a build lacks AEAD'; return }
        if (-not (Test-Export $Build 'message is too long, nothing was sent.')) { Report SKIP 'alice build does not split long messages'; return }
        if (-not (Clear-QueryKeys)) { Report FAIL 'could not remove the existing query keys'; return }
        $key = Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_GenAeadKey10,' + "$Net $($B.Nick)" + ')') -Eval
        if ((Invoke-Mc $B ('$dll(%FiSH_dll,FiSH_WriteAeadKey10,' + "$Net Alice $key" + ')') -Eval) -ne 'ok') { Report FAIL 'could not provision the AEAD query key'; return }
        # 125 words cover both limits: the AEAD line budget (about 220 bytes) and mIRC's own cut (about 380).
        foreach ($words in 45, 70, 90, 125) {
            $m = New-Marker 'long'; $e = New-Marker 'end'
            $text = "$m $((1..$words | ForEach-Object { 'w{0:D3}' -f $_ }) -join ' ') $e"
            $from = @(Get-Events $B).Count; $w0 = @(Get-WireOut).Count
            [void](Invoke-Mc $A "/msg $($B.Nick) $text")
            [void](Wait-Event $B $from "TEXT Alice query .*$e")
            $got = @(Get-Events $B | Select-Object -Skip $from | Where-Object { $_ -match ' TEXT Alice query ' })
            $joined = (($got | ForEach-Object { $_ -replace '^\S+ TEXT Alice query \[AEAD\] ', '' }) -join '') -replace ' ', ''
            $lines = @(Wire-Since $w0 | Where-Object { $_ -match ' PRIVMSG ' })
            # The logged line has "HH:mm:ss >> Alice: " in front; a relay adds up to 128 bytes.
            $tooLong = @($lines | Where-Object { ($_ -replace '^\S+ >> \S+: ', '').Length + 2 + 128 -gt 512 })
            if ($joined -eq ($text -replace ' ', '') -and $got.Count -ge 2 -and -not $tooLong) { Report PASS "$($text.Length) characters arrive complete and in order, in $($got.Count) messages" }
            else { Report FAIL "$($text.Length) characters: $($got.Count) messages, $($tooLong.Count) lines too long, received '$joined'" }
        }
        $e = New-Marker 'euro'; $from = @(Get-Events $B).Count
        [void](Invoke-Mc $A ('//msg ' + $B.Nick + ' $str($chr(8364),100) ' + $e))
        [void](Wait-Event $B $from "TEXT Alice query .*$e")
        $euro = [Text.Encoding]::Latin1.GetString([Text.Encoding]::UTF8.GetBytes([string][char]0x20AC))
        $got = (Get-Events $B | Select-Object -Skip $from) -join ''
        $n = [regex]::Matches($got, [regex]::Escape($euro)).Count
        if ($n -eq 100) { Report PASS 'no UTF-8 character is cut' } else { Report FAIL "$n of 100 euro signs arrived" }
    }

    # ---- 18
    Scenario 'S18 update check' {
        if (-not (Test-Export $Build 'FiSH_GetReleaseVersion')) { Report SKIP 'alice build has no update check'; return }
        $v = Invoke-Mc $A '$dll(%FiSH_dll,FiSH_GetReleaseVersion,$null)' -Eval
        if ($v -match '^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$') { Report PASS "the DLL reports version $v" } else { Report FAIL "the DLL reports version '$v'" }
        $json = { param($Tag) '{"url":"x","html_url":"https://example.invalid/","tag_name":"' + $Tag + '","name":"ReefCrypt","body":"' + ('x' * 3000) + '"}' }
        $page = 'https://github.com/samhan-io/ReefCrypt/releases/latest'
        $cases = @(
            @('a newer version', '1.2.0', (& $json 'v1.3.0'), "ReefCrypt 1.3.0 is available, you have 1.2.0. Download: $page"),
            @('1.10.0 is newer than 1.9.9', '1.9.9', (& $json 'v1.10.0'), "ReefCrypt 1.10.0 is available, you have 1.9.9. Download: $page"),
            @('the same version', '1.3.0', (& $json 'v1.3.0'), 'ReefCrypt 1.3.0 is up to date.'),
            @('a pre-release of the latest version', '1.3.0-rc2', (& $json 'v1.3.0'), "ReefCrypt 1.3.0 is available, you have 1.3.0-rc2. Download: $page"),
            @('a pre-release after the latest version', '1.4.0-rc1', (& $json 'v1.3.0'), 'You have ReefCrypt 1.4.0-rc1. The latest stable release is 1.3.0.'),
            @('a development build', '0.0.0-dev', (& $json 'v1.3.0'), "This is a development build of ReefCrypt. The latest release is 1.3.0: $page"),
            @('spaces in the JSON', '1.2.0', '{ "tag_name": "v1.3.0" }', "ReefCrypt 1.3.0 is available, you have 1.2.0. Download: $page"),
            @('a tag that is not a version', '1.2.0', (& $json 'v1.3.0 $me /quit'), "ReefCrypt could not look for a new version. Check it yourself: $page"),
            @('an answer without a version', '1.2.0', '{"message":"rate limit"}', "ReefCrypt could not look for a new version. Check it yourself: $page"),
            @('an HTTP error', '1.2.0', $null, "ReefCrypt could not look for a new version. Check it yourself: $page")
        )
        foreach ($c in $cases) {
            $file = Join-Path $WebDir 'latest.json'
            if ($null -eq $c[2]) { Remove-Item -LiteralPath $file } else { [IO.File]::WriteAllText($file, $c[2]) }
            [void](Invoke-Mc $A "/set %e2e.version $($c[1])")
            [void](Invoke-Mc $A '/FiSH.checkupdate')
            $script:last = ''
            [void](Wait-Until { $script:last = Invoke-Mc $A '$strip($line($active,$line($active,0)))' -Eval; $script:last -and $script:last -notmatch 'is looking for' } 10)
            if ($script:last.EndsWith($c[3])) { Report PASS $c[0] } else { Report FAIL "$($c[0]): '$($script:last)'" }
        }
    }
    # ---- 19
    Scenario 'S19 key list and menu mode' {
        if (-not (Test-Export $Build 'FiSH_ListKeys10')) { Report SKIP 'alice build has no FiSH_ListKeys10 (key list and simple menu)'; return }
        $peer = $B.Nick
        if (-not (Clear-QueryKeys)) { Report FAIL 'could not clear the query keys'; return }
        foreach ($c in @(@('#lkecb', 'listsecretecb'), @('#lkcbc', 'cbc:listsecretcbc'))) {
            if (-not (Set-LegacyKey $A $c[0] $c[1])) { Report FAIL "stored the key for $($c[0])"; return }
        }
        [void](Invoke-Mc $A '/FiSH.usechankey #lkalias #lkcbc')
        $hex = '5a' * 32
        foreach ($t in 'lk[1]', $peer) {
            [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_WriteAeadKey10,' + "$Net $t $hex" + ')') -Eval)
        }
        $code = (-split (Get-Code $A 'lk[1]'))[0]
        [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_AeadVerifyMark,' + "$Net lk[1] $code" + ')') -Eval)
        $ini = Join-Path $A.Dir 'blow.ini'
        $bulk = -join (1..200 | ForEach-Object { "`r`n[$($Net):bulk$_]`r`nkey=listsecretbulk`r`n" })
        [IO.File]::AppendAllText($ini, $bulk, [Text.Encoding]::ASCII)
        $before = (Get-FileHash -LiteralPath $ini).Hash

        [void](Invoke-Mc $A '/FiSH.listkeys')
        $dump = Join-Path $Work 'keylist.txt'
        if (-not (Wait-Until { [int](Invoke-Mc $A '$line(@FiSH-Keys,0)' -Eval) -gt 200 } 60)) { Report FAIL 'the key list did not open with every entry'; return }
        [void](Invoke-Mc $A "/savebuf @FiSH-Keys $dump")
        $lines = @(Read-Lines $dump)
        foreach ($want in "$Net | #lkecb | ECB", "$Net | #lkcbc | CBC", "$Net | #lkalias | CBC", "$Net | lk[1] | AEAD (verified)",
            "$Net | $peer | AEAD (not verified)", "$Net | bulk200 | ECB") {
            if ($lines -ccontains $want) { Report PASS "listed: $want" } else { Report FAIL "not listed: $want" }
        }
        $shown = [int](Invoke-Mc $A '$dll(%FiSH_dll,FiSH_ListKeys10,count)' -Eval)
        if ($lines.Count -eq $shown + 1) { Report PASS "one line for each of $shown contacts" } else { Report FAIL "$($lines.Count - 1) lines for $shown contacts" }
        $text = $lines -join "`n"
        if ($text -notmatch 'listsecret|\+OK|5a5a5a5a') { Report PASS 'no key material in the list' } else { Report FAIL 'the list shows key material' }
        if ((Get-FileHash -LiteralPath $ini).Hash -eq $before) { Report PASS 'listing did not modify blow.ini' } else { Report FAIL 'listing modified blow.ini' }
        [void](Invoke-Mc $A '/window -c @FiSH-Keys')

        # The menu of a query window, as mIRC builds it.
        [void](Invoke-Mc $A "/query $peer")
        [void](Invoke-Mc $A "/window -a $peer")
        # mIRC opens the menu for a nick in the text when the click is on one, here on the own nick.
        # The probe reports what mIRC says while it builds the menu, and when its entry is chosen.
        $probe = Join-Path $A.Dir 'menuprobe.mrc'
        $say = '$+(1=,$1,;active=,$active,;context=,$menucontext,;menu=,$menu)'
        [IO.File]::WriteAllText($probe, "menu query {`r`n  ~Probe " + $say + ':set %e2e.menu ' + $say + "`r`n}`r`n")
        [void](Invoke-Mc $A "/load -rs $probe")
        1..60 | ForEach-Object { [void](Invoke-Mc $A "/echo $peer Alice Alice Alice Alice Alice Alice") }
        $context = 'hotlink'
        $contact = 'Start AEAD key exchange', 'Verify AEAD key', 'Show the key', 'Remove the key'
        foreach ($mode in 'default', 'On', 'Off') {
            if ($mode -ne 'default') { [void](Invoke-Mc $A "/set %simple_menu $mode") }
            # The last time, the click is not on a nick.
            if ($mode -eq 'Off') { [void](Invoke-Mc $A "/clear $peer"); $context = '(?!hotlink)' }
            $all = [E2EWin]::PopupMenu([uint32]$A.Pid, '~')
            if ($null -eq $all) { Report SKIP "menu ($mode): the mIRC window could not be right-clicked (needs an unlocked desktop)"; continue }
            $probed = "$($all -like '~Probe*')"; $chosen = Invoke-Mc $A '%e2e.menu' -Eval
            if ($probed -match ";context=$context" -and $probed -ceq "~Probe $chosen") { Report PASS "the click opened the intended menu: $chosen" }
            else { Report FAIL "the click opened another menu: '$probed', chosen '$chosen'" }
            $menu = @($all | Where-Object { $_ -like 'ReefCrypt*' } | ForEach-Object { $_ -replace '^ReefCrypt( > )?', '' } | Where-Object { $_ })
            if ($mode -eq 'On') {
                $want = @('Start AEAD key exchange', 'Start key exchange with an older client', 'Verify AEAD key', 'Mark AEAD key as verified', 'Show the key', 'Remove the key',
                    'Remove AEAD key', 'List keys')
                if ($aliceShares) { $want = $want[0..3] + 'Share the AEAD key of a channel' + $want[4..7] }
                if (Test-Export $Build 'FiSH_Master_Dialog') { $want += 'Master password', 'Master password > Set a master password' }
                $want += @('Preferences', 'Preferences > Simple menu [On]', 'Check for a new version')
                $rest = @($menu | Where-Object { $_ -notlike 'About ReefCrypt*' })
                if (($rest -join '; ') -ceq ($want -join '; ') -and $menu[-1] -like 'About ReefCrypt*') { Report PASS 'the simple menu has the common entries only' }
                else { Report FAIL "simple menu: $($menu -join '; ')" }
            } else {
                $want = $contact + 'Set key (UTF-8)', 'List keys', 'Preferences > Simple menu [Off]', 'Preferences > Decrypt incoming [On]',
                    'AEAD > Remove AEAD key', 'Show diagnostics', 'Check for a new version'
                $missing = @($want | Where-Object { $w = $_; -not ($menu | Where-Object { $_ -ceq $w -or $_ -ceq "AEAD > $w" }) })
                if (-not $missing) { Report PASS "the full menu is shown ($mode)" }
                else { Report FAIL "full menu ($mode) lacks $($missing -join ', '): $($menu -join '; ')" }
            }
        }
        [void](Invoke-Mc $A '/unset %simple_menu')
        [void](Invoke-Mc $A '/unload -rs menuprobe.mrc')
        [void](Invoke-Mc $A '/unset %e2e.menu')
        [void](Clear-QueryKeys)
    }
    # ---- 20
    # The option name is a wide string in the DLL.
    $splitsLegacy = Test-Export $Build (-join ('split_long_messages'.ToCharArray() | ForEach-Object { "$_`0" }))
    Scenario 'S20 NOTICE to several targets' {
        if (-not $splitsLegacy) { Report SKIP 'alice build does not split NOTICE targets'; return }
        foreach ($c in '#ntc1', '#ntc2') { if (-not (Join-Chan $c)) { Report FAIL "both clients joined $c"; return } }
        foreach ($i in $A, $B) { if (-not (Set-LegacyKey $i '#ntc1' 'ntckey1') -or -not (Set-LegacyKey $i '#ntc2' 'cbc:ntckey2')) { Report FAIL "$($i.Nick) stored the keys"; return } }
        $m = New-Marker 'ntcmany'; $from = @(Get-Events $B).Count; $w0 = @(Get-WireOut).Count
        [void](Invoke-Mc $A "/notice #ntc1,#ntc2 hello $m")
        [void](Wait-Until { @(Get-Events $B | Select-Object -Skip $from | Where-Object { $_ -match "NOTICE Alice .*$m" }).Count -ge 2 })
        $n = @(Get-Events $B | Select-Object -Skip $from | Where-Object { $_ -match "NOTICE Alice .*$m" }).Count
        $w = @(Wire-Since $w0 | Where-Object { $_ -match ' NOTICE ' })
        if ($n -eq 2 -and $w.Count -eq 2 -and $w[0] -match ' NOTICE #ntc1 :\+OK [^*]' -and $w[1] -match ' NOTICE #ntc2 :\+OK \*') { Report PASS 'each channel gets the notice with its own key and mode' }
        else { Report FAIL "$n notices arrived, on the wire: $($w -join ' / ')" }
    }

    # ---- 21
    Scenario 'S21 long ECB and CBC messages' {
        if (-not $splitsLegacy) { Report SKIP 'alice build does not split long ECB and CBC messages'; return }
        foreach ($mode in 'ECB', 'CBC') {
            $chan = "#long$($mode.ToLower())"; $key = if ($mode -eq 'CBC') { 'cbc:longkey' } else { 'longkey' }
            if (-not (Join-Chan $chan)) { Report FAIL "both clients joined $chan"; return }
            foreach ($i in $A, $B) { if (-not (Set-LegacyKey $i $chan $key)) { Report FAIL "$($i.Nick) stored the $mode key"; return } }
            foreach ($case in @('msg', 'TEXT', 30), @('msg', 'TEXT', 60), @('msg', 'TEXT', 125), @('describe', 'ACTION', 60)) {
                $m = New-Marker 'long'; $e = New-Marker 'end'
                $text = "$m $((1..$case[2] | ForEach-Object { 'w{0:D3}' -f $_ }) -join ' ') $e"
                $from = @(Get-Events $B).Count; $w0 = @(Get-WireOut).Count
                [void](Invoke-Mc $A "/$($case[0]) $chan $text")
                [void](Wait-Event $B $from "$($case[1]) Alice $chan .*$e")
                $got = @(Get-Events $B | Select-Object -Skip $from | Where-Object { $_ -match " $($case[1]) Alice $chan " })
                $joined = ($got | ForEach-Object { Get-PlainText ($_ -replace "^\S+ $($case[1]) Alice $chan ", '') }) -join ''
                $lines = @(Wire-Since $w0 | Where-Object { $_ -match ' PRIVMSG ' })
                $tooLong = @($lines | Where-Object { ($_ -replace '^\S+ >> \S+: ', '').Length + 2 + 128 -gt 512 })
                $countOk = if ($case[2] -eq 30) { $got.Count -eq 1 } else { $got.Count -ge 2 }
                if ($joined -eq ($text -replace ' ', '') -and $countOk -and -not $tooLong) { Report PASS "$mode $($case[1]), $($text.Length) characters arrive complete and in order, in $($got.Count) message(s)" }
                else { Report FAIL "$mode $($case[1]), $($text.Length) characters: $($got.Count) messages, $($tooLong.Count) lines too long, received '$joined'" }
            }
            $e = New-Marker 'euro'; $from = @(Get-Events $B).Count
            [void](Invoke-Mc $A ('//msg ' + $chan + ' $str($chr(8364),100) ' + $e))
            [void](Wait-Event $B $from "TEXT Alice $chan .*$e")
            $euro = [Text.Encoding]::Latin1.GetString([Text.Encoding]::UTF8.GetBytes([string][char]0x20AC))
            $n = [regex]::Matches(((Get-Events $B | Select-Object -Skip $from) -join ''), [regex]::Escape($euro)).Count
            if ($n -eq 100) { Report PASS "$mode, no UTF-8 character is cut" } else { Report FAIL "$mode, $n of 100 euro signs arrived" }
        }
        [void](Invoke-Mc $A '//.dll %FiSH_dll INI_SetBool split_long_messages 0')
        $m = New-Marker 'whole'; $w0 = @(Get-WireOut).Count
        [void](Invoke-Mc $A "/msg #longecb $m $((1..60 | ForEach-Object { 'w{0:D3}' -f $_ }) -join ' ')")
        [void](Wait-Until { @(Wire-Since $w0 | Where-Object { $_ -match ' PRIVMSG ' }).Count -ge 1 })
        Start-Sleep -Milliseconds 500
        $n = @(Wire-Since $w0 | Where-Object { $_ -match ' PRIVMSG #longecb :\+OK ' }).Count
        if ($n -eq 1) { Report PASS 'split_long_messages=0 sends one line' } else { Report FAIL "split_long_messages=0 sent $n lines" }
        [void](Invoke-Mc $A '//.dll %FiSH_dll INI_SetBool split_long_messages 1')
    }

    # ---- 22
    Scenario 'S22 Mircryption CBC key exchange' {
        if (-not [IO.File]::ReadAllText((Join-Path $Build 'fish_10.mrc')).Contains('DH1080_INIT_cbc')) { Report SKIP 'alice build does not answer DH1080_INIT_cbc'; return }
        if (-not (Clear-QueryKeys)) { Report FAIL 'could not remove the existing query keys'; return }
        # Bob's script does not know these notices, so the test plays Mircryption with Bob's DLL.
        $pair = (Invoke-Mc $B '$dll(%FiSH_dll,DH1080_gen,$null)' -Eval) -split ' '
        $from = @(Get-Events $B).Count
        [void](Invoke-Mc $B "/.notice Alice DH1080_INIT_cbc $($pair[1])")
        $answer = Wait-Event $B $from 'NOTICE Alice DH1080_FINISH_cbc [A-Za-z0-9+/]{180,181}$'
        if (-not $answer) { Report FAIL 'alice did not answer with DH1080_FINISH_cbc and a public key'; return }
        Report PASS 'alice answers with DH1080_FINISH_cbc'
        $secret = Invoke-Mc $B ('$dll(%FiSH_dll,DH1080_comp,' + "$($pair[0]) $(($answer -split ' ')[-1])" + ')') -Eval
        if ((Get-KeyValue $A $B.Nick) -ceq "cbc:$secret") { Report PASS 'both sides have the same CBC key' } else { Report FAIL 'the keys differ' }
        [void](Set-LegacyKey $B 'Alice' "cbc:$secret")
        $w0 = @(Get-WireOut).Count
        $m = New-Marker 'mcalice'; [void](Send-Expect 'query alice -> bob' $A "/msg $($B.Nick) hello $m" $B "TEXT Alice query .*$m")
        $m = New-Marker 'mcbob'; [void](Send-Expect 'query bob -> alice' $B "/msg Alice hello $m" $A "TEXT $($B.Nick) query .*$m")
        if (@(Wire-Since $w0 | Where-Object { $_ -match ' PRIVMSG \S+ :\+OK \*' }).Count -eq 2) { Report PASS 'messages are "+OK *" on the wire' } else { Report FAIL 'messages were not CBC on the wire' }
    }

    # ---- 23
    Scenario 'S23 blow.ini encoding' {
        if (-not (Test-Export $Build 'INI_SetString')) { Report SKIP 'alice build writes blow.ini with /writeini'; return }
        $ini = Join-Path $A.Dir 'blow.ini'; $latin = [Text.Encoding]::Latin1
        $ansi = "; $([char]0xB7) ANSI comment`r`n[$Net`:#caf$([char]0xE9)]`r`nkey=ansikey`r`n"
        [IO.File]::WriteAllText($ini, [IO.File]::ReadAllText($ini, $latin) + $ansi, $latin)
        [void](Invoke-Mc $A '/FiSH.prefix PLAIN')
        Start-Sleep -Seconds 3 # mIRC writes its own INI changes with a delay.
        $after = [IO.File]::ReadAllText($ini, $latin)
        if ($after.Contains('plain_prefix="PLAIN "') -and $after.EndsWith($ansi)) { Report PASS 'a setting is saved and the ANSI text is unchanged' }
        else { Report FAIL "blow.ini after /FiSH.prefix ends with '$($after.Substring([Math]::Max(0, $after.Length - 80)))'" }
        [void](Invoke-Mc $A '/FiSH.prefix')
        $shown = Invoke-Mc $A '$strip($line($active,$line($active,0)))' -Eval
        if ($shown -match 'plaintext prefix is "PLAIN ?"') { Report PASS 'mIRC reads the new value' } else { Report FAIL "mIRC shows '$shown'" }
        [void](Invoke-Mc $A '/FiSH.prefix +p')
        if ([IO.File]::ReadAllText((Join-Path $Build 'fish_10.mrc')) -match 'writeini[^\r\n]*blow_ini') { Report FAIL 'the script still writes blow.ini with /writeini' }
        else { Report PASS 'the script never writes blow.ini with /writeini' }
    }

    # ---- 24
    Scenario 'S24 ECB from a CBC contact' {
        if (-not (Test-Export $Build ' sent a message in ECB mode')) { Report SKIP 'alice build has no ECB warning'; return }
        if (-not (Join-Chan '#mixed')) { Report FAIL 'both clients joined #mixed'; return }
        if (-not (Set-LegacyKey $A '#mixed' 'cbc:mixedkey') -or -not (Set-LegacyKey $B '#mixed' 'mixedkey')) { Report FAIL 'could not store the keys'; return }
        $count = '$fline($active,*Bob*sent a message in ECB mode*#mixed*,0)'
        $count = $count.Replace('Bob', $B.Nick)
        foreach ($k in 1, 2) { $m = New-Marker 'mixed'; [void](Send-Expect "ECB message $k is still decrypted" $B "/msg #mixed hello $m" $A "TEXT $($B.Nick) #mixed .*$m") }
        $n = Invoke-Mc $A $count -Eval
        if ($n -eq '1') { Report PASS 'alice is warned once' } else { Report FAIL "alice sees $n warnings" }
        $m = New-Marker 'mixedcbc'; [void](Send-Expect 'CBC answer is decrypted' $A "/msg #mixed hello $m" $B "TEXT Alice #mixed .*$m")
    }

    # ---- 25
    Scenario 'S25 AEAD actions' {
        if (-not $aliceSealsNotices) { Report SKIP 'alice build does not send AEAD actions'; return }
        if (-not $aeadBoth) { Report SKIP 'the peer build lacks AEAD'; return }
        if (-not (Join-Chan '#act')) { Report FAIL 'both clients joined #act'; return }
        if (-not (Clear-QueryKeys)) { Report FAIL 'could not remove the existing query keys'; return }
        if (-not (Share-AeadKey '#act' '#act') -or -not (Share-AeadKey $B.Nick 'Alice')) { Report FAIL 'could not provision the AEAD keys'; return }
        $w0 = @(Get-WireOut).Count
        # An older peer shows an action as text that starts with "* " after two invisible bold codes.
        $kind = if ($bobSealsNotices) { 'ACTION' } else { 'TEXT' }
        $star = if ($bobSealsNotices) { '' } else { '\x02\x02\* ' }
        $m = New-Marker 'actme'; [void](Send-Expect "typed /me in the channel arrives as $kind" $A "/editbox -n #act /me waves $m" $B "$kind Alice #act \[AEAD\] ${star}waves $m$")
        if ((Invoke-Mc $A '$strip($line(#act,$line(#act,0)))' -Eval) -match "\* @?Alice waves $m$") { Report PASS 'mIRC shows the own action as it was sent' } else { Report FAIL 'the own action is not shown' }
        $m = New-Marker 'actdesc'; [void](Send-Expect "/describe to the query arrives as $kind" $A "/describe $($B.Nick) waves $m" $B "$kind Alice query \[AEAD\] ${star}waves $m$")
        if ($bobSealsNotices) {
            $m = New-Marker 'actback'; [void](Send-Expect 'typed /me from bob in the channel' $B "/editbox -n #act /me nods $m" $A "ACTION $($B.Nick) #act \[AEAD\] nods $m$")
            $m = New-Marker 'actqback'; [void](Send-Expect '/describe from bob to the query' $B "/describe Alice nods $m" $A "ACTION $($B.Nick) query \[AEAD\] nods $m$")
        }
        # 125 words are more than one IRC line, 60 more than one AEAD frame.
        foreach ($words in 60, 125) {
            $m = New-Marker 'long'; $e = New-Marker 'end'
            $text = "$m $((1..$words | ForEach-Object { 'w{0:D3}' -f $_ }) -join ' ') $e"
            $from = @(Get-Events $B).Count
            [void](Invoke-Mc $A "/describe #act $text")
            [void](Wait-Event $B $from "$kind Alice #act .*$e")
            $got = @(Get-Events $B | Select-Object -Skip $from | Where-Object { $_ -match " $kind Alice #act \[AEAD\] $star" })
            $joined = (($got | ForEach-Object { $_ -replace "^\S+ $kind Alice #act \[AEAD\] $star", '' }) -join '') -replace ' ', ''
            if ($joined -eq ($text -replace ' ', '') -and $got.Count -ge 2) { Report PASS "$($text.Length) characters arrive complete and in order, in $($got.Count) actions" }
            else { Report FAIL "$($text.Length) characters: $($got.Count) actions, received '$joined'" }
        }
        $w = @(Wire-Since $w0 | Where-Object { $_ -match ' PRIVMSG ' })
        $long = @($w | Where-Object { ($_ -replace '^\S+ >> \S+: ', '').Length + 2 + 128 -gt 512 })
        if (-not $long -and -not ($w | Where-Object { $_ -notmatch ' PRIVMSG \S+ :\+FISH-AEAD1 \S+$' })) { Report PASS 'every action looks like a message on the wire' }
        else { Report FAIL "$($long.Count) lines too long, or an action is recognisable: $($w -join ' / ')" }
        $m = New-Marker 'ctcp'; $w0 = @(Get-WireOut).Count
        [void](Invoke-Mc $A "/ctcp $($B.Nick) SECRET $m")
        Start-Sleep -Milliseconds 500
        if (@(Wire-Since $w0 | Where-Object { $_ -match ' PRIVMSG ' }).Count -eq 0) { Report PASS 'another CTCP is still blocked' } else { Report FAIL 'a CTCP request was sent' }
    }

    # ---- 26
    Scenario 'S26 AEAD notices' {
        if (-not $aliceSealsNotices) { Report SKIP 'alice build does not send AEAD notices'; return }
        if (-not $aeadBoth) { Report SKIP 'the peer build lacks AEAD'; return }
        if (-not (Join-Chan '#nta') -or -not (Join-Chan '#ntb')) { Report FAIL 'both clients joined the channels'; return }
        if (-not (Clear-QueryKeys)) { Report FAIL 'could not remove the existing query keys'; return }
        if (-not (Share-AeadKey '#nta' '#nta') -or -not (Share-AeadKey '#ntb' '#ntb') -or -not (Share-AeadKey $B.Nick 'Alice')) { Report FAIL 'could not provision the AEAD keys'; return }
        $hint = "*NOTICE to $($B.Nick) is now encrypted. $($B.Nick) needs ReefCrypt 1.3 to read it.*"
        $shown = if ($bobSealsNotices) { '\[AEAD\] hello ' } else { '\+FISH-AEAD1N \S+$' }
        # mIRC sends /onotice as a notice to @#channel, but only if there is another operator.
        foreach ($case in @(@("/notice $($B.Nick)", $B.Nick), @("/notice $($B.Nick)", $B.Nick), @('/notice #nta', '#nta'), @('/notice @#nta', '@#nta'))) {
            $m = New-Marker 'ntc'; $w0 = @(Get-WireOut).Count
            [void](Send-Expect "$($case[0]) arrives $(if ($bobSealsNotices) { 'decrypted' } else { 'as ciphertext' })" $A "$($case[0]) hello $m" $B "NOTICE Alice $shown$(if ($bobSealsNotices) { "$m$" })")
            $w = @(Wire-Since $w0 | Where-Object { $_ -match ' NOTICE ' })
            if ($w.Count -eq 1 -and $w[0] -match " NOTICE $([regex]::Escape($case[1])) :\+FISH-AEAD1N \S+$") { Report PASS "$($case[1]) gets a notice frame on the wire" } else { Report FAIL "on the wire: $($w -join ' / ')" }
        }
        $n = Invoke-Mc $A ('$fline($active,' + $hint + ',0)') -Eval
        if ($n -eq '1') { Report PASS 'alice is told once that the peer needs 1.3' } else { Report FAIL "the message about 1.3 appears $n times" }
        $m = New-Marker 'ntcmany'; $w0 = @(Get-WireOut).Count
        [void](Invoke-Mc $A "/notice #nta,#ntb hello $m")
        Start-Sleep -Milliseconds 800
        $w = @(Wire-Since $w0 | Where-Object { $_ -match ' NOTICE ' })
        if ($w.Count -eq 2 -and $w[0] -match ' NOTICE #nta :\+FISH-AEAD1N ' -and $w[1] -match ' NOTICE #ntb :\+FISH-AEAD1N ') { Report PASS 'a notice to two channels is encrypted for each' } else { Report FAIL "on the wire: $($w -join ' / ')" }

        if ($bobSealsNotices) {
            $m = New-Marker 'ntcback'; [void](Send-Expect 'notice from bob to alice' $B "/notice Alice hello $m" $A "NOTICE $($B.Nick) \[AEAD\] hello $m$")
            $m = New-Marker 'ntcchan'; [void](Send-Expect 'notice from bob to the channel' $B "/notice #nta hello $m" $A "NOTICE $($B.Nick) \[AEAD\] hello $m$")
        }

        # The setup of S12: a legacy key and encrypt_notice=1 keep working.
        if (-not ((Set-LegacyKey $A $B.Nick 'cbc:noticekey') -and (Set-LegacyKey $B 'Alice' 'cbc:noticekey'))) { Report FAIL 'could not set the legacy keys'; return }
        $w0 = @(Get-WireOut).Count
        $m = New-Marker 'ntclega'; [void](Send-Expect 'with a legacy key, alice -> bob' $A "/notice $($B.Nick) hello $m" $B "NOTICE Alice .*$m" -Also $(if ($bobSealsNotices) { '\[UNAUTHENTICATED\] hello' }))
        $m = New-Marker 'ntclegb'; [void](Send-Expect 'with a legacy key, bob -> alice, marked' $B "/notice Alice hello $m" $A "NOTICE $($B.Nick) .*$m" -Also '\[UNAUTHENTICATED\] hello')
        if (@(Wire-Since $w0 | Where-Object { $_ -match ' NOTICE \S+ :\+OK \*' }).Count -eq 2) { Report PASS 'both are +OK * on the wire' } else { Report FAIL 'the notices did not use the legacy key' }

        # Bob without any key plays a server that makes up an authenticated notice.
        [void](Invoke-Mc $B ('$dll(%FiSH_dll,FiSH_DelAeadKey10,' + "$Net Alice" + ')') -Eval)
        [void](Invoke-Mc $B '/FiSH.removekey Alice')
        $m = New-Marker 'ntcfake' -Plain
        [void](Send-Expect 'a faked [AEAD] notice is marked' $B "/notice Alice [AEAD] fake $m" $A "NOTICE $($B.Nick) .*$m" -Also "NOTICE $($B.Nick) \[UNAUTHENTICATED\] \[AEAD\] fake")
        [void](Clear-QueryKeys)
    }

    # ---- 27
    $checksTargets = Test-Export $Build 'text of several words needs a colon in front'
    Scenario 'S27 targets that share a key' {
        if (-not $checksTargets) { Report SKIP 'alice build looks up @#chan literally'; return }
        if (-not (Join-Chan '#ops')) { Report FAIL 'both clients joined #ops'; return }
        foreach ($i in $A, $B) { if (-not (Set-LegacyKey $i '#ops' 'cbc:opskey')) { Report FAIL "$($i.Nick) stored the key"; return } }
        # mIRC sends nothing for /onotice and /omsg unless somebody else is an operator.
        [void](Invoke-Mc $A "/mode #ops +o $($B.Nick)")
        if (-not (Wait-Until { (Invoke-Mc $A ('$nick(#ops,' + $B.Nick + ',o)') -Eval) -match '^[1-9]' } 5)) { Report FAIL 'bob is not an operator'; return }
        foreach ($c in @('/onotice #ops', 'NOTICE', '@#ops'), @('/omsg #ops', 'PRIVMSG', '@#ops'), @('/notice +#ops', 'NOTICE', '+#ops'), @('/msg @#ops', 'PRIVMSG', '@#ops'), @('/describe @#ops', 'PRIVMSG', '@#ops')) {
            $m = New-Marker 'ops'; $w0 = @(Get-WireOut).Count
            [void](Send-Expect "$($c[0]) arrives decrypted" $A "$($c[0]) hello $m" $B "(TEXT|NOTICE|ACTION) Alice .*$m")
            $w = @(Wire-Since $w0 | Where-Object { $_ -match ' (PRIVMSG|NOTICE|WALLCHOPS) ' })
            if ($w.Count -eq 1 -and $w[0] -match (' ' + $c[1] + ' ' + [regex]::Escape($c[2]) + ' :(\x01ACTION )?\+OK \*')) { Report PASS "$($c[0]) is encrypted for $($c[2])" }
            else { Report FAIL "$($c[0]) on the wire: $($w -join ' / ')" }
        }
        # The test server does not deliver these, so only the sent line counts.
        if (-not (Set-LegacyKey $A 'Carol' 'carolkey')) { Report FAIL 'alice stored the key for Carol'; return }
        foreach ($c in @('/msg Carol@irc.example.org hello', 'PRIVMSG Carol@irc.example.org :\+OK '), @('/raw PRIVMSG #ops', 'PRIVMSG #ops :\+OK \*'), @('/raw :Alice PRIVMSG  #ops  :hello', 'PRIVMSG +#ops +:\+OK \*')) {
            $m = New-Marker 'form'; $w0 = @(Get-WireOut).Count
            [void](Invoke-Mc $A "$($c[0]) $m")
            [void](Wait-Until { @(Wire-Since $w0 | Where-Object { $_ -match ' PRIVMSG ' }).Count -ge 1 } 5)
            $w = @(Wire-Since $w0 | Where-Object { $_ -match ' PRIVMSG ' })
            if ($w.Count -eq 1 -and $w[0] -match $c[1]) { Report PASS "$($c[0]) is encrypted" } else { Report FAIL "$($c[0]) on the wire: $($w -join ' / ')" }
        }
        $m = New-Marker 'cnotice'; $w0 = @(Get-WireOut).Count
        [void](Invoke-Mc $A "/raw CNOTICE Carol,Dave #ops :hello $m")
        [void](Invoke-Mc $A "/raw WALLCHOPS #ops :hello $m")
        [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_WriteAeadKey10,' + "$Net #opsaead $('5a' * 32)" + ')') -Eval)
        [void](Invoke-Mc $A "/notice @#opsaead hello $m")
        Start-Sleep -Milliseconds 800
        $w = @(Wire-Since $w0 | Where-Object { $_ -match ' (C?NOTICE|WALLCHOPS) ' -and $_ -notmatch ':\+FISH-AEAD1N? ' })
        if (-not $w) { Report PASS 'CNOTICE to a list, WALLCHOPS and a notice to @#chan with an AEAD key are not sent in plaintext' } else { Report FAIL "on the wire: $($w -join ' / ')" }
    }

    # ---- 28
    Scenario 'S28 missing plain_prefix' {
        if (-not $checksTargets) { Report SKIP 'alice build loses the space of the default prefix'; return }
        if (-not (Join-Chan '#prefix')) { Report FAIL 'both clients joined #prefix'; return }
        foreach ($i in $A, $B) { if (-not (Set-LegacyKey $i '#prefix' 'prefixkey')) { Report FAIL "$($i.Nick) stored the key"; return } }
        $ini = Join-Path $A.Dir 'blow.ini'; $latin = [Text.Encoding]::Latin1
        $before = [IO.File]::ReadAllText($ini, $latin)
        $shown = { [void](Invoke-Mc $A '/FiSH.prefix'); Invoke-Mc $A '$strip($line($active,$line($active,0)))' -Eval }
        try {
            [IO.File]::WriteAllText($ini, ($before -replace '(?m)^plain_prefix=.*\r?\n', ''), $latin)
            $m = New-Marker 'picard'; [void](Send-Expect 'without an entry, "+picard" is encrypted' $A "/msg #prefix +picard $m" $B "TEXT Alice #prefix \+picard $m")
            $m = New-Marker 'plain' -Plain; $w0 = @(Get-WireOut).Count
            [void](Send-Expect 'without an entry, "+p " sends plain text' $A "/msg #prefix +p $m" $B "TEXT Alice #prefix $m")
            if (Wire-Since $w0 | Where-Object { $_ -match "PRIVMSG #prefix :$m" }) { Report PASS 'the prefix is removed' } else { Report FAIL 'the plain message is not on the wire' }
            $s = & $shown; if ($s -match 'plaintext prefix is "\+p ?"') { Report PASS 'mIRC shows the default' } else { Report FAIL "mIRC shows '$s'" }
            foreach ($empty in 'plain_prefix=', 'plain_prefix=""') {
                [IO.File]::WriteAllText($ini, ($before -replace '(?m)^plain_prefix=[^\r\n]*', $empty), $latin)
                $m = New-Marker 'off'; [void](Send-Expect "$empty turns the prefix off" $A "/msg #prefix +p $m" $B "TEXT Alice #prefix \+p $m")
                $s = & $shown; if ($s -match 'plaintext prefix is ""') { Report PASS "mIRC shows $empty as empty" } else { Report FAIL "mIRC shows '$s'" }
            }
        }
        finally { [IO.File]::WriteAllText($ini, $before, $latin) }
    }

    # ---------------------------------------------------------- hybrid key exchange (1.3)
    # ---- 30
    Scenario 'S30 hybrid key exchange' {
        if (-not $hybridBoth) { Report SKIP 'a build lacks the hybrid key exchange'; return }
        if (-not (Clear-QueryKeys)) { Report FAIL 'could not remove the existing query keys'; return }
        Set-Hybrid $A 'auto'; Set-Hybrid $B 'auto'
        # With legacy keys and encrypt_notice=1, an exchange notice that is not exempt would be encrypted.
        if (-not ((Set-LegacyKey $A $B.Nick 'cbc:legacyquerykey') -and (Set-LegacyKey $B 'Alice' 'cbc:legacyquerykey'))) { Report FAIL 'could not set the legacy keys'; return }
        $w0 = @(Get-WireOut).Count
        $fromA = @(Get-Events $A).Count; $fromB = @(Get-Events $B).Count
        [void](Invoke-Mc $A "/FiSH.aeadkeyx $($B.Nick)")
        if (-not (Wait-Event $B $fromB 'AEADKX ask Alice legacy')) { Report FAIL 'bob was not asked'; return }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        [void](Invoke-Mc $B '/FiSH.aeadaccept Alice')
        $hitA = Wait-Event $A $fromA "AEADKX installed $($B.Nick) \d{12}" 60
        $hitB = Wait-Event $B $fromB 'AEADKX installed Alice \d{12}' 5
        $seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
        if (-not $hitA -or -not $hitB) { Report FAIL "the exchange did not complete (alice '$hitA', bob '$hitB')"; return }
        if ($seconds -ge 18 -and $seconds -le 40) { Report PASS "the exchange completed in $seconds seconds" } else { Report FAIL "the exchange took $seconds seconds" }
        if (($hitA -split ' ')[-1] -eq ($hitB -split ' ')[-1]) { Report PASS 'both sides show the same 12-digit code' } else { Report FAIL "codes differ: '$hitA', '$hitB'" }
        foreach ($i in $A, $B) {
            if (Test-Shown $i '*Key exchange used?*X25519 ? ML-KEM-768*post-quantum*') { Report PASS "$($i.Name) is told that ML-KEM was used" } else { Report FAIL "$($i.Name) is not told that ML-KEM was used" }
        }
        $wire = Wire-Since $w0
        $want = @('DHAEAD1_INIT', 'DHAEAD2_REPLY') + @('DHAEAD2_EK') * 6 + @('DHAEAD2_CT') * 6 + 'DHAEAD2_REVEAL', 'DHAEAD2_CONFIRM'
        $got = Get-KxTokens $wire
        if (($got -join ' ') -ceq ($want -join ' ')) { Report PASS 'sixteen public notices, none encrypted by Blowfish' } else { Report FAIL "unexpected notices: $($got -join ' ')" }
        foreach ($t in 'DHAEAD2_EK', 'DHAEAD2_CT') {
            $times = @($wire | Where-Object { $_ -match " :$t " } | ForEach-Object { [TimeSpan]::Parse(($_ -split ' ')[0]) })
            $span = ($times[-1] - $times[0]).TotalSeconds
            if ($span -lt 0) { $span += 86400 }
            if ($span -ge 9) { Report PASS "$t parts are paced (six in $span seconds)" } else { Report FAIL "$t parts left within $span seconds" }
        }
        $tooLong = @($wire | Where-Object { ($_ -replace '^\S+ >> \S+: ', '').Length + 2 + 128 -gt 512 })
        if (-not $tooLong) { Report PASS 'every line fits in 512 bytes with a relay prefix' } else { Report FAIL "$($tooLong.Count) lines are too long" }
        Test-AeadQuery

        # Cancelling stops the parts.
        if (-not (Clear-QueryKeys)) { Report FAIL 'could not remove the existing query keys'; return }
        $w0 = @(Get-WireOut).Count
        [void](Invoke-Mc $A "/FiSH.aeadkeyx $($B.Nick)")
        if (-not (Wait-Until { @(Wire-Since $w0 | Where-Object { $_ -match ' :DHAEAD2_EK ' }).Count -ge 2 } 15)) { Report FAIL 'no parts were sent'; return }
        [void](Invoke-Mc $A "/FiSH.aeadcancel $($B.Nick)")
        $before = @(Wire-Since $w0 | Where-Object { $_ -match ' :DHAEAD2_EK ' }).Count
        Start-Sleep -Seconds 5
        $after = @(Wire-Since $w0 | Where-Object { $_ -match ' :DHAEAD2_EK ' }).Count
        if ($after -eq $before) { Report PASS "no part leaves after a cancel ($after sent before)" } else { Report FAIL "$($after - $before) parts left after the cancel" }
        Test-NoKey 'cancelled exchange'

        [void](Invoke-Mc $A '/fishdebug')
        [void](Invoke-Mc $A '/window -a "Status Window"')
        if (Wait-Until { [int](Invoke-Mc $A '$fline(Status Window,*OpenSSL loaded by mIRC 3.*ML-KEM-768 available*aead_keyx_hybrid auto*,0)' -Eval) -ge 1 } 10) { Report PASS 'fishdebug shows the OpenSSL version and ML-KEM' }
        else { Report FAIL 'fishdebug does not show ML-KEM' }
    }

    # ---- 31
    Scenario 'S31 hybrid client and an older one' {
        if (-not $aliceHybrid) { Report SKIP 'alice build lacks the hybrid key exchange'; return }
        if (-not (Clear-QueryKeys)) { Report FAIL 'could not remove the existing query keys'; return }
        Set-Hybrid $A 'auto'
        if (-not $kxBoth) {
            $w0 = @(Get-WireOut).Count
            $fromA = @(Get-Events $A).Count; $fromB = @(Get-Events $B).Count
            [void](Invoke-Mc $A "/FiSH.aeadkeyx $($B.Nick)")
            if (Wait-Event $B $fromB 'NOTICE Alice DHAEAD1_INIT ') { Report PASS 'the old client shows an ordinary notice' } else { Report FAIL 'the old client did not show the notice' }
            if (Wait-Event $A $fromA "AEADKX timeout $($B.Nick) wait_reply" 45) { Report PASS 'alice reports the timeout' } else { Report FAIL 'no timeout was reported' }
            if (@(Wire-Since $w0 | Where-Object { $_ -match 'DHAEAD2_' }).Count -eq 0) { Report PASS 'no hybrid notice is sent to the old client' } else { Report FAIL 'a hybrid notice was sent' }
            if ((Get-Code $A $B.Nick) -eq 'none') { Report PASS 'no key was installed' } else { Report FAIL 'a key was installed' }
            return
        }
        # The same build stands in for an older client with aead_keyx_hybrid=off.
        if ($hybridBoth) { Set-Hybrid $B 'off' }
        foreach ($dir in 'alice starts', 'bob starts') {
            if (-not (Clear-QueryKeys)) { Report FAIL 'could not remove the existing query keys'; return }
            $w0 = @(Get-WireOut).Count
            $fromA = @(Get-Events $A).Count; $fromB = @(Get-Events $B).Count
            if ($dir -eq 'alice starts') { [void](Invoke-Mc $A "/FiSH.aeadkeyx $($B.Nick)") } else { [void](Invoke-Mc $B '/FiSH.aeadkeyx Alice') }
            $hitA = Wait-Event $A $fromA "AEADKX installed $($B.Nick) \d{12}"
            $hitB = Wait-Event $B $fromB 'AEADKX installed Alice \d{12}'
            if ($hitA -and $hitB -and ($hitA -split ' ')[-1] -eq ($hitB -split ' ')[-1]) { Report PASS "${dir}: the same key on both sides" } else { Report FAIL "${dir}: alice '$hitA', bob '$hitB'"; continue }
            $got = (Get-KxTokens (Wire-Since $w0)) -join ' '
            if ($got -ceq 'DHAEAD1_INIT DHAEAD1_REPLY DHAEAD1_REVEAL DHAEAD1_CONFIRM') { Report PASS "${dir}: the exchange of 1.2 is used" } else { Report FAIL "${dir}: unexpected notices $got" }
            if ((Get-Method $A $B.Nick) -eq 'x25519 peer' -and (Test-Shown $A "*X25519 only*$($B.Nick)*did not offer the post-quantum exchange*")) { Report PASS "${dir}: alice is told that it is not post-quantum" }
            else { Report FAIL "${dir}: alice is not told" }
        }
        Test-AeadQuery

        if (-not (Clear-QueryKeys)) { Report FAIL 'could not remove the existing query keys'; return }
        Set-Hybrid $A 'require'
        $fromA = @(Get-Events $A).Count; $fromB = @(Get-Events $B).Count
        [void](Invoke-Mc $A "/FiSH.aeadkeyx $($B.Nick)")
        $h = Wait-Event $A $fromA "AEADKX hybrid_required $($B.Nick) peer"
        $p = Wait-Event $B $fromB 'AEADKX peer_abort Alice declined'
        if ($h -and $p) { Report PASS 'aead_keyx_hybrid=require stops the exchange on both sides' } else { Report FAIL "require: alice '$h', bob '$p'" }
        Test-NoKey 'require'
        Set-Hybrid $A 'auto'
    }

    # ---- 32
    Scenario 'S32 hybrid key exchange under attack' {
        if (-not $hybridBoth) { Report SKIP 'a build lacks the hybrid key exchange'; return }
        if (-not (Clear-QueryKeys)) { Report FAIL 'could not remove the existing query keys'; return }
        Set-Hybrid $A 'auto'; Set-Hybrid $B 'auto'
        $w0 = @(Get-WireOut).Count
        $attacks = @(
            @('part dropped', 'drop DHAEAD2_EK 3', "AEADKX timeout $($B.Nick) wait_ct", 'AEADKX timeout Alice wait_ek'),
            @('part changed', 'tamper DHAEAD2_CT 2', "AEADKX peer_abort $($B.Nick) confirmation_failed", 'AEADKX failed Alice confirmation_failed'),
            @('REPLY downgraded', 'downgrade DHAEAD2_REPLY', "AEADKX peer_abort $($B.Nick) confirmation_failed", 'AEADKX downgraded Alice changed')
        )
        foreach ($t in $attacks) {
            Set-Filter $t[1]
            $fromA = @(Get-Events $A).Count; $fromB = @(Get-Events $B).Count
            [void](Invoke-Mc $A "/FiSH.aeadkeyx $($B.Nick)")
            $hitA = Wait-Event $A $fromA $t[2] 110
            $hitB = Wait-Event $B $fromB $t[3] 10
            if ($hitA -and $hitB) { Report PASS "$($t[0]): both sides report it" } else { Report FAIL "$($t[0]): alice '$hitA', bob '$hitB'" }
            Test-NoKey $t[0]
            Set-Filter
        }
        if (Test-Shown $B '*the post-quantum offer was removed on the way*') { Report PASS 'bob is told that the offer was removed' } else { Report FAIL 'bob is not told that the offer was removed' }
        if (@(Wire-Since $w0 | Where-Object { $_ -match 'DH1080_' }).Count -eq 0) { Report PASS 'there is no fallback to DH1080' } else { Report FAIL 'DH1080 was started' }
        Set-Hybrid $A 'off'; Set-Hybrid $B 'off'
    }

    # ---------------------------------------------------------- AEAD topics and playback (1.3)
    # ---- 33
    Scenario 'S33 AEAD topics' {
        if (-not $aliceSealsTopics) { Report SKIP 'alice build does not send AEAD topics'; return }
        if (-not $aeadBoth) { Report SKIP 'the peer build lacks AEAD'; return }
        if (-not (Join-Chan '#top')) { Report FAIL 'both clients joined #top'; return }
        if (-not (Share-AeadKey '#top' '#top')) { Report FAIL 'could not provision the AEAD key'; return }
        $date = '\d{4}-\d\d-\d\d \d\d:\d\d'
        $wireTopics = { param($From) @(Wire-Since $From | Where-Object { $_ -match ' TOPIC ' } | ForEach-Object { $_ -replace '^\S+ >> \S+: ', '' }) }

        # An older peer shows ciphertext.
        $w0 = @(Get-WireOut).Count; $fromA = @(Get-Events $A).Count
        $m1 = New-Marker 'top'
        [void](Send-Expect "a topic arrives $(if ($bobSealsTopics) { 'decrypted, with its date' } else { 'as ciphertext' })" $A "/topic #top hello $m1" $B "TOPIC Alice #top $(if ($bobSealsTopics) { "\[AEAD $date\] hello $m1$" } else { '\+FISH-AEAD1T \S+$' })")
        if (Wait-Event $A $fromA "TOPIC Alice #top \[AEAD $date\] hello $m1$") { Report PASS 'alice reads the topic that comes back' } else { Report FAIL 'alice does not read the own topic' }
        $w = @(& $wireTopics $w0)
        if ($w.Count -eq 1 -and $w[0] -match '^TOPIC #top :(\+FISH-AEAD1T \S+)$') { Report PASS 'the topic is a topic frame on the wire' } else { Report FAIL "on the wire: $($w -join ' / ')"; return }
        $firstFrame = $Matches[1]
        Start-Sleep -Milliseconds 1500 # The date has seconds.

        if ($bobSealsTopics) {
            $m = New-Marker 'topback'; [void](Send-Expect 'a topic from bob' $B "/topic #top hello $m" $A "TOPIC $($B.Nick) #top \[AEAD $date\] hello $m$")
        } elseif (-not (Test-Export $PeerBuild 'topic not sent: ')) {
            # 1.1.0 and 1.1.1 send the topic in plain text. The reader must see that.
            $m = New-Marker 'topback' -Plain; [void](Send-Expect 'a plain topic from the old client is marked' $B "/topic #top hello $m" $A "TOPIC $($B.Nick) #top \[UNAUTHENTICATED\] hello $m$")
        } else {
            $m = New-Marker 'topback'; $w0 = @(Get-WireOut).Count
            [void](Invoke-Mc $B "/topic #top hello $m"); Start-Sleep -Milliseconds 500
            if (@(& $wireTopics $w0).Count -eq 0) { Report PASS 'the old client still refuses to send a topic' } else { Report FAIL 'the old client sent a topic' }
        }

        # The server tells the topic again when somebody joins.
        $m = New-Marker 'topjoin'
        [void](Send-Expect 'a second topic' $A "/topic #top hello $m" $A "TOPIC Alice #top \[AEAD $date\] hello $m$")
        foreach ($i in @($A, $B)[0..([int]$bobSealsTopics)]) {
            $from = @(Get-Events $i).Count
            [void](Invoke-Mc $i '/part #top'); Start-Sleep -Milliseconds 300; [void](Invoke-Mc $i '/join #top')
            if (Wait-Event $i $from "N332 #top \[AEAD $date\] hello $m$") { Report PASS "$($i.Name) reads the topic after a rejoin" } else { Report FAIL "$($i.Name) does not read the topic after a rejoin" }
        }
        if ((Invoke-Mc $A '$chan(#top).topic' -Eval) -match "^\[AEAD $date\] hello $m$") { Report PASS 'mIRC keeps the decrypted topic' } else { Report FAIL 'mIRC has another topic' }

        # Exactly as much as fits. ircd.py has TOPICLEN=307, which leaves 182 bytes.
        $m = New-Marker 'toplong'; $w0 = @(Get-WireOut).Count
        $text = $m + ('x' * (182 - $m.Length))
        [void](Send-Expect 'a topic of 182 bytes arrives complete' $A "/topic #top $text" $A "TOPIC Alice #top \[AEAD $date\] $text$")
        [void](Invoke-Mc $A '/window -a #top')
        [void](Invoke-Mc $A "/topic #top ${text}x")
        if (Test-Shown $A '*topic not sent: 183 bytes? but only 182 fit on this server.*') { Report PASS 'a longer topic is refused' } else { Report FAIL 'a longer topic is not reported' }
        if (@(& $wireTopics $w0).Count -eq 1) { Report PASS 'the longer topic is not sent' } else { Report FAIL 'the longer topic was sent' }

        # Edited in the channel dialog, where the old topic is shown with its mark.
        $m = New-Marker 'topbase'; [void](Send-Expect 'a topic to edit' $A "/topic #top hello $m" $A "TOPIC Alice #top \[AEAD $date\] hello $m$")
        # mIRC only sends what an operator edits there.
        [void](Invoke-Mc $A '/mode #top +o Alice')
        [void](Wait-Until { (Invoke-Mc $A '$nick(#top,Alice,o)' -Eval) -match '^[1-9]' } 5)
        $e = New-Marker 'topedit'; $from = @(Get-Events $A).Count; $w0 = @(Get-WireOut).Count
        [void](Invoke-Mc $A '/channel #top')
        # The dialog may take a while when several runs share the desktop.
        for ($try = 0; $try -lt 12; $try++) {
            Start-Sleep -Milliseconds 800
            $shown = [E2EWin]::EditTopic([uint32]$A.Pid, " $e")
            if ($null -ne $shown) { break }
        }
        if ($null -eq $shown) { Report FAIL 'the channel dialog did not open' }
        else {
            if ($shown -match "^\[AEAD $date\] hello $m$") { Report PASS 'the channel dialog shows the topic with its mark' } else { Report FAIL "the channel dialog shows '$shown'" }
            if (Wait-Event $A $from "TOPIC Alice #top \[AEAD $date\] hello $m $e$") { Report PASS 'an edited topic has one mark' } else { Report FAIL "after the edit: $(@(Get-Events $A | Select-Object -Skip $from) -join ' / ')" }
            $w = @(& $wireTopics $w0)
            if ($w.Count -eq 1 -and $w[0] -match '^TOPIC #top :\+FISH-AEAD1T \S+$') { Report PASS 'the channel dialog sends a topic frame' } else { Report FAIL "on the wire: $($w -join ' / ')" }
        }

        # A hostile server or operator. Only the date can tell that an old topic is served again.
        Expect-Raw 'an old topic served on join is marked' ":irc.test 332 Alice #top :$firstFrame" "N332 #top \[AEAD OLD TOPIC $date\] hello $m1"
        Expect-Raw 'an old topic set again is marked' ":Eve!e@127.0.0.1 TOPIC #top :$firstFrame" "TOPIC Eve #top \[AEAD OLD TOPIC $date\] hello $m1"
        Expect-Raw 'a topic with a space in front of the nick is marked' ': Eve!e@127.0.0.1 TOPIC #top :[AEAD] fake' 'TOPIC Eve #top \[UNAUTHENTICATED\] \[AEAD\] fake'
        Expect-Raw 'a cut topic is marked' ":irc.test 332 Alice #top :$($firstFrame.Substring(0, $firstFrame.Length - 4))" 'N332 #top \[UNAUTHENTICATED\] \+FISH-AEAD1T \S+'
        Expect-Raw '/list leaves the ciphertext' ":irc.test 322 Alice #top 5 :$firstFrame" "N322 #top 5 $([regex]::Escape($firstFrame))"
        $fake = '[AEAD 2026-12-22 14:03] fake'; $marked = '\[UNAUTHENTICATED\] \[AEAD 2026-12-22 14:03\] fake'
        Expect-Raw 'a fake topic is marked' ":Eve!e@127.0.0.1 TOPIC #top :$fake" "TOPIC Eve #top $marked"
        # mIRC accepts all of these.
        foreach ($line in ":irc.test 332 Alice #top :$fake", "332 Alice #top :$fake", ":irc.test  332  Alice  #top  :$fake", ":irc.test 0332 Alice #TOP :$fake", "@time=2026-01-01T00:00:00.000Z 332 Alice #top :$fake", " :irc.test 332x Alice #top :$fake") {
            Expect-Raw "a fake topic is marked: $($line -replace ' :\[.*', '')" $line "N332 #top $marked"
        }
        Expect-Raw 'a fake topic without a source is marked' "TOPIC #top :$fake" "TOPIC \S+ #top $marked"

        $w0 = @(Get-WireOut).Count; $from = @(Get-Events $A).Count
        [void](Invoke-Mc $A '/raw TOPIC #top :')
        if ((Wait-Event $A $from 'TOPIC Alice #top ?$') -and @(& $wireTopics $w0)[0] -eq 'TOPIC #top :') { Report PASS 'a topic can be cleared' } else { Report FAIL "cleared topic: $(@(Get-Events $A | Select-Object -Skip $from) -join ' / ')" }

        # Forms that cannot be protected are not sent.
        $w0 = @(Get-WireOut).Count
        $m = New-Marker 'topbad'
        foreach ($line in "TOPIC #top two $m", "TOPIC #top,#act :$m", "SATOPIC #top :$m") { [void](Invoke-Mc $A "/raw $line") }
        Start-Sleep -Milliseconds 500
        $w = @(Wire-Since $w0 | Where-Object { $_ -match 'TOPIC' })
        if (-not $w) { Report PASS 'topics that cannot be encrypted are not sent' } else { Report FAIL "on the wire: $($w -join ' / ')" }

        # A Blowfish key with encrypt_topic=1 stays in use, with and without an AEAD key.
        if (-not ((Set-LegacyKey $A '#top' 'cbc:topickey') -and (Set-LegacyKey $B '#top' 'cbc:topickey'))) { Report FAIL 'could not set the legacy keys'; return }
        foreach ($i in $A, $B) { [void](Invoke-Mc $i "//.dll %FiSH_dll INI_SetSectionBool $Net #top encrypt_topic 1") }
        foreach ($aead in $true, $false) {
            $what = if ($aead) { 'with an AEAD key' } else { 'without an AEAD key' }
            if (-not $aead) { foreach ($i in $A, $B) { [void](Invoke-Mc $i ('$dll(%FiSH_dll,FiSH_DelAeadKey10,' + "$Net #top" + ')') -Eval) } }
            $w0 = @(Get-WireOut).Count
            $m = New-Marker 'topleg'
            $mark = if ($aead) { '\[UNAUTHENTICATED\] ' } else { '' }
            [void](Send-Expect "encrypt_topic $what, alice -> bob" $A "/topic #top hello $m" $B "TOPIC Alice #top $(if ($bobSealsTopics) { $mark })hello $m")
            $m = New-Marker 'topleg'; [void](Send-Expect "encrypt_topic $what, bob -> alice" $B "/topic #top hello $m" $A "TOPIC $($B.Nick) #top ${mark}hello $m")
            $w = @(& $wireTopics $w0)
            if ($w.Count -eq 2 -and -not ($w | Where-Object { $_ -notmatch '^TOPIC #top :\+OK \*' })) { Report PASS "both are +OK * on the wire $what" } else { Report FAIL "on the wire: $($w -join ' / ')" }
        }
    }

    # ---- 34
    Scenario 'S34 old AEAD messages from a bouncer' {
        if (-not (Test-Export $Build "a`0e`0a`0d`0_`0s`0h`0o`0w`0_`0o`0l`0d`0")) { Report SKIP 'alice build has no aead_show_old'; return }
        if (-not $aeadBoth) { Report SKIP 'the peer build lacks AEAD'; return }
        if (-not (Join-Chan '#old')) { Report FAIL 'both clients joined #old'; return }
        # The vectors of docs/fish-aead-v1.md were sealed at 2026-01-01 00:00 UTC.
        $key = -join (0..31 | ForEach-Object { '{0:x2}' -f $_ })
        foreach ($i in $A, $B) { if ((Invoke-Mc $i ('$dll(%FiSH_dll,FiSH_WriteAeadKey10,' + "$Net #old $key" + ')') -Eval) -ne 'ok') { Report FAIL 'could not provision the AEAD key'; return } }
        $head = 'AAECAwQFBgcICQoLDA0ODwAAaVW5AAAAAAAAAAAq'
        $played = @(
            @('message', 'PRIVMSG', "+FISH-AEAD1 ${head}Ih-TRZVRgruC7HwdMz-PDkdeyW20BgCzL5zX8g", 'TEXT Bob #old', 'FiSH AEAD v1'),
            @('action', 'PRIVMSG', "+FISH-AEAD1 ${head}ZnTqLcJxsZ-1Q39ROqr_aYypboMoAz74IA", 'ACTION Bob #old', 'waves'),
            @('notice', 'NOTICE', "+FISH-AEAD1N ${head}tJVX4CW1lTYzNjOTHsQFXwPnb8fl_hhNz2VqOw", 'NOTICE Bob', 'FiSH AEAD v1'))
        $before = '@time=2026-01-01T00:00:00.000Z :Bob!bob@127.0.0.1'
        $old = '\[AEAD OLD ' + [DateTimeOffset]::FromUnixTimeSeconds(1767225600).LocalDateTime.ToString('yyyy-MM-dd HH:mm') + '\] '
        foreach ($p in $played) { Expect-Raw "by default, an old $($p[0]) stays encrypted" "$before $($p[1]) #old :$($p[2])" "$($p[3] -replace 'ACTION', 'TEXT') \[UNAUTHENTICATED\] $([regex]::Escape($p[2]))" }
        try {
            Set-Option $A 'aead_show_old' 1
            foreach ($again in '', ', played back again') {
                foreach ($p in $played) { Expect-Raw "aead_show_old=1: an old $($p[0]) has its date$again" "$before $($p[1]) #old :$($p[2])" "$($p[3]) $old$($p[4])" }
            }
            $bad = $played[0][2] -replace 'zX8g$', 'zX9g'
            Expect-Raw 'a changed old message stays encrypted' "$before PRIVMSG #old :$bad" "TEXT Bob #old \[UNAUTHENTICATED\] $([regex]::Escape($bad))"
            Expect-Raw 'an old message is not shown as a notice' "$before NOTICE #old :$($played[0][2])" "NOTICE Bob \[UNAUTHENTICATED\] $([regex]::Escape($played[0][2]))"

            # Inside the freshness window nothing changes.
            $w0 = @(Get-WireOut).Count
            $m = New-Marker 'fresh'; [void](Send-Expect 'a fresh message has the normal mark' $B "/msg #old hello $m" $A "TEXT $($B.Nick) #old \[AEAD\] hello $m$")
            $frame = [regex]::Match((@(Wire-Since $w0 | Where-Object { $_ -match ' PRIVMSG #old ' })[0]), '\+FISH-AEAD1 \S+$').Value
            Expect-Raw 'a replayed fresh message is still rejected' "$before PRIVMSG #old :$frame" "TEXT Bob #old \[UNAUTHENTICATED\] $([regex]::Escape($frame))"

            Set-Option $A 'aead_drop_plaintext' 1
            Expect-Raw 'aead_drop_plaintext=1 keeps authentic old messages' "$before PRIVMSG #old :$($played[0][2])" "TEXT Bob #old ${old}FiSH AEAD v1"
            $from = @(Get-Events $A).Count
            Send-Raw "$before PRIVMSG #old :$frame"
            $m = New-Marker 'canary'; [void](Send-Expect 'canary after a dropped replay' $B "/msg #old hello $m" $A "TEXT $($B.Nick) #old \[AEAD\] hello $m$")
            if (@(Get-Events $A | Select-Object -Skip $from | Where-Object { $_ -match ' Bob #old ' -and $_ -notmatch $m }).Count -eq 0) { Report PASS 'aead_drop_plaintext=1 drops a replay' } else { Report FAIL 'a replay was shown' }
        }
        finally { Set-Option $A 'aead_show_old' 0; Set-Option $A 'aead_drop_plaintext' 0 }

        # Every form of a line that mIRC displays has a mark. Mallory is not in the channel.
        $cr = "`r"; $nul = [string][char]0; $ctcp = [string][char]1; $mark = '\[UNAUTHENTICATED\] \[AEAD\] fake'
        if ((Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_WriteAeadKey10,' + "$Net Mallory $key" + ')') -Eval) -ne 'ok') { Report FAIL 'could not provision the query key'; return }
        $src = ':Mallory!m@127.0.0.1'
        $chan = "TEXT Mallory #old $mark"; $query = "TEXT Mallory query $mark"; $notice = "NOTICE Mallory $mark"
        foreach ($f in @(
                @('spaces in front of a message', "  $src PRIVMSG #old :[AEAD] fake", $chan),
                @('a space in front of a notice', " $src NOTICE Alice :[AEAD] fake", $notice),
                @('tags followed by spaces', "@time=2026-01-01T00:00:00.000Z   $src PRIVMSG #old :[AEAD] fake", $chan),
                @('a CR inside the command', "$src PRI${cr}VMSG #old :[AEAD] fake", $chan),
                @('a CR inside the channel name', "$src PRIVMSG #o${cr}ld :[AEAD] fake", $chan),
                @('a CR in front of a line', "$cr$src PRIVMSG Alice :[AEAD] fake", $query),
                @('a NUL after the text', "$src PRIVMSG #old :[AEAD] fake$nul hidden", $chan),
                @('a notice with a space in front of the nick', ": $($src.Substring(1)) NOTICE #old :[AEAD] fake", $notice),
                @('a notice without a target', "$src NOTICE :[AEAD] fake", $notice),
                @('a private message to +Alice', "$src PRIVMSG +Alice :[AEAD] fake", $query),
                @('a private message to a list', "$src PRIVMSG Alice,#old :[AEAD] fake", $query),
                @('a lowercase action', "$src PRIVMSG #old :${ctcp}action [AEAD] fake$ctcp", "ACTION Mallory #old $mark"),
                @('a sound request, which mIRC shows as an action', "$src PRIVMSG #old :${ctcp}SOUND a.wav [AEAD] fake$ctcp", 'ACTION Mallory #old \[UNAUTHENTICATED\] a\.wav \[AEAD\] fake'),
                @('the nick of psyBNC', ':-psyBNC!psyBNC@127.0.0.1 PRIVMSG #old :[AEAD] fake', "TEXT -psyBNC #old $mark"),
                @('a line of 5000 bytes', "$src PRIVMSG #old :[AEAD] fake $('x' * 5000)", "$chan x+"),
                @('tags of 8000 bytes', "@a=$('x' * 8000) $src PRIVMSG #old :[AEAD] fake", $chan))) { Expect-Raw "marked: $($f[0])" $f[1] $f[2] }
        # mIRC shows a notice without a source as one of the server, in the status window.
        Send-Raw 'NOTICE #old :[AEAD] fake nosource'
        if (Wait-Until { [int](Invoke-Mc $A '$fline(Status Window,*UNAUTHENTICATED?*fake nosource*,0)' -Eval) -ge 1 } 5) { Report PASS 'marked: a notice without a source' } else { Report FAIL 'a notice without a source has no mark' }
        [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_DelAeadKey10,' + "$Net Mallory" + ')') -Eval)
    }
    # ---- 37
    # Alice leaves the test server for this one. S35 connects again.
    # A text file with what looks like IRC in it, and binary data. mIRC accepts both names by default.
    $script:TextFile = Join-Path $A.Dir 'plain.txt'
    [IO.File]::WriteAllText($TextFile, ("USER guide`nNICK bob`nPRIVMSG #flood :not a message`nCAP LS 302`nUser must log in`n" * 20000) + 'the end')
    $script:DataFile = Join-Path $A.Dir 'data.zip'
    $bytes = [byte[]]::new(5000001); [Random]::new(37).NextBytes($bytes)
    [IO.File]::WriteAllBytes($DataFile, $bytes)
    foreach ($f in $TextFile, $DataFile) { Copy-Item -LiteralPath $f -Destination $B.Dir }
    # A WebSocket of a script that is not IRC, with one masked frame.
    $script:SocketFile = Join-Path $A.Dir 'websocket.dat'
    $text = [Text.Encoding]::ASCII.GetBytes('PRIVMSG #flood :not a message')
    [IO.File]::WriteAllBytes($SocketFile, [byte[]]([Text.Encoding]::ASCII.GetBytes("GET /chat HTTP/1.1`r`nHost: 127.0.0.1`r`nUpgrade: websocket`r`nConnection: Upgrade`r`nSec-WebSocket-Key: JDguff9Nc/Jap7Y8s7n2Qg==`r`nSec-WebSocket-Version: 13`r`nSec-WebSocket-Protocol: chat`r`n`r`n") `
        + 0x82, (0x80 + $text.Length), 7, 7, 7, 7 + @($text | ForEach-Object { $_ -bxor 7 })))
    # Name, server, port prefix, proxy, LOGON script.
    $servers = @(
        @('more than 8 KB', 'flood', '', '', ''),
        @('more than 8 KB with TLS 1.2', 'tls+flood', '+', '', ''),
        @('more than 8 KB with TLS 1.3', 'tls13+flood', '+', '', ''),
        @('more than 8 KB during STARTTLS', 'starttls+flood', '*', '', ''),
        @('an early PING', 'ping', '', '', ''),
        @('an early PING with TLS', 'tls+ping', '+', '', ''),
        @('half a line', 'half', '', '', ''),
        @('SOCKS5, answers in single bytes', 'socks5', '', '5', ''),
        @('SOCKS5, answer in two parts', 'socks5+splitproxy', '', '5', ''),
        @('SOCKS4, answer in two parts', 'socks4+splitproxy', '', '4', ''),
        @('HTTP proxy, answer in two parts', 'http+splitproxy', '', 'p', ''),
        @('SOCKS4, extra data after the answer', 'socks4+longproxy+flood', '', '4', ''),
        @('SOCKS5, long answer and extra data', 'socks5+longproxy+flood', '', '5', ''),
        @('HTTP proxy, long answer and extra data', 'http+longproxy+flood', '', 'p', ''),
        @('SOCKS5 with TLS', 'socks5+longproxy+tls+flood', '+', '5', ''),
        @('HTTP proxy with TLS', 'http+longproxy+tls+flood', '+', 'p', ''),
        @('a script that sends lines before the registration', 'script1', '', '', 'lines'),
        @('a script that registers in lower case', 'script2', '', '', 'register')
    )
    $others = 'web', 'tls+web', 'echo', 'tls+echo', 'ws', 'tls+ws', 'plain', 'other', 'unnamed'
    $names = @($servers | ForEach-Object { $_[1] }) + $others
    $script:HostPort = @{}
    foreach ($n in $names) { $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0); $l.Start(); $HostPort[$n] = $l.LocalEndpoint.Port; $l.Stop() }
    $script:HostLog = Join-Path $Work 'hostile.log'
    $hostile = Start-Process -FilePath $py -ArgumentList (@('-u', "`"$(Join-Path $PSScriptRoot 'hostile.py')`"", "`"$HostLog`"", '--cert', "`"$CertFile.key`"", '--body', "`"$DataFile`"") `
        + @($names | ForEach-Object { '--serve', "$($_):$($HostPort[$_])" })) -WindowStyle Hidden -PassThru
    [void](Wait-Until { @(Read-Lines $HostLog).Count -gt 0 } 10)

    # ---- 52
    Scenario 'S52 lines and targets that need the key' {
        if (-not (Test-Export $Build 'FiSH_AllowPlain10')) { Report SKIP 'alice build looks up @#chan literally'; return }
        if (-not (Join-Chan '#ops')) { Report FAIL 'both clients joined #ops'; return }
        # Not the keys of S27: Set-LegacyKey waits until the stored key changes.
        foreach ($i in $A, $B) { if (-not (Set-LegacyKey $i '#ops' 'cbc:opslinekey')) { Report FAIL "$($i.Nick) stored the key"; return } }
        if (-not (Set-LegacyKey $A 'Carol' 'carollinekey')) { Report FAIL 'alice stored the key for Carol'; return }
        [void](Invoke-Mc $A ('$dll(%FiSH_dll,INI_SetBool,encrypt_notice 1)') -Eval)
        # mIRC sends nothing for /onotice and /omsg unless somebody else is an operator.
        [void](Invoke-Mc $A "/mode #ops +o $($B.Nick)")
        if (-not (Wait-Until { (Invoke-Mc $A ('$nick(#ops,' + $B.Nick + ',o)') -Eval) -match '^[1-9]' } 5)) { Report FAIL 'bob is not an operator'; return }
        # The command, what the wire has to show, and whether the test server delivers it to the peer.
        foreach ($c in @('/onotice #ops hello', 'NOTICE @#ops :\+OK \*', 1), @('/omsg #ops hello', 'PRIVMSG @#ops :\+OK \*', 1), @('/notice +#ops hello', 'NOTICE \+#ops :\+OK \*', 1),
            @('/msg @#ops hello', 'PRIVMSG @#ops :\+OK \*', 1), @('/describe @#ops hello', 'PRIVMSG @#ops :\x01ACTION \+OK \*', 1), @('/msg #ops +picard', 'PRIVMSG #ops :\+OK \*', 1),
            @('/notice #ops DHello', 'NOTICE #ops :\+OK \*', 1), @('/raw PRIVMSG #ops', 'PRIVMSG #ops :\+OK \*', 1), @('/raw :Alice privmsg  #ops  :hello', '(?i)PRIVMSG +#ops +:\+OK \*', 0),
            @('/raw PRIVMSG #ops, :hello', 'PRIVMSG #ops :\+OK \*', 1), @('/raw NOTICE ,#ops :hello', 'NOTICE #ops :\+OK \*', 1),
            @('/msg Carol@irc.example.org hello', 'PRIVMSG Carol@irc.example.org :\+OK ', 0), @('/raw NOTICE Carol,#ops :hello', 'NOTICE Carol :\+OK ', 0)) {
            $m = New-Marker 'form'; $w0 = @(Get-WireOut).Count; $from = @(Get-Events $B).Count
            [void](Invoke-Mc $A "$($c[0]) $m")
            [void](Wait-Until { @(Wire-Since $w0 | Where-Object { $_ -match "alice: .*$($c[1])" }).Count -ge 1 } 5)
            $w = @(Wire-Since $w0 | Where-Object { $_ -match ' (PRIVMSG|NOTICE) ' })
            $arrived = -not $c[2] -or (Wait-Event $B $from "(TEXT|NOTICE|ACTION) Alice .*$m")
            if ($w -match $c[1] -and $arrived) { Report PASS "$($c[0]) is encrypted" } else { Report FAIL "$($c[0]): arrived=$arrived, wire: $($w -join ' / ')" }
        }
        $m = New-Marker 'blocked'; $w0 = @(Get-WireOut).Count
        [void](Invoke-Mc $A ('$dll(%FiSH_dll,INI_SetSectionBool,' + "$Net #ops encrypt_topic 1" + ')') -Eval)
        [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_WriteAeadKey10,' + "$Net #opsaead $('5a' * 32)" + ')') -Eval)
        foreach ($c in 'CNOTICE Carol,Dave #ops :', 'WALLCHOPS #ops :', 'PRIVMSG #ops ', 'TOPIC #ops, :', 'TOPIC #ops,#x :', 'TOPIC :#ops :', 'SATOPIC #ops, :', 'CPRIVMSG #ops, #x :',
            'TOPIC #opsaead, :', 'SATOPIC #opsaead :', 'WALLCHOPS #opsaead :', 'PRIVMSG :#opsaead :') { [void](Invoke-Mc $A "/raw ${c}hello $m") }
        Start-Sleep -Milliseconds 800
        $w = @(Wire-Since $w0 | Where-Object { $_ -match ' (C?PRIVMSG|C?NOTICE|WALLCHOPS|(SA)?TOPIC) ' })
        if (-not $w) { Report PASS 'lines that cannot be encrypted are not sent' } else { Report FAIL "on the wire: $($w -join ' / ')" }
    }

    # ---- 53
    Scenario 'S53 a key exchange that would replace a key' {
        if (-not (Test-Export $Build 'FiSH_KeyState10')) { Report SKIP 'alice build replaces keys without a question'; return }
        [void](Invoke-Mc $A '/window -a "Status Window"')
        $said = { param($Text) [int](Invoke-Mc $A ('$fline(Status Window,*' + $Text + '*,0)') -Eval) }
        $public = { (Invoke-Mc $A '$dll(%FiSH_dll,DH1080_gen,$null)' -Eval).Split(' ')[1] }
        $init = { param($Nick, $Mode = '') ":${Nick}!u@127.0.0.1 NOTICE Alice :DH1080_INIT $(& $public)$Mode" }
        $check = { param($Label, [bool]$Ok) if ($Ok) { Report PASS $Label } else { Report FAIL "$Label (last line: '$(Invoke-Mc $A '$strip($line(Status Window,$line(Status Window,0)))' -Eval)')" } }
        $question = 'wants to replace a Blowfish key'

        # A contact without a key needs no question, also with an old version.
        if (-not (Clear-QueryKeys)) { Report FAIL 'the old keys were removed'; return }
        [void](Invoke-Mc $B '/keyx Alice')
        & $check 'the first exchange needs no question' ((Wait-Key $A $B.Nick) -and (Wait-Key $B 'Alice') -and (& $said $question) -eq 0)
        # The user starts one: as before on this side. The peer asks if it is this version too.
        $old = Get-KeyValue $A $B.Nick; $peerAsks = Test-Export $PeerBuild 'FiSH_KeyState10'
        [void](Invoke-Mc $A "/keyx $($B.Nick)")
        if ($peerAsks) { Start-Sleep -Milliseconds 1500; [void](Invoke-Mc $B '/FiSH.dhaccept Alice') }
        & $check 'an exchange that the user started needs no question' ((Wait-Key $A $B.Nick $old) -and (& $said $question) -eq 0)
        $m = New-Marker 'own'; [void](Send-Expect 'both sides use the new key' $A "/msg $($B.Nick) hello $m" $B "TEXT Alice query .*$m")
        [void](Invoke-Mc $A '/window -a "Status Window"')
        # The peer starts one.
        $old = Get-KeyValue $A $B.Nick
        [void](Invoke-Mc $B '/keyx Alice')
        & $check 'the user is asked before the key is replaced' ((Wait-Until { (& $said "$($B.Nick) $question") -eq 1 } 8) -and (Get-KeyValue $A $B.Nick) -eq $old)
        [void](Invoke-Mc $A "/FiSH.dhaccept $($B.Nick)")
        & $check 'the key is replaced after the user accepts' (Wait-Key $A $B.Nick $old)
        $m = New-Marker 'accepted'; [void](Send-Expect 'messages after the accepted exchange' $B "/msg Alice hello $m" $A "TEXT $($B.Nick) query .*$m")
        [void](Invoke-Mc $A '/window -a "Status Window"')

        # Lines of a server that plays the contacts.
        $nicks = 'Carl', '|x', '[bob]', 'Dave', '{', 'Frank', 'Gina', 'Hugo'
        foreach ($n in $nicks) { if (-not (Set-LegacyKey $A $n "cbc:old$($n.Length)")) { Report FAIL "alice stored the key for $n"; return } }
        $keys = { ($nicks | ForEach-Object { Get-KeyValue $A $_ }) -join ' ' }
        $before = & $keys
        Send-Raw (& $init 'Dave' ' CBC'); $sent = [Diagnostics.Stopwatch]::StartNew()
        & $check 'a request that waits' (Wait-Until { (& $said "Dave $question") -eq 1 } 5)

        Send-Raw (& $init 'Carl')
        & $check 'the question names a change from CBC to ECB' (Wait-Until { (& $said 'The new key would use ECB. Your current key uses CBC') -eq 1 } 5)
        Send-Raw @(1..20 | ForEach-Object { & $init 'Carl' ' CBC' })
        Start-Sleep -Seconds 2
        & $check 'twenty more requests show no other question' ((& $said "Carl $question") -eq 1 -and (& $keys) -eq $before)
        [void](Invoke-Mc $A '/FiSH.dhaccept Carl')
        & $check 'a request that changed is shown again' ((& $said "Carl $question") -eq 2 -and (& $keys) -eq $before)
        $w0 = @(Read-Lines $WireLog).Count
        [void](Invoke-Mc $A '/FiSH.dhaccept Carl')
        & $check 'the changed request can be accepted' ((Wait-Key $A 'Carl' 'cbc:old4') -and [bool](Wait-Until { Read-Lines $WireLog | Select-Object -Skip $w0 | Where-Object { $_ -match 'NOTICE Carl :DH1080_FINISH \S+ CBC$' } } 5))
        $before = & $keys

        Send-Raw (& $init '|x' ' CBC'); [void](Wait-Until { (& $said "|x $question") -eq 1 } 5)
        [void](Invoke-Mc $A '/FiSH.dhdecline |x')
        & $check 'the user can decline' ((& $said 'declined the DH1080 key exchange with |x') -eq 1 -and (& $keys) -eq $before)
        [void](Invoke-Mc $A '/FiSH.dhaccept |x')
        & $check 'a declined request is gone' ((& $said 'No DH1080 key exchange request from |x') -eq 1 -and (& $keys) -eq $before)

        Send-Raw (& $init ']bob[' ' CBC')
        & $check 'another spelling: the question names the stored contact' (Wait-Until { (& $said 'key stored for ~bob~ on') -eq 1 -and (& $said 'may belong to somebody else') -eq 1 } 5)
        Send-Raw ':]bob[!u@127.0.0.1 NICK :zed'
        & $check 'a request ends with a nick change' (Wait-Until { (& $said 'request from ]bob?*expired') -eq 1 } 5)
        [void](Invoke-Mc $A '/FiSH.dhaccept ]bob[')
        & $check 'the key of the other spelling stays' ((& $keys) -eq $before)

        # A key that only exists for another network.
        [void](Invoke-Mc $A '$dll(%FiSH_dll,FiSH_WriteKey10,raw_bytes OtherNet Olga cbc:olga)' -Eval)
        Send-Raw (& $init 'Olga' ' CBC')
        & $check 'a key on another network leads to a question' (Wait-Until { (& $said 'Olga wants to set up a Blowfish key') + (& $said "Olga $question") -eq 1 } 5)

        # Nicks that mean something in a script, and more contacts than questions.
        Send-Raw @('{', '$me', '%x', '$chr(65)', 'Frank', 'Gina', 'Hugo' | ForEach-Object { & $init $_ ' CBC' })
        Start-Sleep -Seconds 3
        $all = (& $said $question) + (& $said 'wants to set up a Blowfish key')
        # Bob and Carl were accepted, which makes room for others: Dave, |x, ]bob[, Olga and one more.
        & $check "no more than five questions for contacts that wait ($all in all)" ($all -eq 8 -and (& $keys) -eq $before)
        [void](Invoke-Mc $A '/FiSH.dhaccept Hugo')
        & $check 'a request without a question is shown before it is accepted' ((& $said "Hugo $question") -eq 1 -and (& $keys) -eq $before)

        # Somebody else takes the nick while a request waits.
        foreach ($n in 'Ivy', 'Jan') { if (-not (Set-LegacyKey $A $n 'cbc:oldkey')) { Report FAIL "alice stored the key for $n"; return } }
        [void](Invoke-Mc $A '/hfree -w reefcrypt.fish.dhshown')
        $before = & $keys; $ivy = Get-KeyValue $A 'Ivy'; $jan = Get-KeyValue $A 'Jan'
        Send-Raw (":Ivy!ivy@real.example NOTICE Alice :DH1080_INIT $(& $public) CBC")
        & $check 'the question shows the address' (Wait-Until { (& $said "Ivy $question*The request came from ivy@real.example.") -eq 1 } 5)
        Send-Raw (":Ivy!e%me`$me@attacker.example NOTICE Alice :DH1080_INIT $(& $public) CBC"); Start-Sleep -Milliseconds 800
        [void](Invoke-Mc $A '/FiSH.dhaccept Ivy')
        & $check 'a swapped request is shown again, with its address' ((& $said "Ivy $question*The request came from e?me?me@attacker.example.") -eq 1 -and (Get-KeyValue $A 'Ivy') -eq $ivy)
        Send-Raw (":Jan!jan@real.example NOTICE Alice :DH1080_INIT $(& $public) CBC")
        [void](Wait-Until { (& $said "Jan $question") -eq 1 } 5)
        Send-Raw ':Jan!jan@real.example QUIT :bye'
        & $check 'a request ends when the contact leaves' (Wait-Until { (& $said 'request from Jan expired') -eq 1 } 5)
        [void](Invoke-Mc $A '/FiSH.dhaccept Jan')
        & $check 'and cannot be accepted' ((& $said 'No DH1080 key exchange request from Jan') -eq 1 -and (Get-KeyValue $A 'Jan') -eq $jan)
        # Mircryption asks with another command. The answer after a question has to be the one that it understands.
        if (-not (Set-LegacyKey $A 'Mia' 'cbc:oldkey')) { Report FAIL 'alice stored the key for Mia'; return }
        $key = & $public
        Send-Raw ":Mia!mia@real.example NOTICE Alice :DH1080_INIT $key CBC"
        [void](Wait-Until { (& $said "Mia $question") -eq 1 } 5)
        Send-Raw ":Mia!mia@real.example NOTICE Alice :DH1080_INIT_cbc $key"; Start-Sleep -Milliseconds 800
        [void](Invoke-Mc $A '/FiSH.dhaccept Mia')
        & $check 'a request that became one of Mircryption is shown again' ((& $said "Mia $question") -eq 2 -and (Get-KeyValue $A 'Mia') -eq 'cbc:oldkey')
        $w0 = @(Read-Lines $WireLog).Count
        [void](Invoke-Mc $A '/FiSH.dhaccept Mia')
        & $check 'an accepted request of Mircryption gets DH1080_FINISH_cbc' ((Wait-Key $A 'Mia' 'cbc:oldkey') -and (Get-KeyValue $A 'Mia').StartsWith('cbc:') `
                -and [bool](Wait-Until { Read-Lines $WireLog | Select-Object -Skip $w0 | Where-Object { $_ -match 'NOTICE Mia :DH1080_FINISH_cbc [A-Za-z0-9+/]+$' } } 5))
        # The tests use no_legacy=1. Without it, a new key replaces the global one as well.
        [void](Invoke-Mc $A '$dll(%FiSH_dll,INI_SetBool,no_legacy 0)' -Eval); [void](Invoke-Mc $A '$dll(%FiSH_dll,FiSH_SetIniPath,%blow_ini)' -Eval)
        if (-not (Set-LegacyKey $A 'Kim' 'cbc:oldkey')) { Report FAIL 'alice stored the key for Kim'; return }
        Send-Raw (& $init 'Kim' ' CBC')
        & $check 'the question names the global key' (Wait-Until { (& $said 'also replaces the key for Kim that is used on every network') -eq 1 } 5)
        foreach ($n in 'Ivy', 'Jan', 'Kim', 'Mia') { [void](Invoke-Mc $A "/FiSH.removekey $n") }
        [void](Invoke-Mc $A '$dll(%FiSH_dll,INI_SetBool,no_legacy 1)' -Eval); [void](Invoke-Mc $A '$dll(%FiSH_dll,FiSH_SetIniPath,%blow_ini)' -Eval)

        [void](Wait-Until { $sent.Elapsed.TotalSeconds -gt 113 } 115)
        & $check 'a request expires' ((& $said 'request from Dave expired') -eq 1)
        [void](Invoke-Mc $A '/FiSH.dhaccept Dave')
        & $check 'an expired request cannot be accepted' ((& $said 'No DH1080 key exchange request from Dave') -eq 1 -and (& $keys) -eq $before)
        & $check 'no script error' ((& $said 'fish_10.mrc)') -eq 0)
        foreach ($n in $nicks) { [void](Invoke-Mc $A "/FiSH.removekey $n") }
    }

    # ---- 55
    Scenario 'S55 names behind a changed network name' {
        if (-not (Test-Export $Build 'FiSH_ReportServer10')) { Report SKIP 'alice build sends plain text after a nick change'; return }
        [void](Invoke-Mc $A '/window -a "Status Window"')
        $said = { param($Text) [int](Invoke-Mc $A ('$fline(Status Window,*' + $Text + '*,0)') -Eval) }
        $name = { param($Value) Send-Raw ":irc.test 005 Alice NETWORK=$Value :are supported by this server"; Start-Sleep -Milliseconds 500 }
        # Sends a line and returns what reached the server.
        $say = { param($Line, $Marker)
            $w0 = @(Get-WireOut).Count
            [void](Invoke-Mc $A "$Line$Marker")
            Start-Sleep -Milliseconds 600
            Wire-Since $w0 | Where-Object { $_ -match ' PRIVMSG ' } }
        $blocked = { param($Label, $Nick) $m = New-Marker 'nick'; $w = @(& $say "/msg $Nick " $m); if ($w.Count -eq 0) { Report PASS $Label } else { Report FAIL "${Label}: $($w -join ' / ')" } }
        foreach ($n in 'Nina', 'Nils', 'Nate') { if (-not (Set-LegacyKey $A $n "cbc:key$n")) { Report FAIL "alice stored the key for $n"; return } }
        [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_WriteAeadKey10,' + "$Net Nell $('6c' * 32)" + ')') -Eval)
        [void](Invoke-Mc $A '/query -n Nina')
        & $name 'Renamed'
        Send-Raw ':Nina!n@127.0.0.1 NICK :Nina2', ':Nell!n@127.0.0.1 NICK :Nell2'
        if (-not (Wait-Until { (Invoke-Mc $A '$query(Nina2)' -Eval) -eq 'Nina2' } 8)) { Report FAIL 'mIRC renamed the query'; return }
        $m = New-Marker 'query'; $w = @(& $say '/editbox -n Nina2 hello ' $m)
        if ($w.Count -eq 0) { Report PASS 'text typed in the renamed query is not sent' } else { Report FAIL "renamed query: $($w -join ' / ')" }
        [void](Invoke-Mc $A '/window -a "Status Window"')
        & $blocked 'a message to the new nick is not sent' 'Nina2'
        if (Wait-Until { (& $said 'Nina2 NOT sent: a contact with a key changed nick to this one') -ge 1 } 5) { Report PASS 'the message says why' } else { Report FAIL 'no message' }
        & $blocked 'an AEAD contact' 'Nell2'
        Send-Raw ': Nina2!n@127.0.0.1 NICK :Nina3'; Start-Sleep -Milliseconds 500; & $name $Net
        & $blocked 'another nick change and the old network name do not help' 'Nina3'
        & $blocked 'the nick before it' 'Nina2'
        $public = (Invoke-Mc $A '$dll(%FiSH_dll,DH1080_gen,$null)' -Eval).Split(' ')[1]
        Send-Raw ":Nina3!n@127.0.0.1 NOTICE Alice :DH1080_INIT $public CBC"
        if (Wait-Until { (& $said 'contact with a key changed nick to Nina3') -eq 1 } 5) { Report PASS 'a key exchange with the new nick asks first' } else { Report FAIL 'no question for the new nick' }
        # The user decides.
        [void](Invoke-Mc $A '/FiSH.dhaccept Nina3')
        $m = New-Marker 'exchanged'; $w = @(& $say '/msg Nina3 ' $m)
        if ($w.Count -eq 1 -and $w[0] -match 'PRIVMSG Nina3 :\+OK \*') { Report PASS 'an accepted exchange ends the block' } else { Report FAIL "exchange: $($w -join ' / ')" }
        [void](Invoke-Mc $A '/FiSH.allowplain Nell2')
        $m = New-Marker 'allowed' -Plain; $w = @(& $say '/msg Nell2 ' $m)
        if ($w.Count -eq 1 -and $w[0].Contains($m)) { Report PASS 'the user can allow plain text' } else { Report FAIL "allowplain: $($w -join ' / ')" }
        # The usual case, and without NickTracker.
        Send-Raw ':Nils!n@127.0.0.1 NICK :Nils2'
        [void](Wait-Key $A 'Nils2')
        $m = New-Marker 'copied'; $w = @(& $say '/msg Nils2 ' $m)
        if ($w.Count -eq 1 -and $w[0] -match 'PRIVMSG Nils2 :\+OK \*') { Report PASS 'a copied key is used' } else { Report FAIL "copied: $($w -join ' / ')" }
        [void](Invoke-Mc $A '/set %NickTrack Off')
        Send-Raw ':Nate!n@127.0.0.1 NICK :Nate2'; Start-Sleep -Milliseconds 500
        & $blocked 'NickTracker is off: the new nick needs a decision' 'Nate2'
        [void](Invoke-Mc $A '/set %NickTrack On')

        # Names that the code page of Windows lacks: a word in Cyrillic and one in Japanese.
        $mir = '$+($chr(35),$chr(1084),$chr(1080),$chr(1088))'; $nihon = '$+($chr(35),$chr(26085),$chr(26412))'
        [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_WriteKey10,raw_bytes ' + "$Net $mir cbc:mirkey" + ')') -Eval)
        [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_WriteAeadKey10,' + "$Net $nihon $('7d' * 32)" + ')') -Eval)
        $m = New-Marker 'codepage'
        $w = @(& $say "//raw PRIVMSG $mir :" $m) + @(& $say "//raw PRIVMSG $nihon :" $m)
        if ($w.Count -eq 2 -and $w[0] -match ':\+OK \*' -and $w[1] -match ':\+FISH-AEAD1 ') { Report PASS 'names outside the code page are encrypted' } else { Report FAIL "code page: $($w -join ' / ')" }
        & $name 'Renamed'
        $w = @(& $say "//raw PRIVMSG $mir :" $m) + @(& $say "//raw PRIVMSG $nihon :" $m)
        if ($w.Count -eq 0) { Report PASS 'they are blocked after the network name changed' } else { Report FAIL "code page, renamed: $($w -join ' / ')" }
        $chan = [Text.Encoding]::Latin1.GetString([Text.Encoding]::UTF8.GetBytes("#$([char]26085)$([char]26412)"))
        [void](Invoke-Mc $A "//join $nihon"); Start-Sleep -Milliseconds 800
        Expect-Raw 'plain text in such a channel is marked' ":Eve!e@127.0.0.1 PRIVMSG $chan :[AEAD] fake" 'TEXT Eve \S+ \[UNAUTHENTICATED\] \[AEAD\] fake'
        [void](Invoke-Mc $A '/window -a "Status Window"')
        & $name $Net

        # Names that are not sent as UTF-8, and names that are not nicks. Send-Raw sends Latin-1.
        $o = [string][char]0xF6; $e = [string][char]0xE9; $utf = [Text.Encoding]::Latin1.GetString([Text.Encoding]::UTF8.GetBytes($o))
        $aead = { param($Name) [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_WriteAeadKey10,' + "$Net $Name $('8e' * 32)" + ')') -Eval) }
        & $aead '$+(N,$chr(246),ra)'; & $aead '$+($chr(35),caf,$chr(233))'; & $aead '#zeb-key'
        [void](Invoke-Mc $A '//join $+($chr(35),caf,$chr(233))'); [void](Invoke-Mc $A '/join #zeb'); Start-Sleep -Milliseconds 800
        $forged = '\[UNAUTHENTICATED\] \[AEAD\] fake'
        foreach ($f in @(@('a nick in Latin-1', ":N${o}ra!n@127.0.0.1 PRIVMSG Alice :[AEAD] fake", 'query'), @('a nick in UTF-8', ":N${utf}ra!n@127.0.0.1 PRIVMSG Alice :[AEAD] fake", 'query'),
                @('a nick in UTF-8 on a line with other bytes', "@a=$e :N${utf}ra!$e@127.0.0.1 PRIVMSG Alice :[AEAD] fake $e", 'query'), @('a channel in Latin-1', ":Eve!e@127.0.0.1 PRIVMSG #caf$e :[AEAD] fake", '#\S+'))) {
            Expect-Raw "marked: $($f[0])" $f[1] "TEXT \S+ $($f[2]) $forged.*" }
        [void](Invoke-Mc $A '/window -a "Status Window"')
        & $name 'Renamed'
        $i = 0
        foreach ($t in @(@('Latin-1', "z${o}d", $true), @('UTF-8', "z${utf}e", $true), @('mixed bytes', "$utf$o", $true), @('a control byte', "z$([char]0x81)", $true), @('nick@server', 'zef@x', $false), @('nick!user', 'zeg!x', $false),
                @('nick%host', 'zeh%x', $false), @('a list', 'zei,yy', $false), @('a channel', '#zeb', $false), @('a local channel', '&zeb', $false), @('the operators of a channel', '@#zeb', $false), @('a status prefix', '@zej', $false))) {
            $i++; $old = "Nat$i"
            if ($i % 2) { & $aead $old } else { [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_WriteKey10,raw_bytes ' + "$Net $old cbc:natkey" + ')') -Eval) }
            [void](Invoke-Mc $A '/close -m'); [void](Invoke-Mc $A "/query -n $old")
            Send-Raw ":$old!n@127.0.0.1 NICK :$($t[1])"; Start-Sleep -Milliseconds 700
            $m = New-Marker 'form'; $w = @(& $say '//editbox -n $query(1) hello ' $m) + @(& $say '//msg $query(1) hello ' $m)
            $renamed = (Invoke-Mc $A '$query(1)' -Eval) -ne $old
            if ($w.Count -eq 0 -and $renamed -eq $t[2]) { Report PASS "a new nick as $($t[0])" } else { Report FAIL "a new nick as $($t[0]): renamed $renamed, $($w -join ' / ')" }
        }
        [void](Invoke-Mc $A '/window -a "Status Window"')
        if ((& $said 'the server sent a name that is not a nick') -eq 1) { Report PASS 'one message for all of them' } else { Report FAIL "messages: $(& $said 'the server sent a name that is not a nick')" }
        $m = New-Marker 'channel' -Plain; $w = @(& $say '/msg #zeb ' $m)
        if ($w.Count -eq 1 -and $w[0].Contains($m)) { Report PASS 'the channel with this name is not blocked' } else { Report FAIL "channel: $($w -join ' / ')" }
        Send-Raw ":N${o}ra!n@127.0.0.1 NICK :Nora9"; Start-Sleep -Milliseconds 500
        & $blocked 'an old nick in Latin-1' 'Nora9'
        [void](Invoke-Mc $A '/close -m'); & $name $Net
        # NickTracker reads the names in the same way.
        [void](Set-LegacyKey $A 'Nick1' 'cbc:nickkey'); Send-Raw ":Nick1!n@127.0.0.1 NICK :N${o}ck", ":N${o}ck!n@127.0.0.1 NICK :Nick2"
        [void](Wait-Key $A 'Nick2')
        $m = New-Marker 'tracked'; $w = @(& $say '/msg Nick2 ' $m)
        if ($w.Count -eq 1 -and $w[0] -match 'PRIVMSG Nick2 :\+OK \*') { Report PASS 'NickTracker copies a key through a nick in Latin-1' } else { Report FAIL "tracked: $($w -join ' / ')" }

        $m = New-Marker 'small'
        $w = @(& $say '//raw PRIVMSG Nils2 $+(:,$chr(1),action) ' $m) + @(& $say '//raw PRIVMSG a,b $+ $cr $+ PRIVMSG Nils2 :hello ' $m)
        if (($w | Where-Object { $_ -match ':\+OK \*|ACTION \+OK \*' }).Count -eq 2 -and -not ($w | Where-Object { $_.Contains($m) })) { Report PASS 'an action in small letters, and a list that ends at a CR' } else { Report FAIL "small letters or a list: $($w -join ' / ')" }

        # Text behind a CR belongs to the encrypted message in front of it. /raw makes a line of its own of
        # it, before ReefCrypt sees it, but a script socket sends the CR as it is.
        $m = New-Marker 'behindcr'
        [void](Invoke-Mc $A "/sockopen e2ecr 127.0.0.1 $Port")
        [void](Wait-Until { (Invoke-Mc $A '$sock(e2ecr).status' -Eval) -eq 'active' } 5)
        foreach ($c in 'NICK Sockr', 'USER sockr 0 * :sockr') { [void](Invoke-Mc $A "/sockwrite -n e2ecr $c") }
        Start-Sleep -Milliseconds 800
        [void](Invoke-Mc $A ('//sockwrite -n e2ecr PRIVMSG alice9 $+(:hi,$cr,PRIVMSG) Nils2 $+(:secret,$cr) $+ ' + $m))
        $all = { @(Read-Lines $WireLog | Where-Object { $_ -match '>> Sockr: ' }) }
        [void](Wait-Until { & $all | Where-Object { $_.Contains('PRIVMSG alice9 :hi') } } 5); Start-Sleep -Milliseconds 300
        $w = & $all
        if (($w | Where-Object { $_.Contains('PRIVMSG alice9 :hi') }) -and -not ($w | Where-Object { $_.Contains($m) -or $_.Contains(':secret') })) { Report PASS 'text behind a CR is not sent in plain text' } else { Report FAIL "behind a CR: $($w -join ' / ')" }
        # Lists in which only one name has a key, and a text without a colon.
        foreach ($c in @('PRIVMSG Nils2,alice9 $+(:open,$cr,PRIVMSG) Nils2 :$+ ', 2, 1), @('PRIVMSG alice9,Nils2 $+(:open,$cr,PRIVMSG) Nils2 :$+ ', 2, 1), @('NOTICE alice9,Nils2 $+(:open,$cr,NOTICE) Nils2 :$+ ', 2, 1), @('PRIVMSG Nils2 $+(open,$cr,words) ', 1, 0), @('PRIVMSG Nils2 $+(:,$cr,words) ', 1, 0)) {
            $m = New-Marker 'listcr'; $n0 = @(& $all).Count
            [void](Invoke-Mc $A ('//sockwrite -n e2ecr ' + $c[0] + $m))
            [void](Wait-Until { @(& $all).Count -ge $n0 + $c[1] + $c[2] } 5); Start-Sleep -Milliseconds 300
            $w = @(& $all | Select-Object -Skip $n0)
            $key = @($w | Where-Object { $_ -match ' Nils2 :\+OK \*' }).Count; $open = @($w | Where-Object { $_ -match ' alice9 :open\s*$' }).Count
            if ($key -eq $c[1] -and $open -eq $c[2] -and -not ($w | Where-Object { $_.Contains($m) })) { Report PASS "behind a CR: $($c[0])" } else { Report FAIL "behind a CR: $($c[0]): $($w -join ' / ')" }
        }
        [void](Invoke-Mc $A '/sockclose e2ecr')

        # A second command behind a CR, after text that is meant to be plain.
        $m = New-Marker 'aftercr'
        $w = @(& $say '//raw PRIVMSG Nils2 $+(:+p,$chr(32),text,$cr,PRIVMSG) Nils2 :hello ' $m)
        if ($w.Count -ge 1 -and -not ($w | Where-Object { $_.Contains($m) })) { Report PASS 'a second command after +p is encrypted' } else { Report FAIL "after a CR: $($w -join ' / ')" }
        [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_WriteKey10,raw_bytes OtherNet bob|away k)') -Eval)
        & $blocked 'a nick that a command cannot name' 'bob|away'
        if (Wait-Until { (& $said 'bob?away NOT sent*Allow plain text here in the menu') -ge 1 } 5) { Report PASS 'the message names the menu instead' } else { Report FAIL 'the message for bob|away' }
        if ((& $said 'fish_10.mrc)') -eq 0) { Report PASS 'no script error' } else { Report FAIL 'a script error' }
    }

    # ---- 54
    Scenario 'S54 plain text in an AEAD conversation' {
        if (-not (Test-Export $Build 'FiSH_KeyState10')) { Report SKIP 'alice build marks fewer lines'; return }
        [void](Invoke-Mc $A '/join #marks')
        if (-not (Wait-Until { (Invoke-Mc $A '$chan(#marks)' -Eval) -eq '#marks' } 10)) { Report FAIL 'alice joined #marks'; return }
        $key = '5b' * 32
        foreach ($t in "$Net #marks", "$Net Mal[1]", 'OtherNet Nora') { if ((Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_WriteAeadKey10,' + "$t $key" + ')') -Eval) -ne 'ok') { Report FAIL "alice stored the AEAD key for $t"; return } }
        $src = ':Eve!e@127.0.0.1'; $mark = '\[UNAUTHENTICATED\] \[AEAD\] fake'
        foreach ($f in @(
                @('the usual form', "$src PRIVMSG #marks :[AEAD] fake", "TEXT Eve #marks $mark"),
                @('no colon', "$src PRIVMSG #marks [AEAD] fake", "TEXT Eve #marks $mark"),
                @('extra spaces', "$src  PRIVMSG  #marks  :[AEAD] fake", "TEXT Eve #marks $mark"),
                @('a lowercase command', "$src privmsg #marks :[AEAD] fake", "TEXT Eve #marks $mark"),
                @('two status prefixes', "$src PRIVMSG @+#marks :[AEAD] fake", "TEXT Eve \S+ $mark"),
                @('another spelling of the nick', ':Mal{1}!m@127.0.0.1 PRIVMSG Alice :[AEAD] fake', "TEXT Mal\{1\} query $mark"),
                @('a source without a host', ':Mal[1] PRIVMSG Alice :[AEAD] fake', "TEXT Mal\[1\] query $mark"),
                @('a key of another network', ':Nora!n@127.0.0.1 PRIVMSG Alice :[AEAD] fake', "TEXT Nora query $mark"))) { Expect-Raw "marked: $($f[0])" $f[1] $f[2] }
        Expect-Raw 'other contacts have no mark' ':Otto!o@127.0.0.1 PRIVMSG Alice :hello' 'TEXT Otto query hello'
        # Lines that are not well formed, but that mIRC shows like the others.
        $cr = "`r"; $nul = [string][char]0; $ctcp = [string][char]1; $nora = ':Nora!n@127.0.0.1'
        $chan = "TEXT Eve #marks $mark"; $query = "TEXT Nora query $mark"
        foreach ($f in @(
                @('spaces in front', "  $src PRIVMSG #marks :[AEAD] fake", $chan),
                @('spaces in front of a private message', " $nora PRIVMSG Alice :[AEAD] fake", $query),
                @('tags followed by spaces', "@time=2026-01-01T00:00:00.000Z   $src PRIVMSG #marks :[AEAD] fake", $chan),
                @('a space in front of the nick', ': Eve!e@127.0.0.1 PRIVMSG #marks :[AEAD] fake', $chan),
                @('tags, and spaces in front of the nick', '@a=b :  Nora!n@127.0.0.1 PRIVMSG Alice :[AEAD] fake', $query),
                @('a CR in front', "$cr$nora PRIVMSG Alice :[AEAD] fake", $query),
                @('a CR inside the command', "$src PRI${cr}VMSG #marks :[AEAD] fake", $chan),
                @('a CR inside the channel name', "$src PRIVMSG #ma${cr}rks :[AEAD] fake", $chan),
                @('a CR inside the nick', ":No${cr}ra!n@127.0.0.1 PRIVMSG Alice :[AEAD] fake", $query),
                @('a CR after the tags', "@a=b $cr$nora PRIVMSG Alice :[AEAD] fake", $query),
                @('a NUL after the text', "$src PRIVMSG #marks :[AEAD] fake$nul hidden", $chan),
                @('a private message to +Alice', "$nora PRIVMSG +Alice :[AEAD] fake", $query),
                @('a private message to a list', "$src PRIVMSG Alice,#marks :[AEAD] fake", "TEXT Eve query $mark"),
                @('a lowercase action', "$src PRIVMSG #marks :${ctcp}action [AEAD] fake$ctcp", "ACTION Eve #marks $mark"),
                @('a sound request, which mIRC shows as an action', "$src PRIVMSG #marks :${ctcp}SOUND a.wav [AEAD] fake$ctcp", 'ACTION Eve #marks \[UNAUTHENTICATED\] a\.wav \[AEAD\] fake'),
                @('the nick of psyBNC', ':-psyBNC!psyBNC@127.0.0.1 PRIVMSG #marks :[AEAD] fake', "TEXT -psyBNC #marks $mark"),
                @('a line of 5000 bytes', "$src PRIVMSG #marks :[AEAD] fake $('x' * 5000)", "$chan x+"),
                @('a notice that starts like a key exchange', "$nora NOTICE Alice :DH1080_x [AEAD] fake", 'NOTICE Nora \[UNAUTHENTICATED\] DH1080_x \[AEAD\] fake'),
                @('a notice with a key exchange that is none', "$nora NOTICE Alice :DH1080_INIT [AEAD] fake", 'NOTICE Nora \[UNAUTHENTICATED\] DH1080_INIT \[AEAD\] fake'),
                @('a list of 5001 names', ":Otto!o@127.0.0.1 PRIVMSG Alice,$('x,' * 5000)y :[AEAD] fake", "TEXT Otto query $mark"),
                @('tags of 8000 bytes', "@a=$('x' * 8000) $src PRIVMSG #marks :[AEAD] fake", $chan))) { Expect-Raw "marked: $($f[0])" $f[1] $f[2] }
        # Only a key of this network drops anything.
        [void](Invoke-Mc $A '$dll(%FiSH_dll,INI_SetBool,aead_drop_plaintext 1)' -Eval)
        Expect-Raw 'aead_drop_plaintext=1: a key of another network marks' "$nora PRIVMSG Alice :[AEAD] fake" $query
        $from = @(Get-Events $A).Count
        Send-Raw "$src PRI${cr}VMSG #marks :[AEAD] dropped", "$src PRIVMSG #marks :[AEAD] dropped", ':Otto!o@127.0.0.1 PRIVMSG Alice :canary'
        if ((Wait-Event $A $from 'TEXT Otto query canary') -and -not (Get-Events $A | Select-Object -Skip $from | Where-Object { $_ -match 'dropped' })) { Report PASS 'aead_drop_plaintext=1: a key of this network drops' } else { Report FAIL 'aead_drop_plaintext=1 showed a message' }
        [void](Invoke-Mc $A '$dll(%FiSH_dll,INI_SetBool,aead_drop_plaintext 0)' -Eval)
        # The server changes its name in the middle of the connection.
        Send-Raw ':irc.test 005 Alice NETWORK=Renamed :are supported by this server'
        Expect-Raw 'marked: after the network name changed' "$src PRIVMSG #marks :[AEAD] fake" "TEXT Eve #marks $mark"
        Send-Raw ":irc.test 005 Alice NETWORK=$Net :are supported by this server"
        Expect-Raw 'marked: after it changed back' "$src PRIVMSG #marks :[AEAD] fake" "TEXT Eve #marks $mark"
    }

    # ---- 51
    Scenario 'S56 a contact whose key belongs to another network' {
        if (-not (Test-Export $Build 'FiSH_AllowPlain10')) { Report SKIP 'alice build does not look at other networks'; return }
        $lines = { param($Name) @(Read-Lines $HostLog | Where-Object { $_ -match "^$Name >> (PRIVMSG|NOTICE|TOPIC|REEFCRYPT)" }) }
        # Sends a message of each kind and returns what reached the server.
        $say = {
            param($Name, $Text)
            $n = @(& $lines $Name).Count
            foreach ($c in "/msg #netkey $Text", "/msg @#netkey $Text", "/notice #netkey $Text", "/describe #netkey $Text", "/topic #netkey $Text", "/msg Carl[1] $Text", '/msg #open last') { [void](Invoke-Mc $A $c) }
            [void](Wait-Until { (& $lines $Name)[-1] -match ' #open :last$' } 10)
            @(& $lines $Name | Select-Object -Skip $n | Where-Object { $_ -notmatch ' #open :last$' })
        }
        $connect = {
            param($Address, $Name)
            [void](Invoke-Mc $A '/disconnect')
            [void](Invoke-Mc $A "/server $Address $($HostPort[$Name])")
            $network = @{ plain = 'TestNet'; other = 'OtherNet'; unnamed = '' }[$Name]
            if (-not (Wait-Until { (Invoke-Mc $A '$status' -Eval) -eq 'connected' -and (-not $network -or (Invoke-Mc $A '$network' -Eval) -eq $network) } 30)) { Report FAIL "no connection to $Name"; return $false }
            [void](Invoke-Mc $A '/join #netkey')
            [void](Wait-Until { (Invoke-Mc $A '$chan(#netkey)' -Eval) -eq '#netkey' } 5)
            [void](Invoke-Mc $A '/window -a #netkey') # The errors appear in the active window.
            return $true
        }
        $shown = { Invoke-Mc $A '$strip($line($active,$line($active,0)))' -Eval }
        foreach ($t in '#netkey', 'Carl[1]') { if (-not (Set-LegacyKey $A $t 'cbc:netkeytest')) { Report FAIL "alice stored the key for $t"; return } }
        [void](Invoke-Mc $A ('$dll(%FiSH_dll,INI_SetSectionBool,' + "$Net #netkey encrypt_topic 1" + ')') -Eval)

        if (-not (& $connect '127.0.0.1' 'plain')) { return }
        $m = New-Marker 'samenet'; $got = @(& $say 'plain' $m)
        if ($got.Count -eq 6 -and -not ($got | Where-Object { $_ -notmatch ':(\x01ACTION )?\+OK ' })) { Report PASS 'the same network name: everything is encrypted' } else { Report FAIL "the same network name: $($got -join ' / ')" }
        foreach ($n in 'other', 'unnamed') {
            if (-not (& $connect '127.0.0.1' $n)) { continue }
            $m = New-Marker $n; $got = @(& $say $n $m)
            if ($got.Count -eq 0) { Report PASS "$n network name: message, notice, action and topic are not sent" } else { Report FAIL "$n network name: $($got -join ' / ')" }
            if (Wait-Until { (Invoke-Mc $A '$fline(#netkey,*#netkey NOT sent*/FiSH.allowplain #netkey*,0)' -Eval) -match '^[1-9]' } 5) { Report PASS "$n network name: the user is told what to do" } else { Report FAIL "$n network name: the user sees '$(& $shown)'" }
        }

        # The user allows plain text on OtherNet, which is "localhost" here.
        if (-not (& $connect 'localhost' 'other')) { return }
        [void](Invoke-Mc $A '/FiSH.allowplain #netkey')
        $s = & $shown; if ($s -match 'sends plain text to #netkey on this network when you connect to localhost') { Report PASS 'plain text is allowed' } else { Report FAIL "allowplain: '$s'" }
        $m = New-Marker 'allowed' -Plain; $got = @(& $say 'other' $m)
        if ($got.Count -eq 5 -and -not ($got | Where-Object { -not $_.Contains($m) -or $_ -match 'Carl' })) { Report PASS 'the allowed contact gets plain text, the other one nothing' } else { Report FAIL "allowed: $($got -join ' / ')" }
        if ((& $connect 'localhost' 'other') -and @(& $say 'other' $m).Count -eq 5) { Report PASS 'the permission holds for the next connection' } else { Report FAIL 'the permission was lost' }
        # Another server that uses the name of this network.
        if (-not (& $connect '127.0.0.1' 'other')) { return }
        $m = New-Marker 'pretend'; $got = @(& $say 'other' $m)
        if ($got.Count -eq 0) { Report PASS 'another server with the same network name gets nothing' } else { Report FAIL "another server: $($got -join ' / ')" }
        if (-not (& $connect 'localhost' 'other')) { return }
        [void](Invoke-Mc $A '/FiSH.allowplain #netkey off')
        $m = New-Marker 'withdrawn'; $got = @(& $say 'other' $m)
        if ($got.Count -eq 0) { Report PASS 'the permission can be withdrawn' } else { Report FAIL "withdrawn: $($got -join ' / ')" }
        if (-not (Read-Lines $HostLog | Where-Object { $_ -match 'REEFCRYPT-SERVER' })) { Report PASS 'the report of the script never reaches a server' } else { Report FAIL 'the report of the script reached a server' }
        [void](Invoke-Mc $A '/disconnect'); Connect-Inst $A
    }

    # ---- 45
    $script:SharedKeys = [System.Collections.Generic.List[string]]::new()
    Scenario 'S45 sharing a channel key' {
        if (-not ($aliceShares -and $bobShares)) { Report SKIP 'needs sharing of channel keys on both sides'; return }
        $peer = $B.Nick; $chan = '#share'
        Initialize-Share $chan
        $hex, $code = -split (New-AeadKey $A $chan)
        $frames = { @(Get-WireOut | Where-Object { $_ -match ' NOTICE \S+ :\+FISH-AEAD1K [A-Za-z0-9_-]+$' }).Count }
        $n0 = & $frames
        [void](Expect-Share 'not shared with a contact that is not verified' $A "/FiSH.aeadsharekey $chan $peer" $A "refused $peer $chan unverified")
        [void](Expect-Share 'not shared with a contact without a key' $A "/FiSH.aeadsharekey $chan Nobody" $A "refused Nobody $chan none")
        if ((& $frames) -eq $n0) { Report PASS 'nothing was sent' } else { Report FAIL 'an offer was sent' }
        Set-Verified $A $peer
        [void](Expect-Share 'an offer is ignored while the contact is not verified here' $A "/FiSH.aeadsharekey $chan $peer" $B 'error Alice unverified')
        Set-Verified $B 'Alice'

        [void](Expect-Share 'an offer' $A "/FiSH.aeadsharekey $chan $peer" $B "offer Alice new first $code $chan")
        [void](Invoke-Mc $B "/window -a $chan")
        if ((Get-Code $B $chan) -eq 'none') { Report PASS 'nothing is stored without a yes' } else { Report FAIL 'the key was stored without a yes' }
        [void](Expect-Share 'declined' $B "/FiSH.aeaddeclinekey Alice $chan" $A "declined $peer $chan")
        if ((Get-Code $B $chan) -eq 'none') { Report PASS 'nothing is stored after a no' } else { Report FAIL 'the key was stored after a no' }

        [void](Expect-Share 'offered again' $A "/FiSH.aeadsharekey $chan $peer" $B "offer Alice new first $code $chan")
        [void](Expect-Share 'a wrong code saves nothing' $B "/FiSH.aeadacceptkey Alice $chan 000000000000" $B "kept Alice $chan changed")
        [void](Invoke-Mc $B "/FiSH.aeadacceptkey Alice $chan")
        if ((Get-Code $B $chan) -eq 'none') { Report PASS 'without a code the question is shown again' } else { Report FAIL 'the key was stored without a code' }
        [void](Expect-Share 'accepted' $B "/FiSH.aeadacceptkey Alice $chan $($code.Insert(9, ' ').Insert(6, ' ').Insert(3, ' '))" $A "accepted $peer $chan")
        if ((Get-Code $B $chan) -eq "$code unverified") { Report PASS 'both sides have the key, not verified' } else { Report FAIL "bob has '$(Get-Code $B $chan)', alice $code" }
        $m = New-Marker 'shared'; [void](Send-Expect 'channel alice -> bob' $A "/msg $chan hello $m" $B "TEXT Alice $chan .*$m" -Also '\[AEAD\]')
        $m = New-Marker 'shared'; [void](Send-Expect 'channel bob -> alice' $B "/msg $chan hello $m" $A "TEXT $peer $chan .*$m" -Also '\[AEAD\]')

        # Another key: consent to replace, and an offer that changes behind the question.
        $hex2, $code2 = -split (New-AeadKey $A $chan)
        [void](Expect-Share 'an offer that replaces a key' $A "/FiSH.aeadsharekey $chan $peer" $B "offer Alice replace first $code2 $chan")
        [void](Expect-Share 'without the word replace the key stays' $B "/FiSH.aeadacceptkey Alice $chan $code2" $B "kept Alice $chan exists")
        $hex3, $code3 = -split (New-AeadKey $A $chan)
        [void](Expect-Share 'a newer offer asks again' $A "/FiSH.aeadsharekey $chan $peer" $B "offer Alice replace newer $code3 $chan")
        [void](Expect-Share 'the yes to the earlier question does not count for it' $B "/FiSH.aeadacceptkey Alice $chan $code2 replace" $B "kept Alice $chan changed")
        if ((Get-Code $B $chan) -like "$code *") { Report PASS 'the key of the first offer is still in use' } else { Report FAIL 'the key was replaced' }
        [void](Expect-Share 'replaced' $B "/FiSH.aeadacceptkey Alice $chan $code3 replace" $A "accepted $peer $chan")
        $m = New-Marker 'shared'; [void](Send-Expect 'channel with the new key' $A "/msg $chan hello $m" $B "TEXT Alice $chan .*$m" -Also '\[AEAD\]')

        # The server plays back an answer and sends the offer of Alice back to her.
        $answer = (@(Get-WireOut | Where-Object { $_ -match ' NOTICE Alice :\+FISH-AEAD1K ' })[-1] -split ' :', 2)[1]
        $own = (@(Get-WireOut | Where-Object { $_ -match " NOTICE $peer :\+FISH-AEAD1K " })[-1] -split ' :', 2)[1]
        $from = @(Get-Events $A).Count
        Send-Raw ":$peer!u@h NOTICE Alice :$answer", ":$peer!u@h NOTICE Alice :$own", ":Mallory!u@h NOTICE Alice :$own", ":$peer!u@h PRIVMSG Alice :$own"
        $refused = Wait-Event $A $from "AEADSHARE error $peer invalid"
        $stranger = Wait-Event $A $from 'AEADSHARE error Mallory none'
        $offers = @(Get-Events $A | Select-Object -Skip $from | Where-Object { $_ -match 'AEADSHARE (offer|same|accepted|saved)' })
        if ($refused -and $stranger -and -not $offers) { Report PASS 'replayed and reflected key notices are refused' } else { Report FAIL "replayed notices: '$refused', '$stranger', $($offers -join ' / ')" }

        # An offer does not follow a nick.
        $hex4, $code4 = -split (New-AeadKey $A $chan)
        [void](Expect-Share 'one more offer' $A "/FiSH.aeadsharekey $chan $peer" $B "offer Alice replace first $code4 $chan")
        [void](Expect-Share 'a nick change drops the offer' $A '/nick Alicia' $B 'dropped Alice Alicia')
        [void](Expect-Share 'it cannot be accepted under the new nick' $B "/FiSH.aeadacceptkey Alicia $chan $code4 replace" $B "kept Alicia $chan none")
        [void](Send-Expect 'the nick is back' $A '/nick Alice' $B 'NICK Alicia Alice')
        if ((Get-Code $B $chan) -like "$code3 *") { Report PASS 'the key is unchanged' } else { Report FAIL 'the key was replaced' }

        # The server changes an offer from Bob.
        Set-Filter 'tamper +FISH-AEAD1K'
        Start-Sleep -Seconds 61 # Each reason is reported once a minute, and frames are limited.
        [void](Expect-Share 'an altered offer is refused' $B "/FiSH.aeadsharekey $chan Alice" $A "error $peer invalid")
        Set-Filter
        if ((Get-Code $A $chan) -like "$code4 *") { Report PASS 'the key of alice is unchanged' } else { Report FAIL 'the key of alice was replaced' }
        Test-NoKeyLeak
    }

    # ---- 46
    Scenario 'S46 new channel key and people who leave' {
        if (-not ($aliceShares -and $bobShares)) { Report SKIP 'needs sharing of channel keys on both sides'; return }
        $peer = $B.Nick; $chan = '#rekey'
        Initialize-Share $chan
        Set-Verified $A $peer; Set-Verified $B 'Alice'
        # Dave is not connected: his offer only has to be sent.
        [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_GenAeadKey10,' + "$Net Dave" + ')') -Eval); Set-Verified $A 'Dave'
        $hex, $code = -split (New-AeadKey $A $chan)
        [void](Invoke-Mc $B ('$dll(%FiSH_dll,FiSH_WriteAeadKey10,' + "$Net $chan $hex" + ')') -Eval)

        [void](Expect-Share 'nobody can receive the new key: nothing changes' $A "/FiSH.aeadrekey $chan Nobody" $A "kept - $chan nobody")
        if ((Get-Code $A $chan) -like "$code *") { Report PASS 'the key is unchanged' } else { Report FAIL 'the key was replaced' }
        $w0 = @(Get-WireOut).Count
        [void](Expect-Share 'a new key is offered' $A "/FiSH.aeadrekey $chan $peer Nobody Dave" $B "offer Alice replace first \d{12} $chan")
        $newCode = (-split (Get-Code $A $chan))[0]
        if ($newCode -ne $code -and (Wait-Until { @(Wire-Since $w0 | Where-Object { $_ -match ' NOTICE Dave :\+FISH-AEAD1K ' }).Count -eq 1 } 8) -and -not @(Wire-Since $w0 | Where-Object { $_ -match ' NOTICE Nobody ' })) { Report PASS 'both receivers get an offer, the third does not' }
        else { Report FAIL "offers after the new key: $(@(Wire-Since $w0) -join ' / ')" }
        $m = New-Marker 'old'; [void](Send-Expect 'the old key no longer works' $B "/msg $chan hello $m" $A "TEXT $peer $chan \[UNAUTHENTICATED\] \+FISH-AEAD1 " -Not $m)
        [void](Expect-Share 'bob accepts' $B "/FiSH.aeadacceptkey Alice $chan $newCode replace" $A "accepted $peer $chan")
        $m = New-Marker 'new'; [void](Send-Expect 'the new key works' $B "/msg $chan hello $m" $A "TEXT $peer $chan .*$m" -Also '\[AEAD\]')

        [void](Expect-Share 'a reminder when bob leaves' $B "/part $chan" $A "left $peer $chan")
        if (-not (Join-Chan $chan)) { Report FAIL 'bob did not join again'; return }
        $left = { @(Get-Events $A | Where-Object { $_ -match "AEADSHARE left $peer $chan$" }).Count }
        $n0 = & $left
        [void](Invoke-Mc $B "/part $chan"); [void](Wait-Until { (Invoke-Mc $A "`$nick($chan,0)" -Eval) -eq '1' } 8)
        if ((& $left) -eq $n0) { Report PASS 'one reminder is enough' } else { Report FAIL 'a second reminder' }
        [void](Join-Chan $chan)
        [void](Expect-Share 'the same key again needs no answer' $A "/FiSH.aeadsharekey $chan $peer" $A "accepted $peer $chan")
        [void](Expect-Share 'a reminder after a kick' $A "/kick $chan $peer" $A "left $peer $chan")
        [void](Join-Chan $chan)
        Start-Sleep -Seconds 2
        [void](Expect-Share 'shared once more' $A "/FiSH.aeadsharekey $chan $peer" $A "accepted $peer $chan")
        $n0 = & $left
        [void](Invoke-Mc $B '/disconnect'); [void](Wait-Until { (Invoke-Mc $A "`$nick($chan,0)" -Eval) -eq '1' } 8)
        Start-Sleep -Milliseconds 500
        if ((& $left) -eq $n0) { Report PASS 'no reminder after a lost connection' } else { Report FAIL 'a reminder after a lost connection' }
        Connect-Inst $B

        # Names that mean something in the mIRC language reach the other side as they are.
        [void](Join-Chan $chan)
        $oldNick = $B.Nick; $odd = '#x$me|{%y}[1]$read(blow.ini)'; $oddNick = '[b]{o}|^b'
        [void](Send-Expect 'a nick with brackets' $B "/nick $oddNick" $A "NICK $peer $([regex]::Escape($oddNick))"); $B.Nick = $oddNick
        # A new nick is not verified. The first command shows the code, the second one confirms it.
        foreach ($i in 1, 2) { [void](Invoke-Mc $A "/FiSH.aeadverify $oddNick confirm") }
        [void](Invoke-Mc $A "/FiSH.genaeadkey $odd")
        [void](Expect-Share 'an offer with odd names' $A "/FiSH.aeadsharekey $odd $oddNick" $B "offer Alice new first \d{12} $([regex]::Escape($odd))")
        $oddCode = [regex]::Match(@(Get-Events $B | Where-Object { $_ -match 'AEADSHARE offer ' })[-1], ' (\d{12}) ').Groups[1].Value
        [void](Expect-Share 'accepted with odd names' $B "/FiSH.aeadacceptkey Alice $odd $oddCode" $A "accepted $([regex]::Escape("$oddNick $odd"))")
        [void](Send-Expect 'the nick is back' $B "/nick $oldNick" $A "NICK \S+ $oldNick"); $B.Nick = $oldNick

        $script:SharedKeys.Add($hex)
        [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_DelAeadKey10,' + "$Net Dave" + ')') -Eval)
        [void](Invoke-Mc $A '/fishdebug'); [void](Invoke-Mc $A '/window -a "Status Window"')
        if (Test-Shown $A '*Channel key sharing on this connection possible*') { Report PASS 'fishdebug says that sharing is possible' } else { Report FAIL 'fishdebug does not say that sharing is possible' }
        Test-NoKeyLeak
        [void](Clear-QueryKeys)
    }

    # ---- 47
    Scenario 'S47 sharing a channel key with an older version' {
        if (-not $aliceShares -or $bobShares -or -not $aeadBoth) { Report SKIP 'needs an older version with AEAD on the other side'; return }
        $peer = $B.Nick; $chan = '#share'
        Initialize-Share $chan
        Set-Verified $A $peer
        $hex, $code = -split (New-AeadKey $A $chan)
        $from = @(Get-Events $B).Count
        # The text goes to the active window, and another one can be active a moment later.
        [void](Invoke-Mc $A '/window -a "Status Window"')
        [void](Expect-Share 'the offer is sent' $A "/FiSH.aeadsharekey $chan $peer" $A "offered $peer $chan")
        $shown = Wait-Event $B $from 'NOTICE Alice .*\+FISH-AEAD1K '
        if ($shown -match '\+FISH-AEAD1K [A-Za-z0-9_-]+' -and $shown -notmatch '\[AEAD\]') { Report PASS 'the older version shows ciphertext' } else { Report FAIL "the older version shows '$shown'" }
        if (Wait-Until { [int](Invoke-Mc $A '$fline(Status Window,*need ReefCrypt 1.3 or later*,0)' -Eval) -ge 1 } 5) { Report PASS 'the sender is told which version is needed' } else { Report FAIL 'the sender is not told which version is needed' }
        if ((Get-Code $A $chan) -like "$code *") { Report PASS 'the key of alice is unchanged' } else { Report FAIL 'the key of alice changed' }
        Test-NoKeyLeak
        [void](Clear-QueryKeys)
    }

    # ---- 48
    Scenario 'S48 a nick change does not pass on the verified mark' {
        if (-not ($aliceShares -and $bobShares)) { Report SKIP 'needs sharing of channel keys on both sides'; return }
        $peer = $B.Nick; $chan = '#renamed'
        Initialize-Share $chan
        Set-Verified $A $peer; Set-Verified $B 'Alice'
        $hex, $code = -split (New-AeadKey $A $chan)
        # The server can invent both changes.
        [void](Send-Expect 'bob becomes Carol' $B '/nick Carol' $A "NICK $peer Carol"); $B.Nick = 'Carol'
        $m = New-Marker 'renamed'; [void](Send-Expect 'messages stay encrypted under the new nick' $B "/msg Alice hello $m" $A "TEXT Carol query .*$m" -Also '\[AEAD\]')
        if ((Get-Code $A 'Carol') -match ' unverified$' -and (Get-Code $A $peer) -match ' verified$') { Report PASS 'the new nick is not verified, the old one still is' } else { Report FAIL "Carol: '$(Get-Code $A 'Carol')', ${peer}: '$(Get-Code $A $peer)'" }
        [void](Expect-Share 'no key is shared with the new nick' $A "/FiSH.aeadsharekey $chan Carol" $A "refused Carol $chan unverified")
        if (Test-Shown $A "*Carol is not verified*same key is stored for $peer*") { Report PASS 'the message names the other nick' } else { Report FAIL 'the message does not name the other nick' }
        [void](New-AeadKey $B '#evil')
        [void](Expect-Share 'no key is taken from the new nick' $B '/FiSH.aeadsharekey #evil Alice' $A 'error Carol unverified')
        # One person with two nicks: comparing the code for this nick is enough, for both nicks.
        Set-Verified $A 'Carol'
        [void](Expect-Share 'shared after the code was confirmed for this nick' $A "/FiSH.aeadsharekey $chan Carol" $B "offer Alice new first $code $chan")
        [void](Expect-Share 'and accepted' $B "/FiSH.aeadacceptkey Alice $chan $code" $A "accepted Carol $chan")
        [void](Send-Expect 'the nick is back' $B "/nick $peer" $A "NICK Carol $peer"); $B.Nick = $peer
        [void](Expect-Share 'the first nick needs no new confirmation' $A "/FiSH.aeadsharekey $chan $peer" $A "accepted $peer $chan")
        # What 1.2 left behind: a mark that names the key, but not the nick.
        $ini = Join-Path $A.Dir 'blow.ini'
        $text = [IO.File]::ReadAllText($ini, [Text.Encoding]::Latin1)
        [IO.File]::WriteAllText($ini, ($text -replace '(?m)^aead_verified_nick=.*\r?\n', ''), [Text.Encoding]::Latin1)
        [void](Expect-Share 'the mark of an older version is not enough' $A "/FiSH.aeadsharekey $chan $peer" $A "refused $peer $chan unconfirmed")
        if (Test-Shown $A '*same key is stored for Carol*') { Report PASS 'that message names the other nick too' } else { Report FAIL 'that message does not name the other nick' }
        Set-Verified $A $peer
        [void](Expect-Share 'confirming resolves it' $A "/FiSH.aeadsharekey $chan $peer" $A "accepted $peer $chan")
        # An answer after a nick change still belongs to the offer.
        $hex, $code = -split (New-AeadKey $A $chan)
        [void](Expect-Share 'an offer before a nick change' $A "/FiSH.aeadsharekey $chan $peer" $B "offer Alice replace first $code $chan")
        [void](Send-Expect 'bob becomes Robbie' $B '/nick Robbie' $A "NICK $peer Robbie"); $B.Nick = 'Robbie'
        [void](Expect-Share 'his answer counts' $B "/FiSH.aeadacceptkey Alice $chan $code replace" $A "accepted Robbie $chan $peer")
        if (Test-Shown $A "*Robbie (offered to $peer) accepted*") { Report PASS 'the line tells who got the offer' } else { Report FAIL 'the line does not tell who got the offer' }
        [void](Send-Expect 'the nick is back again' $B "/nick $peer" $A "NICK Robbie $peer"); $B.Nick = $peer
        [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_DelAeadKey10,' + "$Net Robbie" + ')') -Eval)
        [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_DelAeadKey10,' + "$Net Carol" + ')') -Eval)
        Test-NoKeyLeak
        [void](Clear-QueryKeys)
    }

    # ---- 49
    Scenario 'S49 a new key needs room for its offers' {
        if (-not ($aliceShares -and $bobShares)) { Report SKIP 'needs sharing of channel keys on both sides'; return }
        $peer = $B.Nick; $chan = '#queue'
        Initialize-Share $chan
        Set-Verified $A $peer; Set-Verified $B 'Alice'
        $hex, $code = -split (New-AeadKey $A $chan)
        [void](New-AeadKey $A '#busy')
        # Nobody has these nicks. Their keys only make them receivers.
        $more = 1..5 | ForEach-Object { "Dave$_" }
        foreach ($n in $more) { [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_GenAeadKey10,' + "$Net $n" + ')') -Eval); Set-Verified $A $n }
        [void](Invoke-Mc $A "/FiSH.aeadsharekey #busy $((1..20 | ForEach-Object { "Nn$_" }) -join ' ')")
        [void](Expect-Share 'no new key while other offers fill the queue' $A "/FiSH.aeadrekey $chan $peer $more" $A "kept - $chan full")
        if ((Get-Code $A $chan) -like "$code *") { Report PASS 'the key is unchanged' } else { Report FAIL 'the key was replaced, but nobody gets it' }
        if (-not (Wait-Until { @(Get-Events $A | Where-Object { $_ -match 'AEADSHARE refused Nn20 #busy' }).Count } 60)) { Report FAIL 'the queue did not get empty'; return }
        Start-Sleep -Seconds 3
        # Offers of the old key that still wait would only be refused.
        [void](Invoke-Mc $A "/FiSH.aeadsharekey $chan $((1..15 | ForEach-Object { "Mm$_" }) -join ' ') $peer")
        [void](Expect-Share 'offers of the old key make room' $A "/FiSH.aeadrekey $chan $peer" $B "offer Alice new first \d{12} $chan")
        $new = (-split (Get-Code $A $chan))[0]
        Start-Sleep -Seconds 5
        $old = @(Get-Events $A | Where-Object { $_ -match "AEADSHARE refused Mm15 $chan" })
        foreach ($n in $more) { [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_DelAeadKey10,' + "$Net $n" + ')') -Eval) }
        if ($new -ne $code -and -not $old) { Report PASS 'only the new key is offered' } else { Report FAIL "code $new after ${code}; $($old -join ' / ')" }
        [void](Expect-Share 'bob accepts the new key' $B "/FiSH.aeadacceptkey Alice $chan $new" $A "accepted $peer $chan")
        # The connection ends while the question is open.
        $from = @(Get-Events $A).Count
        [E2EWin]::Hold = $true
        try {
            [void](Invoke-Mc $A "/.timer 1 0 FiSH.aeadrekey $chan $peer")
            Start-Sleep -Seconds 2
            [void](Invoke-Mc $A '/disconnect')
            Start-Sleep -Seconds 1
        }
        finally { [E2EWin]::Hold = $false }
        if ((Wait-Event $A $from "AEADSHARE kept - $chan network") -and (Get-Code $A $chan) -like "$new *") { Report PASS 'no new key after the connection has ended' } else { Report FAIL "events: $(@(Get-Events $A | Select-Object -Skip $from) -join ' / '); code $(Get-Code $A $chan)" }
        Connect-Inst $A
        [void](Clear-QueryKeys)
    }

    # ---- 50
    Scenario 'S50 names of channels in offers' {
        if (-not ($aliceShares -and $bobShares)) { Report SKIP 'needs sharing of channel keys on both sides'; return }
        $peer = $B.Nick
        Initialize-Share '#names'
        Set-Verified $A $peer; Set-Verified $B 'Alice'
        # A name with letters that are not plain ASCII: allowed, with a warning.
        $cafe = '$+(#caf,$chr(233))'
        [void](Invoke-Mc $A "//.dll %FiSH_dll FiSH_GenAeadKey10 $Net $cafe")
        [void](Expect-Share 'a name with an accent is offered' $A "//FiSH.aeadsharekey $cafe $peer" $B 'offer Alice new first \d{12} #caf\S+')
        $code = [regex]::Match(@(Get-Events $B | Where-Object { $_ -match 'AEADSHARE offer ' })[-1], ' (\d{12}) ').Groups[1].Value
        if (Test-Shown $B '*letters that are not plain ASCII*') { Report PASS 'the question warns about the name' } else { Report FAIL 'the question does not warn about the name' }
        # The question of the menu shows the same.
        [void](Invoke-Mc $B '/FiSH.setkey #names cbc:namestestkey')
        [E2EWin]::Seen.Clear()
        [void](Invoke-Mc $B '/e2e.answer Alice')
        $window = @([E2EWin]::Seen | Where-Object { $_ -match 'offers you the AEAD key' }) -join ' '
        $missing = @('verified', 'You are not in #caf', 'letters that are not plain ASCII', 'Save this key\?' | Where-Object { $window -notmatch $_ })
        if ($window -and -not $missing) { Report PASS 'the window of the menu shows every line' } else { Report FAIL "missing in the window: $($missing -join ', '); it shows '$window'" }
        if (Wait-Event $B 0 "AEADSHARE saved Alice #caf\S+ $code") { Report PASS 'saved from the menu' } else { Report FAIL 'not saved from the menu' }
        # A channel with a Blowfish key.
        $hex, $code = -split (New-AeadKey $A '#names')
        [void](Expect-Share 'an offer for a channel with a Blowfish key' $A "/FiSH.aeadsharekey #names $peer" $B "offer Alice legacy first $code #names")
        [E2EWin]::Seen.Clear()
        [void](Invoke-Mc $B '/e2e.answer Alice')
        $window = @([E2EWin]::Seen | Where-Object { $_ -match 'offers you the AEAD key' }) -join ' '
        if ($window -match 'You have a Blowfish key for #names' -and $window -notmatch 'not in|ASCII') { Report PASS 'the window tells about the Blowfish key' } else { Report FAIL "the window shows '$window'" }
        [void](Invoke-Mc $B '/FiSH.removekey #names')
        # Characters that nobody can see.
        foreach ($c in @(@('a zero width space', 8203), @('a right-to-left override', 8238), @('a no-break space', 160))) {
            $name = "`$+(#na,`$chr($($c[1])),mes)"
            [void](Invoke-Mc $A "//.dll %FiSH_dll FiSH_GenAeadKey10 $Net $name")
            [void](Expect-Share "$($c[0]) is refused" $A "//FiSH.aeadsharekey $name $peer" $A "refused $peer .+ channel")
            [void](Invoke-Mc $A "//.dll %FiSH_dll FiSH_DelAeadKey10 $Net $name")
        }
        Test-NoKeyLeak
        [void](Clear-QueryKeys)
    }

    # ---- 57
    Scenario 'S57 channel keys and the rules for keys of other networks' {
        if (-not ($aliceShares -and $bobShares -and (Test-Export $Build 'FiSH_AllowPlain10'))) { Report SKIP 'needs sharing of channel keys on both sides'; return }
        $peer = $B.Nick; $chan = '#meet'
        Initialize-Share $chan
        Set-Verified $A $peer; Set-Verified $B 'Alice'
        $wire = { param($Text) @(Get-WireOut | Where-Object { $_.Contains($Text) }).Count }
        $plain = { Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_AllowPlain10,' + "status $chan 127.0.0.1 $Net)") -Eval }
        # Alice has a key for this name on another network, and allows plain text here.
        [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_WriteKey10,' + "raw_bytes OtherNet $chan cbc:elsewherekey" + ')') -Eval)
        [void](Invoke-Mc $A "/window -a $chan")
        $m = New-Marker 'meetblocked'; [void](Invoke-Mc $A "/msg $chan $m")
        [void](Invoke-Mc $A "/FiSH.allowplain $chan")
        $m = New-Marker 'meetplain' -Plain; [void](Send-Expect 'plain text is allowed' $A "/msg $chan hello $m" $B "TEXT Alice $chan .*$m")

        $hex, $code = -split (New-AeadKey $B $chan)
        [void](Expect-Share 'an offer for this channel' $B "/FiSH.aeadsharekey $chan Alice" $A "offer $peer new first $code $chan")
        if (Test-Shown $A '*You have a key for this name*on another network*') { Report PASS 'the question names the key of the other network' } else { Report FAIL 'the question does not name the key of the other network' }
        # The server repeats its welcome and changes the network name while the offer waits.
        Send-Raw ':irc.test 001 Alice :Welcome again', ':irc.test 005 Alice NETWORK=FakeNet :are supported by this server'
        if (Wait-Until { (Invoke-Mc $A '$network' -Eval) -eq 'FakeNet' } 8) { Report PASS 'the server changes its network name' } else { Report FAIL 'the network name did not change' }
        [void](Expect-Share 'the offer does not count for another network name' $A "/FiSH.aeadacceptkey $peer $chan $code" $A "kept $peer $chan none")
        [void](Expect-Share 'nothing is offered there' $A "/FiSH.aeadrekey $chan $peer" $A "kept - $chan nobody")
        $m = New-Marker 'fakenet'; foreach ($c in "/msg $chan $m", "/msg $peer $m", "/notice $peer $m") { [void](Invoke-Mc $A $c) }
        Send-Raw ":irc.test 005 Alice NETWORK=$Net :are supported by this server"
        [void](Wait-Until { (Invoke-Mc $A '$network' -Eval) -eq $Net } 8)
        if ((& $wire $m) -eq 0) { Report PASS 'nothing is sent in plain text there' } else { Report FAIL 'plain text was sent under the other network name' }
        [void](Expect-Share 'accepted under the right name' $A "/FiSH.aeadacceptkey $peer $chan $code" $B "accepted Alice $chan")
        $m = New-Marker 'meetkey'; [void](Send-Expect 'the shared key is used' $A "/msg $chan hello $m" $B "TEXT Alice $chan .*$m" -Also '\[AEAD\]')
        [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_DelAeadKey10,' + "$Net $chan" + ')') -Eval)
        $m = New-Marker 'meetafter'; [void](Invoke-Mc $A "/msg $chan $m"); [void](Invoke-Mc $A '/msg #open after')
        $state = & $plain
        if ($state -eq 'blocked' -and (& $wire $m) -eq 0) { Report PASS 'the shared key ended the permission for plain text' } else { Report FAIL "after the key: '$state', $(& $wire $m) lines" }

        # An offer with a space in front of the nick, which mIRC ignores.
        Set-Filter 'drop +FISH-AEAD1K'
        [void](Expect-Share 'an offer that the server holds back' $B "/FiSH.aeadsharekey $chan Alice" $B "offered Alice $chan")
        Start-Sleep -Seconds 1
        Set-Filter
        $frame = (@(Get-WireOut | Where-Object { $_ -match ' NOTICE Alice :\+FISH-AEAD1K ' })[-1] -split ' :', 2)[1]
        $from = @(Get-Events $A).Count
        Send-Raw ": $peer!u@h NOTICE Alice :$frame"
        if (Wait-Event $A $from "AEADSHARE offer $peer new first $code $chan") { Report PASS 'a space in front of the nick changes nothing' } else { Report FAIL "a space in front of the nick: $(@(Get-Events $A | Select-Object -Skip $from) -join ' / ')" }
        [void](Invoke-Mc $A "/FiSH.aeaddeclinekey $peer $chan")
        [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_DelKey10,' + "OtherNet $chan" + ')') -Eval)

        # The same while the question about a new key is open.
        $from = @(Get-Events $A).Count
        [E2EWin]::Hold = $true
        try {
            [void](Invoke-Mc $A "/.timer 1 0 FiSH.aeadrekey $chan $peer")
            Start-Sleep -Seconds 2
            Send-Raw ':irc.test 001 Alice :Welcome again', ':irc.test 005 Alice NETWORK=FakeNet :are supported by this server'
            Start-Sleep -Seconds 2
        }
        finally { [E2EWin]::Hold = $false }
        $kept = Wait-Event $A $from "AEADSHARE kept - $chan network"
        Send-Raw ":irc.test 005 Alice NETWORK=$Net :are supported by this server"
        [void](Wait-Until { (Invoke-Mc $A '$network' -Eval) -eq $Net } 8)
        if ($kept -and (Get-Code $A $chan) -eq 'none') { Report PASS 'no new key if the network name changes during the question' } else { Report FAIL "rekey: $(@(Get-Events $A | Select-Object -Skip $from) -join ' / '); code $(Get-Code $A $chan)" }

        # A code that was shown counts until somebody else can have the nick.
        foreach ($case in 'nick change', 'quit') {
            [void](Clear-QueryKeys)
            if (-not (Share-AeadKey $peer 'Alice')) { throw 'could not install the AEAD key of the query' }
            [void](Invoke-Mc $A "/FiSH.aeadverify $peer")
            if ($case -eq 'quit') {
                $from = @(Get-Events $A).Count
                [void](Invoke-Mc $B '/disconnect'); [void](Wait-Until { (Invoke-Mc $A "`$nick($chan,0)" -Eval) -eq '1' } 8)
                Connect-Inst $B; [void](Join-Chan $chan)
            }
            else {
                [void](Send-Expect 'bob changes nick' $B '/nick Robbie' $A "NICK $peer Robbie"); $B.Nick = 'Robbie'
                [void](Send-Expect 'and back' $B "/nick $peer" $A "NICK Robbie $peer"); $B.Nick = $peer
                [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_DelAeadKey10,' + "$Net Robbie" + ')') -Eval)
            }
            [void](Invoke-Mc $A "/FiSH.aeadverify $peer confirm")
            $first = Get-Code $A $peer
            [void](Invoke-Mc $A "/FiSH.aeadverify $peer confirm")
            $second = Get-Code $A $peer
            if ($first -match ' unverified$' -and $second -match ' verified$') { Report PASS "${case}: the code is shown again before it is confirmed" } else { Report FAIL "${case}: '$first', then '$second'" }
        }
        Test-NoKeyLeak
        [void](Clear-QueryKeys)
    }

    # ---- 51
    Scenario 'S51 confirming a code marks only the key that was compared' {
        if (-not ($kxBoth -and $aliceShares)) { Report SKIP 'needs the AEAD key exchange, and a build from 1.3'; return }
        $peer = $B.Nick
        function New-Keys { [void](Clear-QueryKeys); if (-not (Share-AeadKey $peer 'Alice')) { throw 'could not install the AEAD key of the query' }; (-split (Get-Code $A $peer))[0] }
        function Test-Mark([string]$Label, [string]$Want) {
            if ((Get-Code $A $peer) -match " $Want$") { Report PASS $Label } else { Report FAIL "$Label (it is '$(Get-Code $A $peer)')" }
        }
        # A key exchange started by alice, which waits until bob accepts it.
        function Start-Exchange {
            $from = @(Get-Events $B).Count
            [void](Invoke-Mc $A "/FiSH.aeadkeyx $peer")
            if (-not (Wait-Event $B $from 'AEADKX ask Alice aead')) { throw 'bob was not asked' }
        }
        function Complete-Exchange {
            $from = @(Get-Events $A).Count
            [void](Invoke-Mc $B '/FiSH.aeadaccept Alice')
            $e = Wait-Event $A $from "AEADKX installed $peer \d{12}"
            if (-not $e) { throw 'the exchange did not complete' }
            return ($e -split ' ')[-1]
        }
        # The menu. The exchange completes while its question is open.
        $old = New-Keys
        Start-Exchange
        [E2EWin]::Seen.Clear(); [E2EWin]::Hold = $true; $from = @(Get-Events $A).Count
        try {
            [void](Invoke-Mc $A "/.timer 1 0 e2e.menuverify $peer"); Start-Sleep -Seconds 2
            $new = Complete-Exchange
        }
        finally { [E2EWin]::Hold = $false }
        $e = Wait-Event $A $from "AEADKX (un)?marked $peer mismatch|AEADKX verified $peer"
        $asked = @([E2EWin]::Seen) -join ' '
        if ($new -ne $old -and $e -match 'unmarked' -and ($asked -replace ' ') -match $old) { Report PASS 'the answer counts for the code in the question' } else { Report FAIL "old $old, new $new, asked '$asked', event '$e'" }
        Test-Mark 'the new key is not verified' 'unverified'
        if (Test-Shown $A "*marked nothing*key for $peer has changed while the question was open*") { Report PASS 'the user is told that nothing was marked' } else { Report FAIL 'the user is not told that nothing was marked' }
        [void](Invoke-Mc $A "/.timer 1 0 e2e.menuverify $peer")
        [void](Wait-Until { (Get-Code $A $peer) -match ' verified$' } 8)
        Test-Mark 'the menu marks an unchanged key' 'verified'

        # The typed form.
        $code = New-Keys
        [void](Invoke-Mc $A "/FiSH.aeadverify $peer confirm"); Test-Mark 'a code that was never shown is not confirmed' 'unverified'
        if (Test-Shown $A "*Nothing was marked yet*$peer confirm again*") { Report PASS 'the code is shown first' } else { Report FAIL 'no request to compare the code first' }
        [void](Invoke-Mc $A "/FiSH.aeadverify $peer confirm"); Test-Mark 'confirmed after it was shown' 'verified'
        $code = New-Keys
        [void](Invoke-Mc $A "/FiSH.aeadverify $peer confirm $(($code -replace '^.', { [string](([int]"$_" + 1) % 10) }))"); Test-Mark 'another code is refused' 'unverified'
        [void](Invoke-Mc $A "/FiSH.aeadverify $peer confirm 123"); Test-Mark 'half a code is refused' 'unverified'
        [void](Invoke-Mc $A "/FiSH.aeadverify $peer confirm $($code -replace '(...)(?=.)', '$1 ')"); Test-Mark 'the code as it is shown, with spaces' 'verified'

        # The exchange completes after the old code was shown, before the user types confirm.
        [void](New-Keys)
        [void](Invoke-Mc $A "/FiSH.aeadverify $peer")
        Start-Exchange; $new = Complete-Exchange
        [void](Invoke-Mc $A "/FiSH.aeadverify $peer confirm"); Test-Mark 'confirm does not count for a key that came meanwhile' 'unverified'
        [void](New-Keys)
        [void](Invoke-Mc $A "/FiSH.aeadverify $peer")
        Start-Exchange; [void](Complete-Exchange); Start-Exchange; $new = Complete-Exchange
        [void](Invoke-Mc $A "/FiSH.aeadverify $peer confirm"); Test-Mark 'nor after two exchanges' 'unverified'
        # The text after that exchange gives the command with the new code.
        if (Test-Shown $A "*type /FiSH.aeadverify $peer confirm $new*") { Report PASS 'the text after the exchange has the code in the command' } else { Report FAIL 'the text after the exchange lacks the code' }
        [void](Invoke-Mc $A "/FiSH.aeadverify $peer confirm $new"); Test-Mark 'the command with the new code' 'verified'

        # A key stored by another mIRC, and a new connection.
        [void](New-Keys)
        [void](Invoke-Mc $A "/FiSH.aeadverify $peer")
        [void](New-AeadKey $A $peer)
        [void](Invoke-Mc $A "/FiSH.aeadverify $peer confirm"); Test-Mark 'a key that was replaced behind the script is not marked' 'unverified'
        if (Test-Shown $A "*marked nothing*key for $peer has changed since its code was shown*") { Report PASS 'the user is told about the new key' } else { Report FAIL 'the user is not told about the new key' }
        [void](Invoke-Mc $A '/disconnect'); Start-Sleep -Seconds 1
        Connect-Inst $A
        [void](Invoke-Mc $A "/FiSH.aeadverify $peer confirm"); Test-Mark 'a new connection forgets the code' 'unverified'
        [void](Clear-QueryKeys)
    }

    # ---- 58
    Scenario 'S58 private messages of a channel operator (CPRIVMSG)' {
        if (-not $aliceSealsNotices -or -not $aeadBoth) { Report SKIP 'needs AEAD on both sides, and alice from 1.3'; return }
        $peer = $B.Nick
        if (-not (Clear-QueryKeys)) { Report FAIL 'could not clear the query keys'; return }
        # Alice opens the channel, so she is its operator. EFnet offers these commands in the same way.
        [void](Invoke-Mc $A '/join #cpriv'); [void](Wait-Until { (Invoke-Mc $A '$nick(#cpriv,0)' -Eval) -eq '1' })
        if (-not (Join-Chan '#cpriv') -or (Invoke-Mc $A '$nick(#cpriv,$me,o)' -Eval) -notmatch '^[1-9]') { Report FAIL 'alice is not an operator of #cpriv'; return }
        Send-Raw ':irc.test 005 Alice CPRIVMSG CNOTICE :are supported by this server'
        Start-Sleep -Milliseconds 800
        foreach ($mode in 'ECB', 'CBC', 'AEAD') {
            if ($mode -eq 'AEAD') { if (-not (Share-AeadKey $peer 'Alice')) { Report FAIL 'could not install the AEAD key'; return } }
            else { $key = if ($mode -eq 'CBC') { 'cbc:cprivkey' } else { 'cprivkey' }; if (-not (Set-LegacyKey $A $peer $key) -or -not (Set-LegacyKey $B 'Alice' $key)) { Report FAIL "stored the $mode key"; return } }
            $w0 = @(Get-WireOut).Count
            $m = New-Marker 'cp'; [void](Send-Expect "$mode message" $A "/msg $peer hello $m" $B "TEXT Alice query .*$m")
            $m = New-Marker 'ca'; [void](Send-Expect "$mode action" $A "/describe $peer waves $m" $B "$(if ($mode -eq 'AEAD' -and -not $bobSealsNotices) { 'TEXT' } else { 'ACTION' }) Alice query .*$m") # 1.1 and 1.2 show an AEAD action as text.
            $m = New-Marker 'cn'; [void](Send-Expect "$mode notice" $A "/notice $peer hello $m" $B "NOTICE Alice .*$m")
            $w = @(Wire-Since $w0 | Where-Object { $_ -match ' (C?PRIVMSG|C?NOTICE) ' })
            if ($w.Count -eq 3 -and -not ($w -notmatch " C(PRIVMSG|NOTICE) $peer #\S+ :")) { Report PASS "${mode}: mIRC used CPRIVMSG and CNOTICE" } else { Report FAIL "${mode} on the wire: $($w -join ' / ')" }
        }
        # A long message, and a key exchange that replaces the key.
        $m = New-Marker 'clong'; $e = New-Marker 'cend'
        [void](Send-Expect 'a long message arrives to its end' $A "/msg $peer $m $((1..60 | ForEach-Object { 'w{0:D3}' -f $_ }) -join ' ') $e" $B "TEXT Alice query .*$e" -Also '\[AEAD\]')
        [void](Clear-QueryKeys)
        [void](Invoke-Mc $A '/part #cpriv'); [void](Invoke-Mc $B '/part #cpriv')
        Connect-Inst $A # A new connection forgets the 005 line.
    }

    # ---- 38
    Scenario 'S38 other connections are left alone' {
        function Get-Hash([string]$File) { try { (Get-FileHash -LiteralPath $File -Algorithm SHA256 -ErrorAction Stop).Hash } catch { '' } }
        function Test-Same([string]$Label, [string]$File, [string]$Original, [int]$TimeoutSec = 60) {
            # Only read the file when it is complete, because mIRC cannot write to it meanwhile.
            $size = (Get-Item -LiteralPath $Original).Length
            [void](Wait-Until { (Test-Path -LiteralPath $File) -and (Get-Item -LiteralPath $File).Length -ge $size } $TimeoutSec)
            if (Wait-Until { (Get-Hash $File) -eq (Get-Hash $Original) } 3) { Report PASS "$Label is identical" }
            else { Report FAIL "$Label is different ($(if (Test-Path -LiteralPath $File) { (Get-Item -LiteralPath $File).Length } else { 'no file' }) of $((Get-Item -LiteralPath $Original).Length) bytes)" }
        }
        # mIRC itself, also without ReefCrypt, often leaves a passive connection waiting when it follows
        # another one closely. So everything is closed first, and tried again.
        function Close-Dcc {
            foreach ($i in $A, $B) { foreach ($c in '/close -s', '/close -g', '/close -c') { [void](Invoke-Mc $i $c) } }
            Start-Sleep -Milliseconds 1500
        }
        # A contact with an AEAD key gets no CTCP request, so no DCC either.
        if (-not (Clear-QueryKeys)) { Report FAIL 'could not remove the existing query keys'; return }
        # Keys for the names in the text, so that a wrong guess would show.
        [void](Set-LegacyKey $A '#flood' 'cbc:floodtestkey'); [void](Set-LegacyKey $B '#flood' 'cbc:floodtestkey')
        $mrc = @'
on *:SOCKOPEN:e2e.*:{ hadd -m e2e.pos $sockname 0 | e2e.feed $sockname }
on *:SOCKWRITE:e2e.*:{ e2e.feed $sockname }
on *:SOCKREAD:e2e.*:{
  sockread &r
  while ($sockbr) {
    bwrite $qt($sockname $+ .out) -1 -1 &r
    sockread &r
  }
}
alias e2e.feed {
  var %file = $hget(e2e.sock,$1), %pos = $hget(e2e.pos,$1)
  if ((%pos >= $file(%file).size) || ($sock($1).sq > 0)) { return }
  bread $qt(%file) %pos 8000 &w
  hadd -m e2e.pos $1 $calc(%pos + $bvar(&w,0))
  sockwrite $1 &w
}
alias e2e.sock { hadd -m e2e.sock $1 $4- | sockopen $iif($3 == tls,-ea) $1 127.0.0.1 $2 }
alias e2e.got { return }
alias e2e.get { return $urlget($1,gfi,$2,e2e.got) }
on *:CHAT:*:{ write chat.log $nick $1- }
on ^*:LOGON:*:{
  if (%e2e.logon == lines) { raw -q foo bar | raw -q PASS x }
  if (%e2e.logon == register) { raw -q nick $me | raw -q user alice 0 * :alice | halt }
}
'@
        foreach ($i in $A, $B) {
            [IO.File]::WriteAllText((Join-Path $i.Dir 'others.mrc'), ($mrc -replace "`r?`n", "`r`n"))
            foreach ($c in '/load -rs others.mrc', '/bindip on 127.0.0.1', '/localinfo 127.0.0.1 127.0.0.1', '/sreq auto', '/creq auto') { [void](Invoke-Mc $i $c) }
        }
        foreach ($c in @(@('HTTP download', 'http', 'web'), @('HTTPS download', 'https', 'tls+web'))) {
            [void](Invoke-Mc $A ('$e2e.get(' + "$($c[1])://127.0.0.1:$($HostPort[$c[2]])/x,$($c[1]).out" + ')') -Eval)
            Test-Same $c[0] (Join-Path $A.Dir "downloads\$($c[1]).out") $DataFile
        }
        foreach ($c in @(@('script socket', 'plain', 'echo'), @('script socket with TLS', 'tls', 'tls+echo'))) {
            foreach ($f in 'data.zip', 'plain.txt', 'websocket.dat') {
                $name = "e2e.$($c[1]).$($f -replace '\..*')"
                [void](Invoke-Mc $A "/e2e.sock $name $($HostPort[$c[2]]) $($c[1]) $f")
                Test-Same "$($c[0]), $f" (Join-Path $A.Dir "$name.out") (Join-Path $A.Dir $f) 120
                [void](Invoke-Mc $A "/sockclose $name")
            }
        }
        foreach ($passive in 'off', 'on') {
            foreach ($i in $A, $B) { [void](Invoke-Mc $i "/dcc passive $passive") }
            foreach ($p in @(@($A, $B), @($B, $A))) {
                $from, $to = $p
                foreach ($f in 'data.zip', 'plain.txt') {
                    $name = "$($from.Name)-$passive-$f"
                    Copy-Item -LiteralPath (Join-Path $from.Dir $f) -Destination (Join-Path $from.Dir $name)
                    $dir = Invoke-Mc $to ('$getdir(' + $name + ')') -Eval
                    for ($try = 0; $try -lt 5; $try++) {
                        Close-Dcc
                        [void](Invoke-Mc $from "/dcc send $($to.Nick) $name")
                        if (Wait-Until { Test-Path -LiteralPath (Join-Path $dir $name) } 6) { break }
                    }
                    Test-Same "DCC SEND $($from.Name) -> $($to.Name), passive $passive, $f" (Join-Path $dir $name) (Join-Path $from.Dir $f)
                }
                $open = $false
                for ($try = 0; -not $open -and $try -lt 5; $try++) {
                    Close-Dcc
                    [void](Invoke-Mc $from "/dcc chat $($to.Nick)")
                    $open = Wait-Until { (Invoke-Mc $from ('$chat(' + $to.Nick + ').status') -Eval) -eq 'active' -and (Invoke-Mc $to ('$chat(' + $from.Nick + ').status') -Eval) -eq 'active' } 6
                }
                $text = "nick bob", "PRIVMSG #flood :hello $passive", "last $passive"
                foreach ($l in $text) { [void](Invoke-Mc $from "/msg =$($to.Nick) $l"); [void](Invoke-Mc $to "/msg =$($from.Nick) $l") }
                foreach ($w in @(@($from, $to), @($to, $from))) {
                    $ok = Wait-Until { $got = @(Read-Lines (Join-Path $w[1].Dir 'chat.log')); @($text | Where-Object { $got -notcontains "$($w[0].Nick) $_" }).Count -eq 0 } 10
                    if ($open -and $ok) { Report PASS "DCC CHAT $($w[0].Name) -> $($w[1].Name), passive $passive" } else { Report FAIL "DCC CHAT $($w[0].Name) -> $($w[1].Name), passive ${passive}: open $open, got $(@(Read-Lines (Join-Path $w[1].Dir 'chat.log')) -join '; ')" }
                }
                foreach ($i in $A, $B) { [void](Invoke-Mc $i '/close -c'); Remove-Item -LiteralPath (Join-Path $i.Dir 'chat.log') -ErrorAction SilentlyContinue }
            }
        }
        foreach ($i in $A, $B) { [void](Invoke-Mc $i '/dcc passive off') }
    }

    # ---- 39
    Scenario 'S39 WebSocket servers: nothing for a target with a key' {
        if (-not (Test-Export $Build 'IsWebSocketConnection')) { Report SKIP 'not in this version'; return }
        foreach ($t in '#leak', 'Carol') { if (-not (Set-LegacyKey $A $t 'cbc:leaktestkey')) { Report FAIL "could not store the key for $t"; return } }
        if ((Invoke-Mc $A "`$dll(%FiSH_dll,FiSH_GenAeadKey10,$Net #sealed)" -Eval) -notmatch '^[0-9a-fA-F]{64}$') { Report FAIL 'could not store the key for #sealed'; return }
        [void](Invoke-Mc $A '/proxy off')
        foreach ($s in @(@('ws', 'ws'), @('wss', 'tls+ws'))) {
            $label, $name = $s
            [void](Invoke-Mc $A '/disconnect')
            [void](Invoke-Mc $A "/server ${label}://127.0.0.1:$($HostPort[$name])/")
            if (-not (Wait-Until { (Invoke-Mc $A '$network $status' -Eval) -eq "$Net connected" } 30)) { Report FAIL "${label}: no connection"; continue }
            foreach ($c in '#leak', '#sealed', '#open') { [void](Invoke-Mc $A "/join $c") }
            # A new channel window becomes the active one, which gets the errors.
            [void](Wait-Until { (Invoke-Mc $A '$nick(#leak,0) $nick(#sealed,0) $nick(#open,0)' -Eval) -eq '1 1 1' } 10)
            foreach ($c in '#leak', '#sealed', 'Carol') {
                [void](Wait-Until { [void](Invoke-Mc $A '/window -a "Status Window"'); (Invoke-Mc $A '$active' -Eval) -eq 'Status Window' } 5)
                $shown = [int](Invoke-Mc $A ('$fline(Status Window,*to ' + $c + ' NOT sent*WebSocket*,0)') -Eval)
                $m = New-Marker 'socket'
                $commands = "/msg $c $m", "/msg $c +p $m", "/describe $c $m", "/notice $c $m", "/ctcp $c $m", "/raw -q PRIVMSG $c :$m"
                if ($c -ne 'Carol') { $commands += "/raw -q TOPIC $c :$m" }
                foreach ($command in $commands) { [void](Invoke-Mc $A $command) }
                $n = New-Marker 'other' -Plain
                [void](Invoke-Mc $A "/msg #open $n")
                $arrived = Wait-Until { @(Read-Lines $HostLog | Where-Object { $_ -eq "$name >> PRIVMSG #open :$n" }).Count -eq 1 } 10
                $leaks = @(Read-Lines $HostLog | Where-Object { $_.StartsWith("$name >> ") -and $_.Contains($m) })
                if ($arrived -and -not $leaks) { Report PASS "${label}: nothing for $c was sent, other messages were" } else { Report FAIL "${label}: message to #open arrived: $arrived; sent for ${c}: $($leaks -join ' / ')" }
                $errors = { [int](Invoke-Mc $A ('$fline(Status Window,*to ' + $c + ' NOT sent*WebSocket*,0)') -Eval) - $shown }
                if (Wait-Until { (& $errors) -eq $commands.Count } 5) { Report PASS "${label}: an error for each of them" } else { Report FAIL "${label}: $(& $errors) errors for $($commands.Count) messages to $c" }
            }
            if ($aliceShares) {
                if ((Invoke-Mc $A "`$dll(%FiSH_dll,FiSH_AeadShare_Check,$Net Carol)" -Eval) -eq 'error connection') { Report PASS "${label}: no channel key is shared" } else { Report FAIL "${label}: a channel key could be shared" }
                [void](Invoke-Mc $A '/raw -q NOTICE Carol :+FISH-AEAD1K abc')
                $n = New-Marker 'after' -Plain
                [void](Invoke-Mc $A "/msg #open $n")
                [void](Wait-Until { @(Read-Lines $HostLog | Where-Object { $_.Contains($n) }).Count } 10)
                if (@(Read-Lines $HostLog | Where-Object { $_.StartsWith("$name >> ") -and $_.Contains('AEAD1K') })) { Report FAIL "${label}: a key notice was sent" } else { Report PASS "${label}: a key notice is not sent" }
            }
            $m = New-Marker 'list'
            [void](Invoke-Mc $A "/raw -q PRIVMSG #open,#leak :$m")
            $n = New-Marker 'notice' -Plain
            foreach ($command in "/notice #open $n", "/raw -q TOPIC #open :$n", "/describe #open $n") { [void](Invoke-Mc $A $command) }
            $got = { @(Read-Lines $HostLog | Where-Object { $_.StartsWith("$name >> ") -and $_.Contains($n) }).Count }
            if ((Wait-Until { (& $got) -eq 3 } 10) -and -not @(Read-Lines $HostLog | Where-Object { $_.Contains($m) })) { Report PASS "${label}: notice, topic and action without a key" } else { Report FAIL "${label}: $(& $got) of 3 lines arrived, or the list was sent" }
        }
        [void](Invoke-Mc $A '/disconnect')
        [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_DelAeadKey10,' + "$Net #sealed" + ')') -Eval)
    }

    # ---- 37
    Scenario 'S37 servers that send a lot before the registration' {
        foreach ($t in '#leak', '#sealed') { [void](Set-LegacyKey $A $t 'cbc:leaktestkey') }
        $sealed = Test-Export $Build 'FiSH_GenAeadKey10'
        if ($sealed) { [void](Invoke-Mc $A "`$dll(%FiSH_dll,FiSH_GenAeadKey10,$Net #sealed)" -Eval) }
        $k = 0
        foreach ($s in $servers) {
            $label, $name, $prefix, $proxy, $script = $s
            $hport = $HostPort[$name]; $k++
            [void](Invoke-Mc $A '/disconnect')
            [void](Invoke-Mc $A $(if ($proxy) { "/proxy -m$proxy on 127.0.0.1 $hport" } else { '/proxy off' }))
            [void](Invoke-Mc $A $(if ($script) { "/set %e2e.logon $script" } else { '/unset %e2e.logon' }))
            [void](Invoke-Mc $A "/server 127.0.0.1 $prefix$hport")
            if (-not (Wait-Until { (Invoke-Mc $A '$network $status' -Eval) -eq "$Net connected" } 30)) { Report FAIL "${label}: no connection"; continue }
            [void](Invoke-Mc $A '/join #leak')
            $m = New-Marker "hostile$k" -Plain
            [void](Invoke-Mc $A "/msg #leak $m"); [void](Invoke-Mc $A "/msg #sealed $m"); [void](Invoke-Mc $A "/msg #open $m")
            $lines = { @(Read-Lines $HostLog | Where-Object { $_.StartsWith("$name >> PRIVMSG ") }) }
            [void](Wait-Until { @(& $lines).Count -ge 3 } 10)
            $got = & $lines
            $ok = @($got | Where-Object { $_ -match ' #leak :\+OK ' }).Count -eq 1 `
                -and @($got | Where-Object { $_ -match $(if ($sealed) { ' #sealed :\+FISH-AEAD1 ' } else { ' #sealed :\+OK ' }) }).Count -eq 1 `
                -and @($got | Where-Object { $_.EndsWith(" #open :$m") }).Count -eq 1 -and $got.Count -eq 3
            if ($ok) { Report PASS "encrypted: $label" } else { Report FAIL "${label}: $($got -join ' / ')" }
        }
        [void](Invoke-Mc $A '/unset %e2e.logon'); [void](Invoke-Mc $A '/proxy off'); [void](Invoke-Mc $A '/disconnect')
    }

    # ---- 35
    # The last ones, because S36 ends with leaving mIRC.
    $aliceHasMaster = Test-Export $Build 'FiSH_Master_Dialog'
    $password = 'zz one ' + (New-Marker 'pw' -Plain); $password2 = 'zz two ' + (New-Marker 'pw' -Plain)
    $script:MasterChans = @('#mpecb', '#mpcbc') + @(if ($aeadBoth) { '#mpaead' })
    Scenario 'S35 master password: turn on, restart, locked, unlock' {
        if (-not $aliceHasMaster) { Report SKIP 'alice build has no master password'; return }
        $script:Markers.Add($password)
        Connect-Inst $A
        foreach ($chan in $MasterChans + '#mpopen') { if (-not (Join-Chan $chan)) { Report FAIL "both clients joined $chan"; return } }
        foreach ($i in $A, $B) {
            if (-not ((Set-LegacyKey $i '#mpecb' 'ecb:mpecbkey123') -and (Set-LegacyKey $i '#mpcbc' 'cbc:mpcbckey456'))) { Report FAIL "$($i.Nick) stored the keys"; return }
        }
        [void](Invoke-Mc $A "/FiSH.setkey $($B.Nick) ecb:mpquerykey789"); [void](Invoke-Mc $B '/FiSH.setkey Alice ecb:mpquerykey789')
        if ($aeadBoth -and -not (Share-AeadKey '#mpaead' '#mpaead')) { Report FAIL 'could not install the AEAD key'; return }

        if ($aliceShares) { [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_GenAeadKey10,' + "$Net Keyed" + ')') -Eval) }
        [void](Invoke-Mc $A '/FiSH.masterpassword set')
        $d = Wait-PasswordDialog $A
        $m = New-Marker 'dlg' -Plain
        [void](Send-Expect 'mIRC handles the network while the dialog is open' $B "/msg #mpopen hello $m" $A "TEXT $($B.Nick) #mpopen .*$m")
        $status = Submit-Password $A $d '' $password
        if ($status -eq '' -and (Get-MasterStatus $A) -eq 'unlocked' -and (Test-Shown $A '*set the master password and protected*')) { Report PASS 'the master password is set' }
        else { Report FAIL "the master password was not set (dialog '$status', state '$(Get-MasterStatus $A)')"; return }
        $ini = Read-BlowIni $A
        if ($ini -match '(?m)^master=1,65536,3,4,' -and $ini -notmatch '(?m)^(key|aead_key)=(?!\+MP1 )') { Report PASS 'every key in blow.ini is protected' } else { Report FAIL 'blow.ini has keys that are not protected' }
        Test-MasterChannels 'unlocked'
        # Bob stays in the channel, so the server keeps the topic during the restart.
        $topicDate = '\d{4}-\d\d-\d\d \d\d:\d\d'
        if ($aeadBoth -and $aliceSealsTopics) {
            $topic = New-Marker 'mptopic'
            [void](Send-Expect 'an AEAD topic is set' $A "/topic #mpaead hello $topic" $A "TOPIC Alice #mpaead \[AEAD $topicDate\] hello $topic$")
        }

        Restart-Mirc $A
        $fromTopic = @(Get-Events $A).Count
        $d = Wait-PasswordDialog $A
        Report PASS 'the dialog opens by itself after a restart'
        Connect-Inst $A
        Report PASS 'mIRC connects while the dialog is open'
        [E2EWin]::Press($d, $Pw.Cancel)
        if ((Wait-NoPasswordDialog $A) -and (Get-MasterStatus $A) -eq 'locked' -and (Test-Shown $A '*the keys stay locked*')) { Report PASS 'cancel leaves the keys locked' } else { Report FAIL 'cancel did not leave the keys locked' }
        foreach ($chan in $MasterChans + '#mpopen') { if (-not (Join-Chan $chan)) { Report FAIL "both clients joined $chan after the restart"; return } }

        if ($aeadBoth -and $aliceSealsTopics) {
            if (Wait-Event $A $fromTopic 'N332 #mpaead \[LOCKED\] \+FISH-AEAD1T \S+$') { Report PASS 'locked: the AEAD topic stays encrypted' } else { Report FAIL 'locked: the AEAD topic is not marked' }
        }
        $w0 = @(Get-WireOut).Count
        foreach ($target in $MasterChans + $B.Nick) {
            foreach ($cmd in '/msg {0} {1}', '/msg {0} +p {1}', '/describe {0} {1}', '/notice {0} {1}', '/raw PRIVMSG {0} :{1}', '/topic {0} {1}') {
                if ($cmd -like '/topic*' -and $target -notlike '#*') { continue }
                [void](Invoke-Mc $A ($cmd -f $target, (New-Marker 'lock')))
            }
        }
        $typed = New-Marker 'typed'
        [void](Invoke-Mc $A "/editbox -n $($MasterChans[0]) $typed")
        $m = New-Marker 'open' -Plain
        [void](Send-Expect 'locked: a channel without a key works' $A "/msg #mpopen hello $m" $B "TEXT Alice #mpopen .*$m")
        $sent = @(Wire-Since $w0 | Where-Object { $_ -match ' (PRIVMSG|NOTICE|TOPIC) ' -and $_ -notmatch ' PRIVMSG #mpopen ' })
        if ($sent.Count -eq 0) { Report PASS 'locked: nothing is sent to targets with a key' } else { Report FAIL "locked: sent $($sent -join ' / ')" }
        if ((Invoke-Mc $A ('$fline(' + $MasterChans[0] + ',*NOT sent: the keys are locked*,0)') -Eval) -ge 1 -and [int](Invoke-Mc $A ('$fline(' + $MasterChans[0] + ',*' + $typed + '*,0)') -Eval) -eq 0) { Report PASS 'locked: a typed message is not shown as sent' }
        else { Report FAIL 'locked: a typed message is shown as sent, or without an explanation' }
        foreach ($chan in $MasterChans) {
            $m = New-Marker 'lin'
            [void](Send-Expect "locked: an incoming message in $chan stays encrypted" $B "/msg $chan hello $m" $A "TEXT $($B.Nick) $chan \[LOCKED\] \+(OK|FISH-AEAD1) ")
        }
        $w0 = @(Get-WireOut).Count
        [void](Invoke-Mc $B '/FiSH.removekey Alice')
        [void](Invoke-Mc $B '/keyx Alice')
        [void](Invoke-Mc $A "/keyx $($B.Nick)")
        [void](Wait-Until { @(Wire-Since $w0 | Where-Object { $_ -match ' :DH1080_INIT ' }).Count -ge 1 } 5)
        Start-Sleep -Seconds 1
        if (@(Wire-Since $w0 | Where-Object { $_ -match 'DH1080_INIT' }).Count -eq 1 -and @(Wire-Since $w0 | Where-Object { $_ -match 'DH1080_FINISH' }).Count -eq 0) { Report PASS 'locked: no key exchange is started or answered' }
        else { Report FAIL 'locked: a key exchange was started or answered' }
        if ($aliceShares) {
            $from = @(Get-Events $A).Count
            Send-Raw ":$($B.Nick)!u@h NOTICE Alice :+FISH-AEAD1K abc", ':Keyed!u@h NOTICE Alice :+FISH-AEAD1K abc'
            if ((Wait-Event $A $from 'AEADSHARE error Keyed locked$') -and (Wait-Event $A $from "AEADSHARE error $($B.Nick) none$")) { Report PASS 'locked: a channel key is not taken' } else { Report FAIL 'locked: no answer to a channel key' }
            $n0 = [int](Invoke-Mc $A '$fline($active,*ReefCrypt cannot do this now: the keys are locked*,0)' -Eval)
            [void](Invoke-Mc $A "/FiSH.aeadsharekey #mpaead $($B.Nick)"); [void](Invoke-Mc $A "/FiSH.aeadrekey #mpaead $($B.Nick)"); [void](Invoke-Mc $A "/FiSH.aeadacceptkey $($B.Nick) #mpaead 000000000000")
            if ([int](Invoke-Mc $A '$fline($active,*ReefCrypt cannot do this now: the keys are locked*,0)' -Eval) -eq $n0 + 3) { Report PASS 'locked: no channel key is offered, changed or accepted' } else { Report FAIL 'locked: a command for channel keys was not refused' }
        }
        [void](Invoke-Mc $B '/FiSH.setkey Alice ecb:mpquerykey789')
        $oldNick = $B.Nick; $newNick = "Mp$($oldNick)"
        [void](Invoke-Mc $B "/nick $newNick"); $B.Nick = $newNick
        [void](Wait-Until { (Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_KeyKinds10,' + "$Net $newNick" + ')') -Eval) -match '^(legacy|both)$' } 5)
        [void](Invoke-Mc $A "/msg $newNick $(New-Marker 'nick')")
        [void](Invoke-Mc $A '/fishdebug')
        [void](Invoke-Mc $A '/window -a "Status Window"')
        if (Test-Shown $A '*Test result locked*') { Report PASS 'locked: fishdebug says so' } else { Report FAIL 'locked: fishdebug does not say so' }

        [void](Invoke-Mc $A '/FiSH.unlock')
        $d = Wait-PasswordDialog $A
        $status = Submit-Password $A $d 'zz not the password' ''
        if ($status -ceq 'Wrong password.' -and (Get-MasterStatus $A) -eq 'locked') { Report PASS 'a wrong password is refused' } else { Report FAIL "wrong password: dialog '$status', state '$(Get-MasterStatus $A)'" }
        $status = Submit-Password $A $d $password ''
        if ($status -eq '' -and (Get-MasterStatus $A) -eq 'unlocked') { Report PASS 'the password unlocks the keys' } else { Report FAIL "unlock: dialog '$status', state '$(Get-MasterStatus $A)'"; return }
        Test-MasterChannels 'unlocked after the restart'
        if ($aeadBoth -and $aliceSealsTopics) {
            [void](Send-Expect 'the topic can be read again' $A '/topic #mpaead' $A "N332 #mpaead \[AEAD $topicDate\] hello $topic$")
        }
        $m = New-Marker 'nickq'; [void](Send-Expect 'the key followed a nick change while locked' $A "/msg $newNick hello $m" $B "TEXT Alice query .*$m")
        [void](Invoke-Mc $B "/nick $oldNick"); $B.Nick = $oldNick
        [void](Wait-Until { (Invoke-Mc $B '$me' -Eval) -eq $oldNick } 5)
    }

    # ---- 36
    Scenario 'S36 master password: change, wrong password, turn off, lost line, unload, exit' {
        if (-not $aliceHasMaster) { Report SKIP 'alice build has no master password'; return }
        if ((Get-MasterStatus $A) -ne 'unlocked') { Report FAIL 'S35 did not leave the keys unlocked'; return }
        $script:Markers.Add($password); $script:Markers.Add($password2)
        [void](Invoke-Mc $A '/FiSH.masterpassword change')
        $d = Wait-PasswordDialog $A
        $status = Submit-Password $A $d 'zz not the password' $password2
        if ($status -ceq 'Wrong password.') { Report PASS 'change: a wrong old password is refused' } else { Report FAIL "change: dialog '$status'" }
        $status = Submit-Password $A $d $password ''
        if ($status -eq '' -and (Test-Shown $A '*changed the master password*')) { Report PASS 'the password is changed' } else { Report FAIL "change: dialog '$status'"; return }

        if ($aliceShares) { [void](Invoke-Mc $A ('$dll(%FiSH_dll,FiSH_GenAeadKey10,' + "$Net Shown" + ')') -Eval); [void](Invoke-Mc $A '/FiSH.aeadverify Shown'); $shown = Invoke-Mc $A '$hget(reefcrypt.fish.shown,0).item' -Eval }
        [void](Invoke-Mc $A '/FiSH.lock')
        if ($aliceShares) { if ($shown -ge 1 -and (Invoke-Mc $A '$hget(reefcrypt.fish.shown,0).item' -Eval) -notmatch '[1-9]') { Report PASS 'locking forgets the codes that were shown' } else { Report FAIL "locking does not forget the codes that were shown (before: '$shown')" } }
        if ((Get-MasterStatus $A) -eq 'locked') { Report PASS '/FiSH.lock locks the keys' } else { Report FAIL '/FiSH.lock did not lock the keys' }
        [void](Invoke-Mc $A "/msg $($MasterChans[0]) $(New-Marker 'lock')")
        [void](Invoke-Mc $A '/FiSH.unlock something')
        Start-Sleep -Seconds 2
        if ([E2EWin]::PasswordDialog([uint32]$A.Pid) -eq [IntPtr]::Zero -and (Test-Shown $A '*do not type a password here*')) { Report PASS 'text behind /FiSH.unlock is refused with a warning' } else { Report FAIL 'text behind /FiSH.unlock is not refused' }
        [void](Invoke-Mc $A '/FiSH.unlock')
        $d = Wait-PasswordDialog $A
        $status = Submit-Password $A $d $password ''
        if ($status -ceq 'Wrong password.') { Report PASS 'the old password no longer works' } else { Report FAIL "old password: dialog '$status'" }
        $status = Submit-Password $A $d $password2 ''
        if ($status -eq '' -and (Get-MasterStatus $A) -eq 'unlocked') { Report PASS 'the new password unlocks the keys' } else { Report FAIL "new password: dialog '$status'"; return }
        Test-MasterChannels 'changed'

        [void](Invoke-Mc $A '/FiSH.masterpassword remove')
        $d = Wait-PasswordDialog $A
        $status = Submit-Password $A $d $password ''
        if ($status -ceq 'Wrong password.' -and (Get-MasterStatus $A) -eq 'unlocked') { Report PASS 'remove: a wrong password is refused' } else { Report FAIL "remove: dialog '$status'" }
        $status = Submit-Password $A $d $password2 ''
        $ini = Read-BlowIni $A
        if ($status -eq '' -and (Get-MasterStatus $A) -eq 'off' -and $ini -notmatch '\+MP1 |(?m)^master=' -and $ini -match '(?m)^key=\+OK ') { Report PASS 'the password is removed, and the keys are stored as before' } else { Report FAIL "remove: dialog '$status', state '$(Get-MasterStatus $A)'"; return }
        Test-MasterChannels 'removed'

        # /FiSH.removekey tells the truth when blow.ini cannot be written.
        [void](Invoke-Mc $A '/window -a "Status Window"')
        [void](Invoke-Mc $A '/FiSH.setkey #mpgone ecb:mpgonekey12')
        $iniFile = Get-Item -LiteralPath (Join-Path $A.Dir 'blow.ini')
        $iniFile.IsReadOnly = $true
        [void](Invoke-Mc $A '/FiSH.removekey #mpgone')
        $refused = Test-Shown $A '*could not remove the key for #mpgone*'
        $iniFile.IsReadOnly = $false
        [void](Invoke-Mc $A '/FiSH.removekey #mpgone')
        if ($refused -and (Test-Shown $A '*has no key for #mpgone*') -and -not (Get-KeyValue $A '#mpgone')) { Report PASS 'removing a key reports the real result' } else { Report FAIL "removing a key: failure shown $refused" }

        # Neither password is in a variable, a log, a setting or any other file of mIRC.
        [void](Invoke-Mc $A '/saveini'); [void](Invoke-Mc $A '/flushini mirc.ini')
        $found = @(Get-ChildItem -LiteralPath $A.Dir -Recurse -File | Where-Object {
                try {
                    $fs = [IO.File]::Open($_.FullName, 'Open', 'Read', 'ReadWrite, Delete')
                    try { $bytes = [byte[]]::new($fs.Length); $fs.ReadExactly($bytes) } finally { $fs.Dispose() }
                } catch { return $false }
                $text = [Text.Encoding]::Latin1.GetString($bytes) -replace "`0"
                $text.Contains($password) -or $text.Contains($password2)
            })
        if ($found.Count -eq 0 -and [int](Invoke-Mc $A '$var(*,0)' -Eval) -gt 0) { Report PASS 'no file of mIRC has a password' } else { Report FAIL "a password is in $($found.Name -join ', ')" }
        $lines = [int](Invoke-Mc $A '$fline(Status Window,*zz one*,0)' -Eval) + [int](Invoke-Mc $A '$fline(Status Window,*zz two*,0)' -Eval)
        if ($lines -eq 0) { Report PASS 'no window shows a password' } else { Report FAIL 'a window shows a password' }

        # The master line gets lost.
        [void](Invoke-Mc $A '/FiSH.masterpassword set')
        $status = Submit-Password $A (Wait-PasswordDialog $A) '' $password
        if ($status -ne '') { Report FAIL "set again: dialog '$status'"; return }
        $iniPath = Join-Path $A.Dir 'blow.ini'; $latin1 = [Text.Encoding]::Latin1
        $whole = $latin1.GetString([IO.File]::ReadAllBytes($iniPath))
        [IO.File]::WriteAllBytes($iniPath, $latin1.GetBytes(($whole -replace '(?m)^master=.*\r?\n')))
        if ((Get-MasterStatus $A) -eq 'orphaned') { Report PASS 'a lost master line is noticed' } else { Report FAIL "lost master line: state '$(Get-MasterStatus $A)'" }
        [void](Invoke-Mc $A '/window -a "Status Window"')
        [void](Invoke-Mc $A '/FiSH.masterpassword set')
        # The message names 20 contacts and counts the others, and the scenarios before this one leave many keys.
        $count = [int](Invoke-Mc $A '$dll(%FiSH_dll,FiSH_ListKeys10,count)' -Eval); $affected = @()
        for ($i = 1; $i -le $count; $i++) {
            $part = (Invoke-Mc $A "`$dll(%FiSH_dll,FiSH_ListKeys10,$i)" -Eval) -split ' '
            if ('unreadable' -in $part[2..3]) { $affected += "$($part[1])@$($part[0])" }
        }
        if ($affected -contains "#mpecb@$Net") { Report PASS 'the key list shows the key as unreadable' } else { Report FAIL 'the key list does not show the key as unreadable' }
        $named = if ($affected.Count -gt 20) { "*affected contacts*: $($affected[0]) *$($affected[19]) and $($affected.Count - 20) more*" } else { "*affected contacts*#mpecb@$Net*" }
        if ((Test-Shown $A $named) -and (Test-Shown $A '*Restore that line from a backup?*remove these keys*')) { Report PASS 'the affected contacts and both remedies are shown' } else { Report FAIL 'the affected contacts or the remedies are not shown' }
        $w0 = @(Get-WireOut).Count
        foreach ($chan in $MasterChans) { foreach ($cmd in '/msg {0} {1}', '/msg {0} +p {1}', '/notice {0} {1}', '/topic {0} {1}') { [void](Invoke-Mc $A ($cmd -f $chan, (New-Marker 'orphan'))) } }
        [void](Invoke-Mc $A "/FiSH.setkey #mpopen $(New-Marker 'orphankey')")
        Start-Sleep -Seconds 1
        $sent = @(Wire-Since $w0 | Where-Object { $_ -match ' (PRIVMSG|NOTICE|TOPIC) ' })
        if ($sent.Count -eq 0 -and (Read-BlowIni $A) -notmatch '(?m)^key=(?!\+MP1 )') { Report PASS 'nothing is sent to them, and no key is saved' } else { Report FAIL "lost master line: sent $($sent -join ' / '), or saved a key" }
        [IO.File]::WriteAllBytes($iniPath, $latin1.GetBytes($whole))

        # Unload the DLL while the dialog is open. mIRC 7.86 ignores that; a version that does it closes the dialog.
        [void](Invoke-Mc $A '/FiSH.unlock')
        $d = Wait-PasswordDialog $A
        [void](Invoke-Mc $A "/dll -u $(Join-Path $A.Dir 'fish_10.dll')")
        Start-Sleep -Seconds 1
        if ([E2EWin]::PasswordDialog([uint32]$A.Pid) -eq [IntPtr]::Zero) { [void](Invoke-Mc $A '/FiSH.unlock'); $d = Wait-PasswordDialog $A }
        $status = Submit-Password $A $d $password ''
        if ($status -eq '' -and (Get-MasterStatus $A) -eq 'unlocked') { Report PASS 'unloading the DLL with an open dialog does no harm' } else { Report FAIL "unloading with an open dialog: dialog '$status', state '$(Get-MasterStatus $A)'" }

        # Leave mIRC while the dialog is open.
        [void](Invoke-Mc $A '/FiSH.lock')
        [void](Invoke-Mc $A '/FiSH.unlock')
        [void](Wait-PasswordDialog $A)
        $process = Get-Process -Id $A.Pid; [void]$process.Handle
        [void](Invoke-Mc $A '/exit -n' -TimeoutSec 5)
        [void](Wait-Until { $process.HasExited } 15)
        if ($process.HasExited -and $process.ExitCode -eq 0) { Report PASS 'mIRC ends normally with an open dialog' } else { Report FAIL "leaving mIRC with an open dialog: exited $($process.HasExited), code $($process.ExitCode)" }
    }
    $script:Sc = 'summary'
    $failed = $false
}
catch {
    $script:Sc = 'harness'
    Report FAIL "harness error: $($_.Exception.Message)"
}
finally {
    foreach ($i in $script:Insts) {
        try { Stop-Process -Id $i.Pid -Force -ErrorAction SilentlyContinue } catch {}
    }
    if ($web) { try { Stop-Process -Id $web.Id -Force -ErrorAction SilentlyContinue } catch {} }
    if ($hostile) { try { Stop-Process -Id $hostile.Id -Force -ErrorAction SilentlyContinue } catch {} }
    if ($ircd) { try { Stop-Process -Id $ircd.Id -Force -ErrorAction SilentlyContinue } catch {} }
    Start-Sleep -Milliseconds 800
}

if (-not $Results.Count) { $script:Sc = 'harness'; Report FAIL 'no scenario was run' }
$nPass = @($Results | Where-Object { $_ -like 'PASS*' }).Count
$nFail = @($Results | Where-Object { $_ -like 'FAIL*' }).Count
$nSkip = @($Results | Where-Object { $_ -like 'SKIP*' }).Count
Write-Host ''
Write-Host "Summary: $nPass PASS, $nFail FAIL, $nSkip SKIP" -ForegroundColor $(if ($nFail) { 'Red' } else { 'Green' })
if ($nFail -or $failed) {
    Write-Host "Work directory kept for diagnosis: $Work (wire.log, alice\events.log, bob\events.log)"
    exit 1
}
if ($ownWork -and -not $KeepWork) { Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue }
else { Write-Host "Work directory: $Work" }
exit 0
