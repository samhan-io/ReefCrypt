<#
.SYNOPSIS
Tests the master password of blow.ini: vectors, failures and crashes at every step of a rewrite,
IRC lines while the keys are locked and, with a built fish_10.dll, its password dialog.

.PARAMETER FishDir
Folder with fish_10.dll (default: Release). The dialog is skipped when there is no DLL there.
.PARAMETER OldRelease
Folder of an older release, for example 1.2.0. Checks that it neither changes a protected file nor
sends plaintext, and that both versions write the same bytes when there is no master password.
.PARAMETER Long
Tries 500 random files instead of 60. For the last test before a release.
#>
param([string]$FishDir, [string]$OldRelease, [switch]$Long)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
if (!$FishDir) { $FishDir = Join-Path $repo 'Release' }
$dll = Join-Path $FishDir 'fish_10.dll'
if (Test-Path -LiteralPath $dll) { $dll = (Resolve-Path -LiteralPath $dll).Path } else { $dll = $null }
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
& (Join-Path $vs 'Common7\Tools\Launch-VsDevShell.ps1') -Arch x86 -HostArch amd64 -SkipAutomaticLocation
$temp = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) "fish-master-$([Guid]::NewGuid())")
Push-Location $temp.FullName
try {
    & cl.exe /nologo /EHsc /std:c++20 /utf-8 /DUNICODE /D_UNICODE /DOPENSSL_SUPPRESS_DEPRECATED /DFISH_MASTER_TEST `
        "/I$repo\src" "/I$repo\include" "/I$repo\fish_10\src" /Fe:master-test.exe `
        "$PSScriptRoot\master-test.cpp" "$repo\fish_10\src\blowini.cpp" "$repo\fish_10\src\blowini_master.cpp" `
        "$repo\fish_10\src\master.cpp" "$repo\fish_10\src\master_dialog.cpp" "$repo\fish_10\src\util.cpp" `
        "$repo\fish_10\src\blowfish.cpp" "$repo\fish_10\src\blowfish_cbc.cpp" "$repo\fish_10\src\dh1080.cpp" `
        "$repo\fish_10\src\aead.cpp" "$repo\fish_10\src\aead_keyx.cpp" "$repo\fish_10\src\aead_share.cpp" `
        /link "/LIBPATH:$repo\lib" libcrypto.lib wininet.lib user32.lib
    if ($LASTEXITCODE) { throw 'The master password test did not compile.' }
    Copy-Item -LiteralPath "$repo\lib\libcrypto-3.dll" -Destination $temp.FullName
    Copy-Item -LiteralPath "$repo\lib\libcrypto-legacy.dll" -Destination $temp.FullName
    & cl.exe /nologo /EHsc /LD "/I$repo\src" /Fe:fish_inject.dll "$PSScriptRoot\compat\inject-stub.cpp"
    if ($LASTEXITCODE) { throw 'The injector stub did not compile.' }
    $arguments = @((Join-Path $temp.FullName 'libcrypto-legacy.dll'))
    if ($dll) { $arguments += $dll }
    else { Write-Warning "No fish_10.dll in $FishDir`: the dialog is not tested." }

    # The slow tests run in processes of their own, each in its own folder. The last process runs all
    # others, so a new test is never left out.
    $slow = 'TestInjectedFailures', 'TestRaces', 'TestHeaders', 'TestForcedOrder', 'TestCrashes'
    $parts = @($slow | ForEach-Object { @{ name = $_; FISH_MASTER_ONLY = $_ } })
    $files = if ($Long) { 500 } else { 60 }
    $share = if ($Long) { 50 } else { 20 }
    for ($first = 0; $first -lt $files; $first += $share) {
        $parts += @{ name = "TestRandomFiles-$first"; FISH_MASTER_ONLY = 'TestRandomFiles'; FISH_MASTER_FIRST = "$first"; FISH_MASTER_ROUNDS = "$share" }
    }
    $parts += @{ name = 'others'; FISH_MASTER_EXCEPT = "$slow TestRandomFiles" }
    $failed = @($parts | ForEach-Object -ThrottleLimit ([Math]::Clamp([Environment]::ProcessorCount / 2, 2, 8)) -Parallel {
        $part = $_
        $folder = New-Item -ItemType Directory -Path (Join-Path $using:temp.FullName $part.name)
        Copy-Item -Path (Join-Path $using:temp.FullName '*') -Include '*.exe', '*.dll' -Destination $folder.FullName
        $start = [Diagnostics.ProcessStartInfo]::new((Join-Path $folder.FullName 'master-test.exe'))
        $using:arguments | ForEach-Object { $start.ArgumentList.Add($_) }
        $start.WorkingDirectory = $folder.FullName
        $start.RedirectStandardOutput = $true
        $part.Keys | Where-Object { $_ -ne 'name' } | ForEach-Object { $start.Environment[$_] = $part[$_] }
        $process = [Diagnostics.Process]::Start($start)
        $output = $process.StandardOutput.ReadToEnd()
        $process.WaitForExit()
        Write-Host "== $($part.name)`n$($output.TrimEnd())"
        if ($process.ExitCode) { "$($part.name) (exit code $($process.ExitCode))" }
    })
    if ($failed) { throw "The master password test failed: $($failed -join ', ')." }

    if ($OldRelease -and $dll) {
        $folders = @{ old = (Resolve-Path -LiteralPath $OldRelease).Path; new = Split-Path -Parent $dll }
        $output = @{}
        New-Item -ItemType Directory -Path protected | Out-Null
        & .\master-test.exe prepare $arguments[0] protected
        if ($LASTEXITCODE) { throw 'The protected file was not written.' }
        foreach ($name in 'old', 'new') {
            New-Item -ItemType Directory -Path $name | Out-Null
            Copy-Item protected\protected.ini $name
            $output[$name] = & .\master-test.exe old $arguments[0] $folders[$name] (Join-Path $temp.FullName $name)
            if ($LASTEXITCODE) { throw "The test with the $name release failed." }
        }
        Write-Host 'The older release with a protected blow.ini:'
        $output.old | Where-Object { $_ -notmatch '^\d ' } | ForEach-Object { Write-Host "  $_" }
        $open = @{}
        foreach ($name in 'old', 'new') { $open[$name] = @($output[$name] | Where-Object { $_ -match '^\d ' }) }
        if (!$open.old -or ($open.old -join "`n") -cne ($open.new -join "`n")) { throw 'The two versions read different keys.' }
        $files = @(Get-ChildItem old\open*.ini)
        # The bytes as Latin-1 text, without the start time that every version writes. The UTF-16 file has a zero after each letter.
        $read = { param($path) [Text.Encoding]::Latin1.GetString([IO.File]::ReadAllBytes($path)) -replace '(S\0?t\0?a\0?r\0?t\0?U\0?p\0?=\0?)(\d\0?)+', '$1' }
        foreach ($file in $files) {
            if ((& $read $file.FullName) -cne (& $read (Join-Path $temp.FullName "new\$($file.Name)"))) { throw "The two versions wrote a different $($file.Name)." }
        }
        Write-Host "Both versions read the same keys and wrote the same bytes ($($files.Count) files without a master password)."
    }
}
finally {
    Pop-Location
    Remove-Item -LiteralPath $temp.FullName -Recurse -Force
}
