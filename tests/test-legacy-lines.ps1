$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
& (Join-Path $vs 'Common7\Tools\Launch-VsDevShell.ps1') -Arch x86 -HostArch amd64 -SkipAutomaticLocation
$temp = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) "fish-legacy-lines-$([Guid]::NewGuid())")
Push-Location $temp.FullName
try {
    & cl.exe /nologo /EHsc /std:c++20 /DFISH_AEAD_TEST /DUNICODE /D_UNICODE /DOPENSSL_SUPPRESS_DEPRECATED `
        "/I$repo\src" "/I$repo\include" "/I$repo\fish_10\src" "/I$repo\fish_inject\src" /Fe:legacy-lines-test.exe `
        "$PSScriptRoot\legacy-lines-test.cpp" "$repo\fish_10\src\blowini.cpp" "$repo\fish_10\src\blowini_master.cpp" "$repo\fish_10\src\master.cpp" "$repo\fish_10\src\master_dialog.cpp" "$repo\fish_10\src\util.cpp" `
        "$repo\fish_10\src\blowfish.cpp" "$repo\fish_10\src\blowfish_cbc.cpp" "$repo\fish_10\src\dh1080.cpp" `
        "$repo\fish_10\src\aead.cpp" "$repo\fish_10\src\aead_keyx.cpp" "$repo\fish_10\src\aead_share.cpp" `
        "$repo\fish_inject\src\socket.cpp" "$repo\fish_inject\src\inject-engines.cpp" `
        /link "/LIBPATH:$repo\lib" libcrypto.lib wininet.lib user32.lib ws2_32.lib
    if ($LASTEXITCODE) { throw 'The legacy line test did not compile.' }
    Copy-Item -LiteralPath "$repo\lib\libcrypto-3.dll" -Destination $temp.FullName
    Copy-Item -LiteralPath "$repo\lib\libcrypto-legacy.dll" -Destination $temp.FullName
    # The slow tests run in processes of their own, each in its own folder, and two of them in four parts.
    # The last process runs all others, so a new test is never left out.
    $slow = 'TestNameMatrix', 'TestListBeforeCr'
    $parts = @(foreach ($name in $slow) { 0..3 | ForEach-Object { @{ name = "$name-$_"; FISH_LINES_ONLY = $name; FISH_LINES_PART = "$_" } } })
    $parts += @{ name = 'others'; FISH_LINES_EXCEPT = "$slow" }
    $failed = @($parts | ForEach-Object -ThrottleLimit ([Math]::Clamp([Environment]::ProcessorCount / 2, 2, 8)) -Parallel {
        $part = $_
        $folder = New-Item -ItemType Directory -Path (Join-Path $using:temp.FullName $part.name)
        Copy-Item -Path (Join-Path $using:temp.FullName '*') -Include '*.exe', '*.dll' -Destination $folder.FullName
        $start = [Diagnostics.ProcessStartInfo]::new((Join-Path $folder.FullName 'legacy-lines-test.exe'))
        $start.ArgumentList.Add((Join-Path $folder.FullName 'libcrypto-legacy.dll'))
        $start.WorkingDirectory = $folder.FullName
        $start.RedirectStandardOutput = $true
        $part.Keys | Where-Object { $_ -ne 'name' } | ForEach-Object { $start.Environment[$_] = $part[$_] }
        $process = [Diagnostics.Process]::Start($start)
        $output = $process.StandardOutput.ReadToEnd()
        $process.WaitForExit()
        Write-Host "== $($part.name)`n$($output.TrimEnd())"
        if ($process.ExitCode) { "$($part.name) (exit code $($process.ExitCode))" }
    })
    if ($failed) { throw "The legacy line test failed: $($failed -join ', ')." }
}
finally {
    Pop-Location
    Remove-Item -LiteralPath $temp.FullName -Recurse -Force
}
