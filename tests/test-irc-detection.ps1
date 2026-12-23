$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
& (Join-Path $vs 'Common7\Tools\Launch-VsDevShell.ps1') -Arch x86 -HostArch amd64 -SkipAutomaticLocation
$temp = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) "fish-irc-detection-$([Guid]::NewGuid())")
Push-Location $temp.FullName
try {
    & cl.exe /nologo /EHsc /std:c++20 /DUNICODE /D_UNICODE "/I$repo\src" "/I$repo\fish_inject\src" /Fe:irc-detection-test.exe `
        "$PSScriptRoot\irc-detection-test.cpp" "$repo\fish_inject\src\socket.cpp" "$repo\fish_inject\src\inject-engines.cpp" `
        /link user32.lib ws2_32.lib
    if ($LASTEXITCODE) { throw 'The IRC detection test did not compile.' }
    & .\irc-detection-test.exe
    if ($LASTEXITCODE) { throw 'The IRC detection test failed.' }
}
finally {
    Pop-Location
    Get-ChildItem -LiteralPath $temp.FullName -File | Remove-Item
    Remove-Item -LiteralPath $temp.FullName
}
