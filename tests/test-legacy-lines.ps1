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
    & .\legacy-lines-test.exe (Join-Path $temp.FullName 'libcrypto-legacy.dll')
    if ($LASTEXITCODE) { throw 'The legacy line test failed.' }
}
finally {
    Pop-Location
    Get-ChildItem -LiteralPath $temp.FullName -File | Remove-Item
    Remove-Item -LiteralPath $temp.FullName
}
