$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$visualStudio = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$visualStudio) {
    throw 'The Visual Studio C++ tools for x86 are required.'
}
$developerShell = Join-Path $visualStudio 'Common7\Tools\Launch-VsDevShell.ps1'
& $developerShell -Arch x86 -HostArch amd64 -SkipAutomaticLocation

$temp = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) "fish-aead-keyx-test-$([Guid]::NewGuid())")
$originalConfig = $env:OPENSSL_CONF
Push-Location $temp.FullName
try {
    # The key exchange engine with its test hooks, and the blow.ini code for the verified mark.
    & cl.exe /nologo /EHsc /std:c++20 /W4 /DUNICODE /D_UNICODE /DFISH_AEAD_KX_TEST /Fe:aead-keyx-test.exe `
        "/I$repo\include" "/I$repo\fish_10\src" "/I$repo\src" `
        "$PSScriptRoot\aead-keyx-test.cpp" "$repo\fish_10\src\aead_keyx.cpp" "$repo\fish_10\src\blowini.cpp" "$repo\fish_10\src\blowini_master.cpp" "$repo\fish_10\src\master.cpp" `
        "$repo\fish_10\src\util.cpp" "$repo\fish_10\src\blowfish.cpp" /link "/LIBPATH:$repo\lib" libcrypto.lib wininet.lib
    if ($LASTEXITCODE -ne 0) {
        throw 'The key exchange test did not compile.'
    }
    Copy-Item -LiteralPath "$repo\lib\libcrypto-3.dll" -Destination $temp.FullName
    Copy-Item -LiteralPath "$repo\lib\libcrypto-legacy.dll" -Destination $temp.FullName

    $env:OPENSSL_CONF = Join-Path $temp.FullName 'openssl.cnf'
    Set-Content -LiteralPath $env:OPENSSL_CONF -Value '# Isolate provider tests from machine configuration.' -Encoding ascii
    & .\aead-keyx-test.exe (Join-Path $temp.FullName 'blow.ini') (Join-Path $temp.FullName 'libcrypto-legacy.dll')
    if ($LASTEXITCODE -ne 0) {
        throw 'The key exchange test failed.'
    }
}
finally {
    $env:OPENSSL_CONF = $originalConfig
    Pop-Location
    Get-ChildItem -LiteralPath $temp.FullName -File | Remove-Item
    Remove-Item -LiteralPath $temp.FullName
}
