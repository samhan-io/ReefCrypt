<#
.SYNOPSIS
Tests the key list: CBlowIni::ListKeys and, when the DLLs are built, the FiSH_ListKeys10 export.

.PARAMETER FishDir
Folder with fish_10.dll (default: Release). The export is skipped when there is no DLL there.
#>
param([string]$FishDir)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
if (!$FishDir) { $FishDir = Join-Path $repo 'Release' }
$dll = Join-Path $FishDir 'fish_10.dll'
if (Test-Path -LiteralPath $dll) { $dll = (Resolve-Path -LiteralPath $dll).Path } else { $dll = $null }
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
& (Join-Path $vs 'Common7\Tools\Launch-VsDevShell.ps1') -Arch x86 -HostArch amd64 -SkipAutomaticLocation
$temp = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) "fish-key-list-$([Guid]::NewGuid())")
Push-Location $temp.FullName
try {
    & cl.exe /nologo /EHsc /std:c++20 /DUNICODE /D_UNICODE /Fe:key-list-test.exe `
        "/I$repo\src" "/I$repo\include" "/I$repo\fish_10\src" `
        "$PSScriptRoot\key-list-test.cpp" "$repo\fish_10\src\aead_keyx.cpp" "$repo\fish_10\src\blowini.cpp" "$repo\fish_10\src\blowini_master.cpp" "$repo\fish_10\src\master.cpp" `
        "$repo\fish_10\src\util.cpp" "$repo\fish_10\src\blowfish.cpp" /link "/LIBPATH:$repo\lib" libcrypto.lib wininet.lib
    if ($LASTEXITCODE) { throw 'The key list test did not compile.' }
    Copy-Item -LiteralPath "$repo\lib\libcrypto-3.dll" -Destination $temp.FullName
    Copy-Item -LiteralPath "$repo\lib\libcrypto-legacy.dll" -Destination $temp.FullName
    $arguments = @((Join-Path $temp.FullName 'libcrypto-legacy.dll'))
    if ($dll) { $arguments += $dll }
    else { Write-Warning "No fish_10.dll in $FishDir`: the export is not tested." }
    & .\key-list-test.exe @arguments
    if ($LASTEXITCODE) { throw 'The key list test failed.' }
}
finally {
    Pop-Location
    Get-ChildItem -LiteralPath $temp.FullName -File | Remove-Item
    Remove-Item -LiteralPath $temp.FullName
}
