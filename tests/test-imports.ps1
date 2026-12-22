param(
    # Folder with the DLLs under test.
    [string]$FishDir = (Join-Path (Split-Path -Parent $PSScriptRoot) 'Release')
)

# ReefCrypt uses the libcrypto-3.dll that mIRC has loaded, whatever its 3.x version. If fish_10.dll
# imported a function that this copy lacks, Windows would refuse to load it and nothing would be
# encrypted. openssl-3.0-imports.txt lists the functions the DLLs may import: add one only after
# checking that OpenSSL 3.0 has it (its manual page has no later version under HISTORY).
$ErrorActionPreference = 'Stop'
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$visualStudio = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$visualStudio) {
    throw 'The Visual Studio C++ tools for x86 are required.'
}
& (Join-Path $visualStudio 'Common7\Tools\Launch-VsDevShell.ps1') -Arch x86 -HostArch amd64 -SkipAutomaticLocation

$allowed = @(Get-Content -LiteralPath (Join-Path $PSScriptRoot 'openssl-3.0-imports.txt') | Where-Object { $_ -and $_ -notlike '#*' })
$checked = 0
foreach ($name in 'fish_10.dll', 'fish_inject.dll') {
    $dll = (Resolve-Path -LiteralPath (Join-Path $FishDir $name)).Path
    $listing = & dumpbin.exe /nologo /imports $dll
    if ($LASTEXITCODE -ne 0) { throw "dumpbin could not read $dll." }
    $library = ''
    foreach ($line in $listing) {
        if ($line -match '^\s{4}(\S+\.dll)\s*$') { $library = $Matches[1]; continue }
        if ($library -notmatch '^lib(crypto|ssl)') { continue }
        if ($line -match '^\s+Ordinal\s') { throw "$name imports a function of $library by ordinal:$line" }
        if ($line -match '^\s+[0-9A-F]+ (\w+)\s*$') {
            if ($Matches[1] -cnotin $allowed) { throw "$name imports $($Matches[1]), which is not in openssl-3.0-imports.txt." }
            $checked++
        }
    }
    if ($name -eq 'fish_10.dll' -and $checked -eq 0) { throw 'No OpenSSL import was found in fish_10.dll.' }
}
Write-Host "OpenSSL import test passed ($checked functions, all in OpenSSL 3.0)"
