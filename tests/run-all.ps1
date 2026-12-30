<#
.SYNOPSIS
Runs all unit tests (tests\test-*.ps1) at the same time and shows the output of each one.

.DESCRIPTION
Build ReefCrypt first: some tests use the DLLs in Release. A new test-*.ps1 is included without
any change here. The exit code is 1 if a test fails.
.PARAMETER Long
Gives tests\test-master.ps1 more random files. For the last test before a release.
.PARAMETER Jobs
How many tests run at the same time (default: a quarter of the processors, at least 2).
#>
param([switch]$Long, [int]$Jobs = [Math]::Max(2, [Environment]::ProcessorCount / 4))

$ErrorActionPreference = 'Stop'
$dlls = 'fish_10.dll', 'fish_inject.dll' | ForEach-Object { Join-Path $PSScriptRoot "..\Release\$_" }
if ($dlls | Where-Object { !(Test-Path -LiteralPath $_) }) { throw 'Build ReefCrypt first (Release, Win32).' }
# The longest test starts first.
$tests = Get-ChildItem -LiteralPath $PSScriptRoot -Filter 'test-*.ps1' | Sort-Object { $_.Name -ne 'test-master.ps1' }, Name
$results = @($tests | ForEach-Object -ThrottleLimit $Jobs -Parallel {
    $arguments = @('-NoProfile', '-NonInteractive', '-File', $_.FullName)
    if ($using:Long -and $_.Name -eq 'test-master.ps1') { $arguments += '-Long' }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $output = & (Get-Process -Id $PID).Path @arguments 2>&1 | Out-String
    $code = $LASTEXITCODE
    Write-Host "===== $($_.Name)`n$($output.TrimEnd())`n"
    [pscustomobject]@{ Test = $_.Name; Result = if ($code) { "FAILED ($code)" } else { 'passed' }; Seconds = [int]$watch.Elapsed.TotalSeconds }
})
$results | Sort-Object Test | Format-Table -AutoSize | Out-String | Write-Host
if ($results.Count -ne $tests.Count -or ($results | Where-Object Result -ne 'passed')) { exit 1 }
exit 0
