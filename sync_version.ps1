[CmdletBinding()]
param([switch]$Check)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$rootDir = $PSScriptRoot
$utf8 = New-Object System.Text.UTF8Encoding($false)
. (Join-Path $rootDir 'read_versions.ps1')
$versions = Read-SpeedBackupVersions $rootDir
$release = $versions['build']
$releaseNumber = [int]$release.Substring(1)
# APK requires a bounded integer; this is derived metadata, not the public version.
# The offset keeps this newer than the previously distributed versionCode 2742.
$apkCode = 100000 + $releaseNumber
$cargoVersion = "$releaseNumber.0.0"
$pending = [ordered]@{}
$pending['VERSION'] = "$release`n"
function Read-Source([string]$relative) {
    return [IO.File]::ReadAllText((Join-Path $rootDir $relative)).Replace("`r`n", "`n")
}
function Replace-One([string]$body, [string]$pattern, [string]$value) {
    $regex = New-Object Text.RegularExpressions.Regex($pattern)
    if ($regex.Matches($body).Count -ne 1) { throw "Version assignment missing or duplicated: $pattern" }
    return $regex.Replace($body, [Text.RegularExpressions.MatchEvaluator]{ param($m) $value })
}
$pending['dex/app/src/main/java/com/xayah/dex/DexBuildInfo.java'] = @"
package com.xayah.dex;

/** Generated from versions.properties by sync_version.ps1. */
public final class DexBuildInfo {
    public static final String VERSION = "$($versions['dex'])";
    public static final String PATCH_BUILD = "$release";
    public static final String BUILD_TAG = PATCH_BUILD;
    public static final String R_TAG = VERSION;
    public static final String VERSION_DISPLAY = VERSION + " build=" + PATCH_BUILD;
    private DexBuildInfo() {}
}
"@ + "`n"
$pending['dex/release-version.properties'] = "version=$($versions['dex'])`nbuild=$release`nversionCode=$apkCode`n"
$pending['rust/Cargo.toml'] = Replace-One (Read-Source 'rust/Cargo.toml') '(?m)^version = "[^"]+"$' ('version = "' + $cargoVersion + '"')
$pending['rust/Cargo.lock'] = Replace-One (Read-Source 'rust/Cargo.lock') '(?m)(?<=name = "speedbackup-native-rs"\n)version = "[^"]+"' ('version = "' + $cargoVersion + '"')
foreach ($entry in $pending.GetEnumerator()) {
    $path = Join-Path $rootDir $entry.Key
    $wanted = $entry.Value.Replace("`r`n", "`n").TrimEnd("`r", "`n") + "`n"
    $current = if (Test-Path -LiteralPath $path) { [IO.File]::ReadAllText($path) } else { '' }
    if ($current -ne $wanted) {
        if ($Check) { throw "Release version metadata is stale: $($entry.Key)" }
        [IO.File]::WriteAllText($path, $wanted, $utf8)
    }
}
Write-Host "Build: $release; script: $($versions['script']); Dex: $($versions['dex']) (APK code $apkCode; Cargo $cargoVersion)"
