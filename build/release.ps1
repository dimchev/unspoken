#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Builds release artifacts for Unspoken: trimmed single-file binaries per platform, archives, SHA256SUMS,
    a CycloneDX SBOM and rendered package manifests (winget, Homebrew, .deb on Linux). Nothing is uploaded.

.EXAMPLE
    ./build/release.ps1 -Rids win-x64 -SkipTests                      # quick local check
    ./build/release.ps1 -Repo nikolaydimchev/unspoken                  # full set
    ./build/release.ps1 -Rids win-x64,win-arm64 -SignWindows -CertThumbprint ABC...   # Authenticode-signed
    ./build/release.ps1 -PackageOnly -Repo owner/repo                 # CI: archives from several machines already in dist/

.NOTES
    Signing:  Windows: signtool + a code-signing certificate in the store (thumbprint) - run on Windows.
              macOS:   codesign with a Developer ID identity, then notarytool with a stored keychain profile - run on a Mac.
    .deb:     built on Linux when dpkg-deb is available.
#>
[CmdletBinding()]
param(
    [string[]] $Rids = @('win-x64', 'win-arm64', 'linux-x64', 'linux-arm64', 'osx-x64', 'osx-arm64'),
    [string] $Out = 'dist',
    # GitHub "owner/repo": used for download URLs in the package manifests.
    [string] $Repo = 'OWNER/REPO',
    [switch] $SkipTests,
    # Skip building; checksum, SBOM and manifests for the archives already in -Out.
    [switch] $PackageOnly,
    [switch] $SignWindows,
    [string] $CertThumbprint = $env:UNSPOKEN_SIGN_CERT_THUMBPRINT,
    [string] $TimestampUrl = 'http://timestamp.digicert.com',
    [switch] $SignMac,
    [string] $MacIdentity = $env:UNSPOKEN_MAC_IDENTITY,
    [string] $NotaryProfile = $env:UNSPOKEN_NOTARY_PROFILE
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path $PSScriptRoot -Parent
Push-Location $root
try {
    [xml] $props = Get-Content (Join-Path $root 'Directory.Build.props')
    $version = @($props.Project.PropertyGroup | ForEach-Object { $_.Version } | Where-Object { $_ })[0]
    $outDir = Join-Path $root $Out
    $staging = Join-Path $outDir 'staging'
    if (-not $PackageOnly) {
        Remove-Item $outDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    New-Item -ItemType Directory $staging -Force | Out-Null
    Write-Host "Unspoken $version -> $outDir"
    if ($PackageOnly) { $Rids = @(); $SkipTests = $true }

    if (-not $SkipTests) {
        dotnet test Unspoken.slnx -nologo -c Release
        if ($LASTEXITCODE -ne 0) { throw 'Tests failed.' }
    }

    function Publish([string] $project, [string] $rid, [string] $dest) {
        dotnet publish $project -c Release -r $rid --self-contained -p:PublishSingleFile=true -p:PublishTrimmed=true `
            -p:DebugType=none -o $dest -nologo
        if ($LASTEXITCODE -ne 0) { throw "Publishing $project for $rid failed." }
    }

    function Sign([string] $rid, [string] $file) {
        if ($rid -like 'win-*' -and $SignWindows) {
            if (-not $CertThumbprint) { throw 'SignWindows needs -CertThumbprint (or UNSPOKEN_SIGN_CERT_THUMBPRINT).' }
            signtool sign /sha1 $CertThumbprint /fd sha256 /tr $TimestampUrl /td sha256 /d 'Unspoken' $file
            if ($LASTEXITCODE -ne 0) { throw "Signing $file failed." }
            signtool verify /pa $file | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "Signature check of $file failed." }
        }
        elseif ($rid -like 'osx-*' -and $SignMac) {
            if (-not $IsMacOS) { throw 'macOS signing must run on a Mac.' }
            if (-not $MacIdentity) { throw 'SignMac needs -MacIdentity ("Developer ID Application: ...").' }
            codesign --force --options runtime --timestamp --sign $MacIdentity $file
            if ($LASTEXITCODE -ne 0) { throw "codesign of $file failed." }
        }
    }

    function Archive([string] $rid, [string] $name, [string] $dir) {
        Copy-Item LICENSE, NOTICE, README.md $dir
        if ($rid -like 'osx-*' -and $SignMac) {
            if (-not $NotaryProfile) { throw 'SignMac needs -NotaryProfile (xcrun notarytool store-credentials ...).' }
            $zip = Join-Path $outDir "$name-notarize.zip"
            ditto -c -k --keepParent $dir $zip
            xcrun notarytool submit $zip --keychain-profile $NotaryProfile --wait
            if ($LASTEXITCODE -ne 0) { throw "Notarization of $name failed." }
            Remove-Item $zip
        }

        if ($rid -like 'win-*') {
            $archive = Join-Path $outDir "$name.zip"
            Compress-Archive -Path (Join-Path $dir '*') -DestinationPath $archive
        }
        else {
            $archive = Join-Path $outDir "$name.tar.gz"
            tar -czf $archive -C $dir .
            if ($LASTEXITCODE -ne 0) { throw "tar failed for $name." }
        }

        return $archive
    }

    foreach ($rid in $Rids) {
        $dir = Join-Path $staging "unspoken-$version-$rid"
        Publish 'src/Unspoken.Cli' $rid $dir
        $exe = Join-Path $dir ($(if ($rid -like 'win-*') { 'unspoken.exe' } else { 'unspoken' }))
        Sign $rid $exe
        Archive $rid "unspoken-$version-$rid" $dir | Out-Null

        if ($IsLinux -and $rid -like 'linux-*' -and (Get-Command dpkg-deb -ErrorAction SilentlyContinue)) {
            $arch = if ($rid -eq 'linux-x64') { 'amd64' } else { 'arm64' }
            $pkg = Join-Path $staging "deb-$arch"
            New-Item -ItemType Directory "$pkg/DEBIAN", "$pkg/usr/bin", "$pkg/usr/share/doc/unspoken" -Force | Out-Null
            Copy-Item $exe "$pkg/usr/bin/unspoken"
            chmod 755 "$pkg/usr/bin/unspoken"
            Copy-Item LICENSE, NOTICE "$pkg/usr/share/doc/unspoken/"
            (Get-Content packaging/deb/control) -replace '{{VERSION}}', $version -replace '{{ARCH}}', $arch |
                Set-Content "$pkg/DEBIAN/control"
            $deb = Join-Path $outDir "unspoken_${version}_$arch.deb"
            dpkg-deb --root-owner-group --build $pkg $deb
            if ($LASTEXITCODE -ne 0) { throw "dpkg-deb failed for $arch." }
        }
    }

    # Checksums: what people (and package managers) verify downloads against.
    $hashes = [ordered]@{}
    foreach ($file in Get-ChildItem $outDir -File | Where-Object Name -Match '\.(zip|tar\.gz|deb)$' | Sort-Object Name) {
        $hashes[$file.Name] = (Get-FileHash $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    if ($hashes.Count -eq 0) { throw "No archives in $outDir." }
    $hashes.GetEnumerator() | ForEach-Object { "$($_.Value)  $($_.Key)" } | Set-Content (Join-Path $outDir 'SHA256SUMS.txt')

    # SBOM (CycloneDX 1.5): every NuGet package the shipped projects resolve, plus the .NET SDK used.
    $components = [System.Collections.Generic.List[object]]::new()
    $components.Add([ordered]@{ type = 'framework'; name = '.NET SDK'; version = (dotnet --version) })
    $seen = @{}
    foreach ($project in 'src/Unspoken.Core', 'src/Unspoken.Sources', 'src/Unspoken.Cli') {
        $assets = Get-Content (Join-Path $project 'obj/project.assets.json') -Raw | ConvertFrom-Json
        foreach ($lib in $assets.libraries.PSObject.Properties | Where-Object { $_.Value.type -eq 'package' }) {
            if ($seen.ContainsKey($lib.Name)) { continue }
            $seen[$lib.Name] = $true
            $id, $ver = $lib.Name -split '/'
            if ($id -eq 'Microsoft.NET.ILLink.Tasks') { continue }   # build-time trimmer, not shipped
            $components.Add([ordered]@{ type = 'library'; name = $id; version = $ver; purl = "pkg:nuget/$id@$ver" })
        }
    }
    [ordered]@{
        bomFormat   = 'CycloneDX'
        specVersion = '1.5'
        version     = 1
        metadata    = [ordered]@{
            timestamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            component = [ordered]@{ type = 'application'; name = 'unspoken'; version = $version; licenses = @(@{ license = @{ id = 'Apache-2.0' } }) }
        }
        components  = $components
    } | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $outDir 'sbom.cdx.json')

    # Package manifests, rendered with this release's URLs and hashes.
    $base = "https://github.com/$Repo/releases/download/v$version"
    $tokens = @{ '{{VERSION}}' = $version; '{{BASE_URL}}' = $base; '{{REPO_URL}}' = "https://github.com/$Repo" }
    foreach ($rid in 'win-x64', 'win-arm64', 'osx-x64', 'osx-arm64', 'linux-x64', 'linux-arm64') {
        $key = ($rid -replace '-', '_').ToUpperInvariant()
        $file = "unspoken-$version-$rid.$(if ($rid -like 'win-*') { 'zip' } else { 'tar.gz' })"
        $tokens["{{SHA_$key}}"] = if ($hashes.Contains($file)) { $hashes[$file] } else { 'NOT-BUILT' }
    }
    Remove-Item (Join-Path $outDir 'packaging') -Recurse -Force -ErrorAction SilentlyContinue
    foreach ($template in Get-ChildItem packaging -Recurse -File -Include *.yaml, *.rb) {
        $text = Get-Content $template.FullName -Raw
        foreach ($t in $tokens.GetEnumerator()) { $text = $text.Replace($t.Key, $t.Value) }
        $dest = Join-Path $outDir "packaging/$($template.Directory.Name)"
        New-Item -ItemType Directory $dest -Force | Out-Null
        Set-Content (Join-Path $dest $template.Name) $text -NoNewline
    }

    Remove-Item $staging -Recurse -Force
    Write-Host "`nArtifacts in ${outDir}:"
    Get-ChildItem $outDir -File | ForEach-Object { Write-Host "  $($_.Name)" }
    if ($Repo -eq 'OWNER/REPO') {
        Write-Warning 'Package manifests use the placeholder repo OWNER/REPO. Pass -Repo owner/repo once the GitHub repository exists.'
    }
}
finally {
    Pop-Location
}
