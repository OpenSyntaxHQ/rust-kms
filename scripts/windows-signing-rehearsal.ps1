param(
    [Parameter(Mandatory)][string]$Handoff,
    [Parameter(Mandatory)][string]$AlternateCli,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$Commit
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

if (-not $IsWindows -or $env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Run this rehearsal on a disposable GitHub-hosted Windows runner.'
}

$handoffPath = (Resolve-Path -LiteralPath $Handoff).Path
$alternatePath = (Resolve-Path -LiteralPath $AlternateCli).Path
$verifier = Join-Path $PSScriptRoot 'release_handoff.py'
$root = (New-Item -Path (Join-Path $env:RUNNER_TEMP "signing-$([Guid]::NewGuid())") -ItemType Directory).FullName
$unsigned = Join-Path $root unsigned
$accepted = Join-Path $root accepted
$rejected = Join-Path $root rejected
$schemas = Join-Path $root schemas
$cliName = 'windows-x64/kms-cli.exe'
$cert = $null
try {
    $null = New-Item -Path $unsigned -ItemType Directory
    tar.exe -xf $handoffPath -C $unsigned
    python -B $verifier fetch-schemas $schemas
    python -B $verifier verify-unsigned $unsigned --schemas $schemas --commit $Commit
    $unsignedCliDigest = (Get-FileHash -LiteralPath (Join-Path $unsigned $cliName) -Algorithm SHA384).Hash
    if ((Get-FileHash -LiteralPath $alternatePath -Algorithm SHA384).Hash -eq $unsignedCliDigest) {
        throw 'The alternate CLI must be a distinct build.'
    }

    $cert = New-SelfSignedCertificate -Type CodeSigningCert -CertStoreLocation Cert:\CurrentUser\My `
        -Subject "CN=Rust KMS Actions rehearsal $([Guid]::NewGuid())" `
        -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddHours(4)
    $publicCert = Join-Path $root rehearsal.cer
    $null = Export-Certificate -Cert $cert -FilePath $publicCert
    $null = Import-Certificate -FilePath $publicCert -CertStoreLocation Cert:\CurrentUser\Root
    $pin = $cert.GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256).ToLowerInvariant()
    Write-Host "Windows $([Environment]::OSVersion.Version), PowerShell $($PSVersionTable.PSVersion), commit $Commit"
    Write-Host "Rehearsal certificate SHA-256 $pin"

    Copy-Item -LiteralPath $unsigned -Destination $accepted -Recurse
    $windows = Join-Path $accepted 'windows-x64'
    $windowsBinaries = @(Get-ChildItem -LiteralPath $windows -File | Where-Object { $_.Extension -in '.exe', '.dll' })
    if ($windowsBinaries.Count -ne 3) { throw 'Expected the daemon, CLI and provider DLL.' }
    $signedAlternate = Join-Path $root alternate.exe
    Copy-Item -LiteralPath $alternatePath -Destination $signedAlternate
    foreach ($path in @($windowsBinaries.FullName) + $signedAlternate) {
        $null = Set-AuthenticodeSignature -LiteralPath $path -Certificate $cert -HashAlgorithm SHA256 -IncludeChain Signer
        $signature = Get-AuthenticodeSignature -LiteralPath $path
        if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode' -or
            $signature.SignerCertificate.Thumbprint -ne $cert.Thumbprint) {
            throw "Authenticode validation failed for $(Split-Path -Leaf $path): $($signature.StatusMessage)"
        }
        Write-Host "Valid embedded Authenticode signature for $(Split-Path -Leaf $path)"
    }

    Copy-Item -LiteralPath $accepted -Destination $rejected -Recurse
    Copy-Item -LiteralPath $signedAlternate -Destination (Join-Path $rejected $cliName) -Force
    $finalizeArgs = @('--unsigned', $unsigned, '--schemas', $schemas, '--commit', $Commit, '--certificate-sha256', $pin)
    python -B $verifier finalize $accepted @finalizeArgs
    $manifest = Join-Path $accepted SHA384SUMS
    foreach ($binary in $windowsBinaries) {
        $digest = (Get-FileHash -LiteralPath $binary.FullName -Algorithm SHA384).Hash.ToLowerInvariant()
        $entry = "$digest  windows-x64/$($binary.Name)"
        if (-not (Select-String -LiteralPath $manifest -Pattern $entry -SimpleMatch -Quiet)) {
            throw "Final manifest is missing the signed bytes for $($binary.Name)"
        }
    }

    $originalManifest = (Get-FileHash -LiteralPath (Join-Path $unsigned SHA384SUMS) -Algorithm SHA384).Hash
    $PSNativeCommandUseErrorActionPreference = $false
    $result = python -B $verifier finalize $rejected @finalizeArgs 2>&1
    $exitCode = $LASTEXITCODE
    $PSNativeCommandUseErrorActionPreference = $true
    $result | Write-Host
    if ($exitCode -ne 1 -or ($result -join "`n") -notmatch 'ValueError: unexpected signing-stage change: windows-x64/kms-cli\.exe:') {
        throw "Expected the alternate CLI to fail executable identity verification, got exit $exitCode."
    }
    if ((Get-FileHash -LiteralPath (Join-Path $rejected SHA384SUMS) -Algorithm SHA384).Hash -ne $originalManifest -or
        (Test-Path -LiteralPath (Join-Path $rejected SHA384SUMS.new))) {
        throw 'The rejected candidate manifest changed.'
    }
    Write-Host 'The reference finalized with signed hashes. The signed alternate was rejected and its manifest stayed intact.'
} finally {
    if ($null -ne $cert) {
        $rootCert = "Cert:\CurrentUser\Root\$($cert.Thumbprint)"
        if (Test-Path -LiteralPath $rootCert) { Remove-Item -LiteralPath $rootCert -Force }
        Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey -Force
    }
    Remove-Item -LiteralPath $root -Recurse -Force
}

exit 0
