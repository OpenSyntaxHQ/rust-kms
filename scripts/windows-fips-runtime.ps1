param(
    [Parameter(Mandatory)][string]$Stage,
    [Parameter(Mandatory)][string]$Target,
    [Parameter(Mandatory)][string]$Features
)

$ErrorActionPreference = 'Stop'
# Use the actual link instructions for this build, including cached builds.
# Cargo's private build directory layout can change across toolchains.
$providers = @(cargo build --release --locked --target $Target -p kms-daemon -p kms-cli `
    --features $Features --message-format=json-render-diagnostics |
    ForEach-Object { ConvertFrom-Json -InputObject $_ } |
    Where-Object { $_.reason -eq 'build-script-executed' -and $_.package_id -match '#aws-lc-fips-sys@' })
if ($LASTEXITCODE -ne 0) { throw "Windows FIPS build failed ($LASTEXITCODE)" }
if ($providers.Count -ne 1 -or $providers[0].package_id -notmatch '#aws-lc-fips-sys@(\d+\.\d+\.\d+)$') {
    throw "Expected one locked AWS-LC FIPS provider, found $($providers.Count)"
}
$library = "aws_lc_fips_$($Matches[1].Replace('.', '_'))_crypto"
$provider = $providers[0]
if ($provider.linked_libs -notcontains "dylib=$library") {
    throw "Expected dynamic link to $library, got $($provider.linked_libs)"
}
$runtime = @($provider.linked_paths | Where-Object { $_ -like 'native=*' } |
    ForEach-Object { Join-Path $_.Substring(7) "$library.dll" } |
    Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
if ($runtime.Count -ne 1) {
    throw "Expected one $library.dll in $($provider.linked_paths), found $($runtime.Count)"
}

$Stage = (New-Item -ItemType Directory -Path $Stage).FullName
Copy-Item -LiteralPath "target\$Target\release\kms-daemon.exe", "target\$Target\release\kms-cli.exe", $runtime[0] -Destination $Stage
& (Join-Path $Stage "kms-daemon.exe") --fips-self-test
if ($LASTEXITCODE -ne 0) { throw 'Staged FIPS self-test failed' }
& (Join-Path $Stage "kms-cli.exe") info
if ($LASTEXITCODE -ne 0) { throw 'Staged CLI check failed' }
