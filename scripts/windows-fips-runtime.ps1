param([Parameter(Mandatory)][string]$TargetDir)

$ErrorActionPreference = 'Stop'
# The locked FIPS build enables crypto only. Require its MSVC runtime DLL.
$provider = cargo tree --locked --target x86_64-pc-windows-msvc -p kms-daemon -p kms-cli --features "kms-daemon/fips,kms-cli/fips" -i aws-lc-fips-sys --depth 0 --color never
if ($LASTEXITCODE -ne 0 -or $provider -isnot [string] -or $provider -notmatch '^aws-lc-fips-sys v(\d+\.\d+\.\d+)$') {
  throw "Cannot identify the locked AWS-LC FIPS provider"
}
$dllName = "aws_lc_fips_$($Matches[1].Replace('.', '_'))_crypto.dll"
$dlls = @(Get-ChildItem -Path "$TargetDir\build\aws-lc-fips-sys-*\out\build\artifacts\$dllName" -File)
if ($dlls.Count -ne 1) { throw "Expected one $dllName, found $($dlls.Count)" }
$dlls[0]
