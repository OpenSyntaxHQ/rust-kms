$ErrorActionPreference = 'Stop'
# The Windows 2022 image supplies Go, CMake, Ninja and LLVM. The locked
# aws-lc-fips-sys build uses its bindgen crate directly with libclang.
foreach ($tool in 'go', 'cmake', 'ninja') {
    Get-Command "$tool.exe" -CommandType Application | Select-Object Name, Source
}
$llvm = Join-Path $env:ProgramFiles 'LLVM\bin'
if (!(Test-Path -LiteralPath "$llvm\libclang.dll" -PathType Leaf)) {
    throw "Missing libclang in $llvm"
}
"LIBCLANG_PATH=$llvm" >> $env:GITHUB_ENV
choco install nasm --version=3.2.0 --yes --no-progress
if ($LASTEXITCODE -ne 0) { throw "NASM installation failed ($LASTEXITCODE)" }
"$env:ProgramFiles\NASM" >> $env:GITHUB_PATH
