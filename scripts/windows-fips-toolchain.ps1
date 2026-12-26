param(
    [Parameter(Mandatory)][ValidateSet('x86_64-pc-windows-msvc', 'aarch64-pc-windows-msvc')]
    [string]$Target
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if ((rustc -vV) -notcontains "host: $Target") {
    throw "The job must use a native Rust toolchain for $Target"
}

# Bindgen needs libclang for the host. The runner images also supply Go, CMake and Ninja.
foreach ($tool in 'go', 'cmake', 'ninja') {
    Get-Command "$tool.exe" -CommandType Application | Select-Object Name, Source
}
$llvm = Join-Path $env:ProgramFiles 'LLVM\bin'
if (!(Test-Path -LiteralPath "$llvm\libclang.dll" -PathType Leaf)) {
    throw "Missing libclang in $llvm"
}
"LIBCLANG_PATH=$llvm" >> $env:GITHUB_ENV
$llvm >> $env:GITHUB_PATH

if ($Target -eq 'x86_64-pc-windows-msvc') {
    choco install nasm --version=3.2.0 --yes --no-progress
    "$env:ProgramFiles\NASM" >> $env:GITHUB_PATH
} else {
    if (!(Test-Path -LiteralPath "$llvm\clang-cl.exe" -PathType Leaf)) {
        throw "Missing clang-cl in $llvm"
    }
    # The locked provider sets the ARM64 compiler; its FIPS build uses Ninja.
    "AWS_LC_FIPS_SYS_CMAKE_GENERATOR=Ninja" >> $env:GITHUB_ENV
}
