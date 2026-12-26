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
    $clangCl = Join-Path $llvm 'clang-cl.exe'
    if (!(Test-Path -LiteralPath $clangCl -PathType Leaf)) {
        throw "Missing clang-cl in $llvm"
    }
    # The FIPS provider uses Ninja and cmake-rs also uses CC for assembly.
    # Select ClangCL explicitly so Ninja does not pick MSVC cl.exe for ASM.
    "AWS_LC_FIPS_SYS_CMAKE_GENERATOR=Ninja" >> $env:GITHUB_ENV
    "AWS_LC_FIPS_SYS_CC_aarch64_pc_windows_msvc=$clangCl" >> $env:GITHUB_ENV
    "AWS_LC_FIPS_SYS_CXX_aarch64_pc_windows_msvc=$clangCl" >> $env:GITHUB_ENV
}
