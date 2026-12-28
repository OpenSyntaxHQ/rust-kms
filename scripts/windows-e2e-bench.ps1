#Requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateSet(
        '81efd3d1a4c838a359757b32f2c40d007ef71bd7',
        '3791b22bc083c6a915397ac62500bffb7a4bd7d4'
    )] [string] $Revision,
    [Parameter(Mandatory)] [string] $Bin,
    [Parameter(Mandatory)] [string] $Harness,
    [Parameter(Mandatory)] [string] $Output,
    [Parameter(Mandatory)] [ValidateSet('smoke', 'full', 'telemetry')] [string] $Mode,
    [switch] $EnableProbes
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Revision = $Revision.ToLowerInvariant()
$Mode = $Mode.ToLowerInvariant()
$currentFormat = $Revision -eq '3791b22bc083c6a915397ac62500bffb7a4bd7d4'

function Assert-PlainDirectory([string] $Path) {
    $item = Get-Item -LiteralPath $Path -Force
    while ($null -ne $item) {
        if ($item -isnot [IO.DirectoryInfo] -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Expected a directory with no reparse points in its path.'
        }
        $item = $item.Parent
    }
}

function Get-LocalExecutable([string] $Path) {
    $file = Get-Item -LiteralPath $Path -Force
    if ($file -isnot [IO.FileInfo] -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected a regular executable file.'
    }
    Assert-PlainDirectory $file.DirectoryName
    $file.FullName
}

function Protect-Path([string] $Path, [bool] $Directory) {
    $inherit = if ($Directory) { 'OICI' } else { '' }
    $sections = [Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Access
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetSecurityDescriptorSddlForm("O:${sid}D:P(A;${inherit};FA;;;${sid})", $sections)
    Set-Acl -LiteralPath $Path -AclObject $acl
    $installed = Get-Acl -LiteralPath $Path
    $rules = @($installed.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    if (-not $installed.AreAccessRulesProtected -or $installed.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $sid -or
        $rules.Count -ne 1 -or $rules[0].IdentityReference.Value -ne $sid -or $rules[0].IsInherited -or
        $rules[0].FileSystemRights -ne 'FullControl' -or $rules[0].AccessControlType -ne 'Allow') {
        throw 'Private fixture ACL verification failed.'
    }
}

function New-PrivateDirectory([string] $Path) {
    New-Item -ItemType Directory -Path $Path | Out-Null
    Protect-Path $Path $true
}

function Write-PrivateText([string] $Path, [string] $Content) {
    [IO.File]::WriteAllText($Path, $Content)
    Protect-Path $Path $false
}

function New-Child([string] $Executable, [string[]] $Arguments, [bool] $Probe = $false) {
    $info = [Diagnostics.ProcessStartInfo]::new($Executable)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.WorkingDirectory = $fixtureRoot
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.RedirectStandardInput = $true
    $info.Environment['RUST_LOG'] = 'info'
    [void] $info.Environment.Remove('KMS_BENCH_PROBES')
    if ($Probe) { $info.Environment['KMS_BENCH_PROBES'] = '1' }
    foreach ($argument in $Arguments) { $info.ArgumentList.Add($argument) }
    $child = [Diagnostics.Process]::Start($info)
    try { $child.StandardInput.Close() } catch { Close-Child $child; throw }
    $child
}

function Close-Child([Diagnostics.Process] $Child, [Threading.Tasks.Task[]] $Pumps = @()) {
    try {
        if (-not $Child.HasExited) {
            try { $Child.Kill($true) } catch [InvalidOperationException] { if (-not $Child.HasExited) { throw } }
        }
        if (-not $Child.WaitForExit(10000)) { throw 'Child process cleanup timed out.' }
        foreach ($pump in $Pumps) {
            if ($null -ne $pump -and -not $pump.Wait(10000)) { throw 'Child output cleanup timed out.' }
        }
    } finally {
        $Child.Dispose()
    }
}

function Invoke-Child([string] $Executable, [string[]] $Arguments, [int] $TimeoutMs = 30000) {
    $child = New-Child $Executable $Arguments
    try {
        $stdout = $child.StandardOutput.ReadToEndAsync()
        $stderr = $child.StandardError.ReadToEndAsync()
        if (-not $child.WaitForExit($TimeoutMs)) { throw [TimeoutException]::new('Child process deadline expired.') }
        @{
            Code = $child.ExitCode
            Out = $stdout.GetAwaiter().GetResult()
            Err = $stderr.GetAwaiter().GetResult()
        }
    } finally {
        Close-Child $child
    }
}

function Get-ErrorCategory([string] $Diagnostic) {
    switch -Regex ($Diagnostic) {
        '^Benchmark: (?:DELETE|GET|POST) \S+ returned ([1-5][0-9]{2}) [^\r\n()]+ \(([A-Za-z0-9]{1,64})\)' {
            return 'http-{0}-{1}' -f $Matches[1], $Matches[2].ToLowerInvariant()
        }
        'archive calibration missed target' { return 'archive-size-calibration' }
        'rotation did not complete successfully during the interval' { return 'rotation-control' }
        'active lease count|return live lease count' { return 'lease-fixture' }
        'without successful requests' { return 'no-successful-requests' }
        'server probe' { return 'server-probe-evidence' }
        'ACL|owner SID|Access is denied|os error 5\b' { return 'permissions' }
        'sharing violation|os error (32|33)\b' { return 'sharing-or-lock' }
        'unknown field|TOML parse error|fixture identi' { return 'configuration' }
        'address already in use|os error 10048\b' { return 'listener-address' }
        'tls error|certificate|private key' { return 'tls-credentials' }
        'loopback TLS listener' { return 'listener-discovery' }
        'provider and PQ TLS priority' { return 'provider-mismatch' }
        'evidence directory|workload evidence' { return 'evidence-output' }
        'NTFS|Windows x64|no reparse points|regular executable' { return 'host-preflight' }
        'sealed|unseal' { return 'seal-state' }
        'audit' { return 'audit' }
        'timeout|timed out|deadline expired' { return 'timeout' }
        default { return 'child-failure' }
    }
}

function Get-SafeFailure([string] $Diagnostic) {
    # A child process exit code can accompany an allowlisted diagnostic category.
    if ($Diagnostic -cmatch '\A(?:[a-z-]+|http-[1-5][0-9]{2}-[a-z0-9]{1,64}) \((daemon )?exit -?[0-9]+\)\z') {
        return $Diagnostic
    }
    Get-ErrorCategory $Diagnostic
}

function Assert-Success($Result) {
    if ($Result.Code -ne 0) {
        $category = Get-ErrorCategory $Result.Err
        throw [InvalidOperationException]::new("$category (exit $($Result.Code))")
    }
}

function Get-DaemonFailure([Diagnostics.Process] $Child, [IO.FileStream] $Log, [Threading.Tasks.Task] $LogTask) {
    if (-not $Child.HasExited) { return 'readiness-timeout' }
    $LogTask.GetAwaiter().GetResult()
    $Log.Position = 0
    $buffer = [byte[]]::new(16384)
    $length = $Log.Read($buffer, 0, $buffer.Length)
    $category = Get-ErrorCategory ([Text.Encoding]::UTF8.GetString($buffer, 0, $length))
    "$category (daemon exit $($Child.ExitCode))"
}

function Set-Stage([string] $Name) {
    $script:stage = $Name
    Write-Host "Windows benchmark $Revision $Name"
}

function Toml-String([string] $Value) {
    ConvertTo-Json -Compress -InputObject $Value
}

function Invoke-Workload([string] $Workload) {
    $dir = Join-Path $fixtureRoot $Workload
    Set-Stage "$Workload fixture"
    New-PrivateDirectory $dir
    try {
        $data = Join-Path $dir 'data'
        $audit = Join-Path $dir 'audit'
        $policy = Join-Path $dir 'policy'
        $backups = Join-Path $dir 'archives'
        $identities = Join-Path $dir 'backup-identities'
        $custody = Join-Path $dir 'custody'
        foreach ($path in @($data, $audit, $policy, $backups, $identities, $custody)) { New-PrivateDirectory $path }
        $ledger = Join-Path $custody 'invocations.redb'
        $shares = Join-Path $custody 'recovery.shares'
        Write-PrivateText (Join-Path $policy 'bench.toml') @'
policy_version = 1
name = "bench"
principals = ["admin:bench"]
[[rules]]
effect = "allow"
resources = ["*"]
actions = ["*"]
'@
        $pipe = '\\.\pipe\rust-kms-bench-' + [Guid]::NewGuid().ToString('N')
        $settings = @(
            "data_dir = $(Toml-String $data)"
            "audit_dir = $(Toml-String $audit)"
            "policy_dir = $(Toml-String $policy)"
            "backup_dir = $(Toml-String $backups)"
            "socket_path = $(Toml-String $pipe)"
            "windows_pipe_allowed_sids = [$(Toml-String $sid)]"
            'pqc_preset = "pq-hybrid"'
            'audit_rotate_daily = false'
        )
        $initArgs = @('init', '--data-dir', $data, '--audit-dir', $audit, '--threshold', '3', '--shares', '5',
            '--pqc-preset', 'pq-hybrid', '--shares-output-file', $shares)
        if ($currentFormat) {
            $settings += "invocation_ledger_path = $(Toml-String $ledger)", "backup_identity_dir = $(Toml-String $identities)"
            $initArgs += '--invocation-ledger-path', $ledger
        }

        if ($Workload -eq 'backup-recipient') {
            Set-Stage "$Workload recipient generation"
            $passphrase = Join-Path $custody 'recipient.pass'
            $recipientKey = Join-Path $custody 'recipient.key'
            $recipientPublicKey = Join-Path $custody 'recipient.pub'
            $secret = [Security.Cryptography.RandomNumberGenerator]::GetBytes(48)
            try { Write-PrivateText $passphrase ([Convert]::ToBase64String($secret)) } finally { [Array]::Clear($secret) }
            Assert-Success (Invoke-Child $cli @('backup-recipient', 'generate', '--alg', 'ML-KEM-768',
                '--key-file', $recipientKey, '--public-key-file', $recipientPublicKey, '--passphrase-file', $passphrase) 60000)
            $settings += 'backup_recipient_alg = "ML-KEM-768"', 'backup_signing_key_alias = "dev/bench/sign"',
                "backup_recipient_pubkey_b64 = $(Toml-String ([IO.File]::ReadAllText($recipientPublicKey).Trim()))"
        }

        Set-Stage "$Workload TLS fixture"
        $certDir = Join-Path $dir 'certs'
        $extraClients = if ($Workload -ne 'traffic' -or $Mode -eq 'telemetry') { 0 } elseif ($Mode -eq 'smoke') { 2 } else { 250 }
        $certResult = Invoke-Child $harnessExe @('certs', $certDir, [string] $extraClients) 60000
        Assert-Success $certResult
        $pin = $certResult.Out.Trim()
        if ($pin -cnotmatch '\A[0-9a-f]{96}\z') { throw 'Invalid base TLS fixture identity.' }
        $settings += '[auth_bindings.windows_sids]', "$(Toml-String $sid) = `"admin:bench`"",
            '[auth_bindings.mtls_spkis]', "$(Toml-String $pin) = `"admin:bench`""
        if ($extraClients -ne 0) {
            $pins = [IO.File]::ReadAllLines((Join-Path $certDir 'lease-pins.txt'))
            $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            [void] $seen.Add($pin)
            if ($pins.Length -ne $extraClients) { throw 'Incorrect number of extra TLS fixture identities.' }
            for ($i = 0; $i -lt $pins.Length; $i++) {
                if ($pins[$i] -cnotmatch '\A[0-9a-f]{96}\z' -or -not $seen.Add($pins[$i])) {
                    throw 'Invalid or duplicate extra TLS fixture identity.'
                }
                $principal = 'svc:bench-lease-{0:D3}' -f $i
                $settings += "$(Toml-String $pins[$i]) = $(Toml-String $principal)"
            }
        }
        $settings += '[mtls]', 'listen_addr = "127.0.0.1:0"',
            "server_cert_pem = $(Toml-String (Join-Path $certDir 'server.pem'))",
            "server_key_pem = $(Toml-String (Join-Path $certDir 'server.key'))",
            "client_ca_pem = $(Toml-String (Join-Path $certDir 'ca.pem'))"
        $config = Join-Path $dir 'daemon.toml'
        Write-PrivateText $config ($settings -join "`n")

        Set-Stage "$Workload init"
        Assert-Success (Invoke-Child $cli $initArgs 60000)
        Set-Stage "$Workload readiness"
        $logPath = Join-Path $dir 'daemon.stderr'
        $log = [IO.File]::Open($logPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        try {
            $server = New-Child $daemon @('--config', $config) ($EnableProbes.IsPresent)
            $discard = $null
            $logTask = $null
            try {
                $discard = $server.StandardOutput.BaseStream.CopyToAsync([IO.Stream]::Null)
                $logTask = $server.StandardError.BaseStream.CopyToAsync($log)
                $clientArgs = @('--socket', $pipe, '--windows-server-sid', $sid)
                $deadline = [Diagnostics.Stopwatch]::StartNew()
                $ready = $false
                while (-not $server.HasExited -and $deadline.Elapsed.TotalSeconds -lt 30) {
                    try {
                        $status = Invoke-Child $cli ($clientArgs + 'status') 5000
                        if ($status.Code -ne 0 -and -not [string]::IsNullOrWhiteSpace($status.Out)) {
                            $health = ConvertFrom-Json -AsHashtable -InputObject $status.Out
                            if ($null -ne $health -and $health['lifecycle'] -eq 'sealed') {
                                $ready = $true
                                break
                            }
                        }
                    } catch [TimeoutException], [System.ArgumentException] {
                        # A read-only readiness probe may finish before the pipe is available.
                    }
                    Start-Sleep -Milliseconds 250
                }
                if (-not $ready) { throw [InvalidOperationException]::new((Get-DaemonFailure $server $log $logTask)) }

                $listeners = @(Get-NetTCPConnection -OwningProcess $server.Id -State Listen)
                if ($listeners.Count -ne 1 -or $listeners[0].LocalAddress -cne '127.0.0.1') {
                    throw 'Expected only one daemon-owned IPv4 loopback TLS listener.'
                }
                $address = '127.0.0.1:' + $listeners[0].LocalPort
                Set-Stage "$Workload unseal"
                Assert-Success (Invoke-Child $cli ($clientArgs + @('unseal', '--shamir-shares-file', $shares)) 60000)
                Assert-Success (Invoke-Child $cli ($clientArgs + 'status'))

                Set-Stage "$Workload measure"
                $results = Join-Path $outputDir "$Workload.jsonl"
                Assert-Success (Invoke-Child $harnessExe @('run', $Mode, $Workload, $pipe, $sid, $address,
                    $certDir, [string] $server.Id, $backups, $results) 5400000)
                if ((Get-Item -LiteralPath $results).Length -eq 0) { throw 'Empty workload evidence.' }
            } finally {
                Close-Child $server @($discard, $logTask)
            }
        } finally {
            $log.Dispose()
        }
        if ($EnableProbes) {
            Set-Stage "$Workload server probes"
            $ledgerAvailable = $currentFormat.ToString().ToLowerInvariant()
            Assert-Success (Invoke-Child $harnessExe @('probe-evidence', $logPath, $results,
                (Join-Path $outputDir 'server-probes.jsonl'), $ledgerAvailable))
        }
    } finally {
        [IO.Directory]::Delete($dir, $true)
    }
}

$stage = 'preflight'
$failure = $null
$failureStage = $null
$fixtureRoot = $null
$metadata = $null
try {
    if ($EnableProbes -and $Mode -ne 'telemetry') { throw 'Expected telemetry mode for server probes.' }
    if (-not $IsWindows -or [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64') {
        throw 'Expected Windows x64.'
    }
    if (-not [IO.Path]::IsPathFullyQualified($Output)) { throw 'Expected an absolute evidence directory.' }
    $outputDir = [IO.Path]::GetFullPath($Output)
    $daemon = Get-LocalExecutable (Join-Path $Bin 'kms-daemon.exe')
    $cli = Get-LocalExecutable (Join-Path $Bin 'kms-cli.exe')
    $harnessExe = Get-LocalExecutable $Harness
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $sid = $identity.User.Value } finally { $identity.Dispose() }
    $runnerTemp = [IO.Path]::GetFullPath($env:RUNNER_TEMP)
    Assert-PlainDirectory $runnerTemp
    $volume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($runnerTemp))
    if ($volume.DriveFormat -cne 'NTFS') { throw 'Expected NTFS for benchmark fixtures.' }
    Assert-PlainDirectory ([IO.Path]::GetDirectoryName($outputDir))
    if (-not (Test-Path -LiteralPath $outputDir)) { New-Item -ItemType Directory -Path $outputDir | Out-Null }
    Assert-PlainDirectory $outputDir
    if (@(Get-ChildItem -LiteralPath $outputDir -Force).Count -ne 0) { throw 'Expected a dedicated empty evidence directory.' }

    $newRoot = Join-Path $runnerTemp ('kms-e2e-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $newRoot | Out-Null
    $fixtureRoot = $newRoot
    Protect-Path $fixtureRoot $true
    Set-Stage 'provider self-test'
    $selfTest = Invoke-Child $daemon @('--self-test')
    Assert-Success $selfTest
    $info = Invoke-Child $cli @('info')
    Assert-Success $info
    $version = [Regex]::Match($info.Out.Trim(), '\Akms-cli api=(v[0-9.]+) platform=windows fips=false\z')
    if ($selfTest.Out.Trim() -cnotmatch '\APASS: platform=windows fips_active=false pq_tls_priority=true sha384_prefix=[a-f0-9]{4}\z' -or
        -not $version.Success) {
        throw 'Expected default provider and PQ TLS priority evidence from both release binaries.'
    }
    $os = Get-CimInstance Win32_OperatingSystem
    $processors = @(Get-CimInstance Win32_Processor)
    $metadata = [ordered] @{
        revision = $Revision
        mode = $Mode
        host_class = 'github-hosted-shared'
        architecture = 'x86_64'
        os = $os.Caption
        os_version = $os.Version
        os_build = $os.BuildNumber
        runner_image = $env:ImageOS
        runner_image_version = $env:ImageVersion
        cpu = @($processors | ForEach-Object { $_.Name.Trim() })
        logical_cpus = [Environment]::ProcessorCount
        visible_memory_kib = $os.TotalVisibleMemorySize
        fixture_filesystem = $volume.DriveFormat
        fixture_drive_type = [string] $volume.DriveType
        fixture_volume_bytes = $volume.TotalSize
        fixture_available_bytes = $volume.AvailableFreeSpace
        release_features = 'default'
        provider = 'aws-lc'
        fips_active = $false
        pq_tls_priority = 'X25519MLKEM768'
        cli_api_version = $version.Groups[1].Value
        daemon_sha256 = (Get-FileHash -LiteralPath $daemon -Algorithm SHA256).Hash.ToLowerInvariant()
        cli_sha256 = (Get-FileHash -LiteralPath $cli -Algorithm SHA256).Hash.ToLowerInvariant()
        harness_sha256 = (Get-FileHash -LiteralPath $harnessExe -Algorithm SHA256).Hash.ToLowerInvariant()
        rust_log = 'info'
        server_probes = if ($EnableProbes) { 'aggregate-v1' } else { 'off' }
        missing_server_metrics = if ($EnableProbes) { ,@() } else {
            @('executor_lag', 'lifecycle_lock_wait_and_hold', 'redb_commit_latency', 'audit_batch_size_and_sync_latency')
        }
        result = 'running'
        stage = $stage
        workloads = [ordered] @{}
    }
    $metadataPath = Join-Path $outputDir 'metadata.json'
    [IO.File]::WriteAllText($metadataPath, ($metadata | ConvertTo-Json -Depth 4))
    $workloads = if ($Mode -eq 'telemetry') { @('traffic') } else { @('traffic', 'backup-seed', 'backup-recipient') }
    foreach ($workload in $workloads) {
        try {
            Invoke-Workload $workload
            $metadata.workloads[$workload] = @{ result = 'completed' }
        } catch {
            $failure = Get-SafeFailure $_.Exception.Message
            $failureStage = $stage
            $metadata.workloads[$workload] = @{ result = 'failed'; stage = $stage; failure_category = $failure }
            Write-Host "Windows benchmark $Revision $stage failed ($failure)."
        }
        [IO.File]::WriteAllText($metadataPath, ($metadata | ConvertTo-Json -Depth 4))
    }
} catch {
    $failure = Get-SafeFailure $_.Exception.Message
    $failureStage = $stage
} finally {
    if ($null -ne $fixtureRoot) {
        try { [IO.Directory]::Delete($fixtureRoot, $true) } catch {
            $failure = 'fixture-cleanup'
            $failureStage = 'cleanup'
        }
    }
    if ($null -ne $metadata) {
        $metadata.result = if ($null -eq $failure) { 'completed' } else { 'failed' }
        $metadata.stage = if ($null -eq $failureStage) { 'complete' } else { $failureStage }
        $metadata.failure_category = $failure
        try { [IO.File]::WriteAllText($metadataPath, ($metadata | ConvertTo-Json -Depth 4)) } catch {
            $failure = 'metadata-write'
            $failureStage = 'evidence'
        }
    }
}
if ($null -ne $failure) {
    [Console]::Error.WriteLine("Windows benchmark $Revision $failureStage failed ($failure).")
    exit 1
}
