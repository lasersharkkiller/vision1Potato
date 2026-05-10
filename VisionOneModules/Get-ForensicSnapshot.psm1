function Get-ForensicSnapshot {
    <#
    .SYNOPSIS
        Rapid forensic artifact collection from a local or remote Windows host.

    .DESCRIPTION
        Collects key forensic artifacts in seconds and packages them into a
        timestamped ZIP file for rapid triage. Designed for situations
        where speed matters more than completeness.

        Artifacts collected:
          - Running processes (full path, parent, command line, hash)
          - Network connections (netstat equivalent with process names)
          - Scheduled tasks (all, highlighting non-Microsoft)
          - Local administrators group members
          - Running and auto-start services
          - Startup registry keys (Run/RunOnce)
          - Recently modified files in sensitive paths
          - Logged-on users
          - Recent Security/System event logs (last N entries)
          - Installed software (quick registry read)
          - DNS cache

    .PARAMETER ComputerName
        Target host. Default: localhost (current machine).

    .PARAMETER OutputPath
        Directory to save the ZIP. Default: .\reports\forensics

    .PARAMETER EventLogCount
        Number of recent Security event log entries to collect. Default: 500

    .PARAMETER Credential
        PSCredential for remote collection. If omitted, uses current user context.

    .PARAMETER OpenFolder
        Opens the output folder after collection.
    #>
    [CmdletBinding()]
    param(
        [string]$ComputerName  = $env:COMPUTERNAME,
        [string]$OutputPath    = '.\reports\forensics',
        [int]$EventLogCount    = 500,
        [System.Management.Automation.PSCredential]$Credential = $null,
        [switch]$OpenFolder
    )

    if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }

    $ts       = Get-Date -Format 'yyyyMMdd_HHmmss'
    $label    = $ComputerName.ToUpper() -replace '[^A-Z0-9_-]', '_'
    $workDir  = Join-Path $OutputPath "snapshot_${label}_$ts"
    New-Item -ItemType Directory -Path $workDir -Force | Out-Null

    Write-Host ""
    Write-Host "  FORENSIC SNAPSHOT - $ComputerName" -ForegroundColor Cyan
    Write-Host ("  " + "="*50) -ForegroundColor DarkCyan
    Write-Host "  Output: $workDir" -ForegroundColor Gray
    Write-Host ""

    # =========================================================================
    # COLLECTION SCRIPT BLOCK (runs locally or via PSRemoting)
    # =========================================================================
    $collectBlock = {
        param([int]$evtCount)
        $data = @{}

        # 1. Processes
        try {
            $procs = Get-WmiObject Win32_Process -ErrorAction SilentlyContinue | ForEach-Object {
                $procOwner = try { $_.GetOwner().User } catch { '--' }
                [PSCustomObject]@{
                    PID         = $_.ProcessId
                    PPID        = $_.ParentProcessId
                    Name        = $_.Name
                    CommandLine = $_.CommandLine
                    Path        = $_.ExecutablePath
                    Owner       = $procOwner
                    StartTime   = $_.CreationDate
                }
            }
            $data['Processes'] = $procs
        } catch { $data['ProcessesError'] = $_.ToString() }

        # 2. Network connections
        try {
            $conns = Get-NetTCPConnection -ErrorAction SilentlyContinue | ForEach-Object {
                $proc = try { (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name } catch { '--' }
                [PSCustomObject]@{
                    State       = $_.State
                    LocalAddr   = $_.LocalAddress
                    LocalPort   = $_.LocalPort
                    RemoteAddr  = $_.RemoteAddress
                    RemotePort  = $_.RemotePort
                    PID         = $_.OwningProcess
                    ProcessName = $proc
                }
            }
            $data['NetworkConnections'] = $conns
        } catch { $data['NetworkError'] = $_.ToString() }

        # 3. Scheduled tasks (non-Microsoft)
        try {
            $tasks = Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
                [PSCustomObject]@{
                    TaskName    = $_.TaskName
                    TaskPath    = $_.TaskPath
                    State       = $_.State
                    Author      = $_.Author
                    Description = $_.Description
                    Actions     = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; '
                    Triggers    = ($_.Triggers | ForEach-Object { $_.GetType().Name }) -join ', '
                }
            }
            $data['ScheduledTasks'] = $tasks
        } catch { $data['TasksError'] = $_.ToString() }

        # 4. Local administrators
        try {
            $admins = net localgroup administrators 2>&1 | Where-Object { $_ -match '\S' }
            $data['LocalAdmins'] = $admins
        } catch { $data['AdminsError'] = $_.ToString() }

        # 5. Services
        try {
            $svcs = Get-WmiObject Win32_Service -ErrorAction SilentlyContinue | ForEach-Object {
                [PSCustomObject]@{
                    Name        = $_.Name
                    DisplayName = $_.DisplayName
                    State       = $_.State
                    StartMode   = $_.StartMode
                    PathName    = $_.PathName
                    StartName   = $_.StartName
                }
            } | Where-Object { $_.State -eq 'Running' -or $_.StartMode -eq 'Auto' }
            $data['Services'] = $svcs
        } catch { $data['ServicesError'] = $_.ToString() }

        # 6. Startup registry
        try {
            $runKeys = @(
                'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
                'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
                'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
                'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
                'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
            )
            $startupEntries = foreach ($key in $runKeys) {
                if (Test-Path $key) {
                    $props = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
                    $props.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
                        [PSCustomObject]@{ Key=$key; Name=$_.Name; Value=$_.Value }
                    }
                }
            }
            $data['StartupKeys'] = $startupEntries
        } catch { $data['StartupError'] = $_.ToString() }

        # 7. Logged-on users
        try {
            $users = query user 2>&1
            $data['LoggedOnUsers'] = $users
        } catch { $data['UsersError'] = $_.ToString() }

        # 8. DNS cache
        try {
            $dns = Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object -First 200
            $data['DnsCache'] = $dns
        } catch { $data['DnsError'] = $_.ToString() }

        # 9. Recently modified executables in sensitive paths (last 48h)
        try {
            $suspPaths = @('C:\Windows\Temp','C:\Temp',$env:TEMP,
                           'C:\Users\Public','C:\ProgramData')
            $recentFiles = foreach ($sp in $suspPaths) {
                if (Test-Path $sp) {
                    Get-ChildItem -Path $sp -Recurse -ErrorAction SilentlyContinue |
                        Where-Object { -not $_.PSIsContainer -and
                                       $_.LastWriteTime -gt (Get-Date).AddHours(-48) -and
                                       $_.Extension -match '\.(exe|dll|bat|ps1|vbs|js|hta|scr|cmd)$' } |
                        Select-Object FullName, LastWriteTime, Length |
                        Select-Object -First 20
                }
            }
            $data['SuspiciousFiles'] = $recentFiles
        } catch { $data['FilesError'] = $_.ToString() }

        # 10. Security event log (key event IDs)
        try {
            $keyIds = @(4624,4625,4634,4648,4662,4672,4688,4698,4720,4728,4732,4756,4769,5136,7045)
            $secEvents = Get-WinEvent -FilterHashtable @{
                LogName = 'Security'; Id = $keyIds
            } -MaxEvents $evtCount -ErrorAction SilentlyContinue | ForEach-Object {
                [PSCustomObject]@{
                    Time    = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                    Id      = $_.Id
                    Message = $_.Message.Substring(0,[Math]::Min(300,$_.Message.Length))
                }
            }
            $data['SecurityEvents'] = $secEvents
        } catch { $data['SecurityEventsError'] = $_.ToString() }

        # 11. System event log (services, crashes)
        try {
            $sysEvents = Get-WinEvent -FilterHashtable @{
                LogName   = 'System'
                Level     = @(1,2,3)  # Critical, Error, Warning
            } -MaxEvents 200 -ErrorAction SilentlyContinue | ForEach-Object {
                [PSCustomObject]@{
                    Time    = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                    Id      = $_.Id
                    Level   = $_.LevelDisplayName
                    Message = $_.Message.Substring(0,[Math]::Min(200,$_.Message.Length))
                }
            }
            $data['SystemEvents'] = $sysEvents
        } catch {}

        # 12. Installed software (HKLM uninstall keys)
        try {
            $softwareKeys = @(
                'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
                'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
            )
            $installed = foreach ($key in $softwareKeys) {
                Get-ChildItem -Path $key -ErrorAction SilentlyContinue | ForEach-Object {
                    $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
                    if ($p.DisplayName) {
                        [PSCustomObject]@{
                            Name        = $p.DisplayName
                            Version     = $p.DisplayVersion
                            Publisher   = $p.Publisher
                            InstallDate = $p.InstallDate
                        }
                    }
                }
            }
            $data['InstalledSoftware'] = $installed | Sort-Object InstallDate -Descending
        } catch {}

        return $data
    }

    # =========================================================================
    # EXECUTE (local or remote)
    # =========================================================================
    $isLocal = ($ComputerName -eq $env:COMPUTERNAME -or
                $ComputerName -eq 'localhost' -or
                $ComputerName -eq '127.0.0.1')

    $collected = $null
    Write-Host "  [1/3] Collecting artifacts..." -ForegroundColor Cyan
    try {
        if ($isLocal) {
            $collected = & $collectBlock -evtCount $EventLogCount
        } else {
            $invokeParams = @{
                ComputerName = $ComputerName
                ScriptBlock  = $collectBlock
                ArgumentList = $EventLogCount
                ErrorAction  = 'Stop'
            }
            if ($Credential) { $invokeParams['Credential'] = $Credential }
            $collected = Invoke-Command @invokeParams
        }
    } catch {
        Write-Host "  [!] Collection failed: $_" -ForegroundColor Red
        Write-Host "  [!] Ensure PSRemoting is enabled on the target." -ForegroundColor Yellow
        return
    }

    if (-not $collected) { Write-Host "  [!] No data returned." -ForegroundColor Red; return }

    # =========================================================================
    # WRITE FILES
    # =========================================================================
    Write-Host "  [2/3] Writing artifact files..." -ForegroundColor Cyan

    function Write-Artifact {
        param([string]$FileName, $Data)
        if (-not $Data) { return }
        $path = Join-Path $workDir $FileName
        try {
            if ($Data -is [string]) {
                $Data | Out-File -FilePath $path -Encoding UTF8
            } elseif ($Data -is [array] -or $Data -is [System.Collections.IEnumerable]) {
                $Data | ConvertTo-Csv -NoTypeInformation | Out-File -FilePath $path -Encoding UTF8
            } else {
                $Data | Out-File -FilePath $path -Encoding UTF8
            }
        } catch {}
    }

    Write-Artifact 'processes.csv'            $collected['Processes']
    Write-Artifact 'network_connections.csv'  $collected['NetworkConnections']
    Write-Artifact 'scheduled_tasks.csv'      $collected['ScheduledTasks']
    Write-Artifact 'local_admins.txt'         ($collected['LocalAdmins'] -join "`n")
    Write-Artifact 'services.csv'             $collected['Services']
    Write-Artifact 'startup_registry.csv'     $collected['StartupKeys']
    Write-Artifact 'logged_on_users.txt'      ($collected['LoggedOnUsers'] -join "`n")
    Write-Artifact 'dns_cache.csv'            $collected['DnsCache']
    Write-Artifact 'suspicious_files.csv'     $collected['SuspiciousFiles']
    Write-Artifact 'security_events.csv'      $collected['SecurityEvents']
    Write-Artifact 'system_events.csv'        $collected['SystemEvents']
    Write-Artifact 'installed_software.csv'   $collected['InstalledSoftware']

    # Write collection metadata
    $meta = @"
FORENSIC SNAPSHOT METADATA
===========================
Host        : $ComputerName
Collected   : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
Collector   : $env:USERNAME on $env:COMPUTERNAME
EventLogCount: $EventLogCount

ARTIFACT COUNTS:
  Processes         : $(if($collected['Processes']){@($collected['Processes']).Count}else{0})
  Network Conns     : $(if($collected['NetworkConnections']){@($collected['NetworkConnections']).Count}else{0})
  Scheduled Tasks   : $(if($collected['ScheduledTasks']){@($collected['ScheduledTasks']).Count}else{0})
  Services          : $(if($collected['Services']){@($collected['Services']).Count}else{0})
  Startup Keys      : $(if($collected['StartupKeys']){@($collected['StartupKeys']).Count}else{0})
  Suspicious Files  : $(if($collected['SuspiciousFiles']){@($collected['SuspiciousFiles']).Count}else{0})
  Security Events   : $(if($collected['SecurityEvents']){@($collected['SecurityEvents']).Count}else{0})
  DNS Cache Entries : $(if($collected['DnsCache']){@($collected['DnsCache']).Count}else{0})

ERRORS:
$(($collected.Keys | Where-Object { $_ -match 'Error$' } | ForEach-Object { "  $_ : $($collected[$_])" }) -join "`n")
"@
    $meta | Out-File -FilePath (Join-Path $workDir 'metadata.txt') -Encoding UTF8

    # =========================================================================
    # QUICK TRIAGE HIGHLIGHTS
    # =========================================================================
    $highlights = [System.Collections.Generic.List[string]]::new()

    # Non-Microsoft startup entries
    if ($collected['StartupKeys']) {
        foreach ($sk in @($collected['StartupKeys'])) {
            if ($sk.Value -and $sk.Value -notmatch 'Windows|Microsoft|Program Files') {
                $highlights.Add("[STARTUP] $($sk.Name): $($sk.Value)")
            }
        }
    }

    # External network connections (non-RFC1918)
    if ($collected['NetworkConnections']) {
        $extConns = @($collected['NetworkConnections']) | Where-Object {
            $_.State -eq 'Established' -and
            $_.RemoteAddr -notmatch '^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|::1|0\.0\.0\.0)'
        }
        foreach ($c in $extConns) {
            $highlights.Add("[EXTCONN] $($c.ProcessName) PID:$($c.PID) -> $($c.RemoteAddr):$($c.RemotePort)")
        }
    }

    # Suspicious files
    if ($collected['SuspiciousFiles']) {
        foreach ($f in @($collected['SuspiciousFiles'])) {
            $highlights.Add("[SUSPFILE] $($f.FullName) modified:$($f.LastWriteTime)")
        }
    }

    # Non-Microsoft scheduled tasks
    if ($collected['ScheduledTasks']) {
        $suspTasks = @($collected['ScheduledTasks']) | Where-Object {
            $_.Author -notmatch 'Microsoft' -and $_.TaskPath -notmatch '^\\Microsoft\\'
        }
        foreach ($t in ($suspTasks | Select-Object -First 10)) {
            $highlights.Add("[TASK] $($t.TaskPath)$($t.TaskName): $($t.Actions)")
        }
    }

    $highlights | Out-File -FilePath (Join-Path $workDir 'triage_highlights.txt') -Encoding UTF8

    # =========================================================================
    # ZIP
    # =========================================================================
    Write-Host "  [3/3] Creating ZIP archive..." -ForegroundColor Cyan
    $zipPath = "$workDir.zip"
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
        [System.IO.Compression.ZipFile]::CreateFromDirectory($workDir, $zipPath)
        Remove-Item -Path $workDir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host ""
        Write-Host "  Snapshot saved: $zipPath" -ForegroundColor Green
    } catch {
        Write-Host "  ZIP failed (keeping folder): $_" -ForegroundColor Yellow
        $zipPath = $workDir
    }

    # Console highlight summary
    Write-Host ""
    if ($highlights.Count -gt 0) {
        Write-Host "  TRIAGE HIGHLIGHTS ($($highlights.Count) items):" -ForegroundColor Yellow
        $highlights | Select-Object -First 15 | ForEach-Object {
            $col = if ($_ -match 'EXTCONN|STARTUP') { 'Red' } elseif ($_ -match 'SUSPFILE') { 'Yellow' } else { 'White' }
            Write-Host "    $_" -ForegroundColor $col
        }
        if ($highlights.Count -gt 15) {
            Write-Host "    ... and $($highlights.Count - 15) more (see triage_highlights.txt)" -ForegroundColor Gray
        }
    } else {
        Write-Host "  No immediate highlights found." -ForegroundColor Green
    }
    Write-Host ""

    if ($OpenFolder) { Start-Process (Split-Path $zipPath) }
    return $zipPath
}
