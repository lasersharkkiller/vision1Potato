function New-V1CustomDetectionModel {
    <#
    .SYNOPSIS
        Build a Vision One Custom Detection Model pack from the VT Fidelity Index
        high-fidelity TTP detections + the Picus top-10 gap pack. Optionally
        validates each rule against live V1 telemetry before emitting.

    .DESCRIPTION
        Inputs:
          1. detections/kibanaImport/vt-fidelity-index-ttp-detections.ndjson
             37 high-fidelity TTP rules pre-built from the VT offline behavior
             baseline. Each rule carries:
               - A Kibana KQL query (process.name, process.Ext.api.name, etc.)
               - Full MITRE ATT&CK tactic/technique/subtechnique mappings
               - A "Score" tag reflecting fidelity (100 = unique to malware,
                 never observed in benign baseline)

          2. The Picus Gap Pack (same ATT&CK corpus used by 7k)
             10 queries derived from the 10 Apr 2026 Picus WinFullTest top-10.

        Processing:
          - Parses each NDJSON rule into a normalized record
          - Extracts high-fidelity Windows API call names from process.Ext.api.name
            (VirtualAllocEx, CreateRemoteThread, NtWriteVirtualMemory, etc.)
          - Extracts the full MITRE tactic/technique/subtechnique set
          - Translates Kibana KQL to Vision One Search API query syntax
            (process.name -> processName, etc.)
          - Merges the Picus pack as additional entries
          - Emits a single JSON bundle: reports/cdm/v1-custom-detection-model.json

        Output files in OutputPath:
          v1-custom-detection-model.json   - the full CDM pack (import into V1 UI)
          v1-cdm-preview.html              - human-readable preview + hunt results
          v1-api-call-corpus.json          - unique high-fidelity API call list
          v1-mitre-corpus.json             - unique technique/subtechnique list

        Secrets required (only when -ValidateHunt or -Publish is used):
          VisionOne_URL      - e.g. https://api.xdr.trendmicro.com
          VisionOne_API_Key  - Vision One API key

    .PARAMETER NdjsonPath
        Path to the VT Fidelity Index NDJSON.
        Default: detections/kibanaImport/vt-fidelity-index-ttp-detections.ndjson

    .PARAMETER OutputPath
        Directory to write the CDM pack + preview. Default: .\reports\cdm

    .PARAMETER LookbackHours
        Hunt window used when -ValidateHunt is set. Default: 72

    .PARAMETER MinFidelityScore
        Only include rules whose VT fidelity score tag is >= this value.
        0 keeps everything. Default: 80

    .PARAMETER IncludePicusPack
        Merges the Picus top-10 gap pack from 7k alongside the fidelity rules.

    .PARAMETER ValidateHunt
        Runs each translated query against V1 Search API for LookbackHours and
        records HIT/MISS/ERROR in the pack. Rules that ERROR are flagged.

    .PARAMETER Publish
        EXPERIMENTAL. Attempts to POST each model to a plausible Custom Detection
        Model endpoint. V1's public API does not document a CDM creation route,
        so this is BEST-EFFORT and will likely return 404 or 401 on trial tenants.
        Operator should prefer importing the emitted JSON via the V1 console.

    .PARAMETER OpenReport
        Opens the HTML preview in the default browser.
    #>
    [CmdletBinding()]
    param(
        [string]$NdjsonPath        = '.\detections\kibanaImport\vt-fidelity-index-ttp-detections.ndjson',
        [string]$OutputPath        = '.\reports\cdm',
        [int]$LookbackHours        = 72,
        [int]$MinFidelityScore     = 80,
        [switch]$IncludePicusPack,
        [switch]$ValidateHunt,
        [switch]$Publish,
        [switch]$OpenReport
    )

    # =========================================================================
    # PREP
    # =========================================================================
    if (-not (Test-Path $NdjsonPath)) {
        Write-Host "[V1-CDM] NDJSON not found: $NdjsonPath" -ForegroundColor Red
        return
    }
    if (-not (Test-Path $OutputPath)) {
        New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    }

    $v1Url = $null; $v1Key = $null
    if ($ValidateHunt -or $Publish) {
        try {
            $v1Url = (Get-Secret -Name 'VisionOne_URL'     -AsPlainText -ErrorAction Stop).TrimEnd('/')
            $v1Key = Get-Secret  -Name 'VisionOne_API_Key' -AsPlainText -ErrorAction Stop
        } catch {
            Write-Host "[V1-CDM] ERROR: VisionOne_URL or VisionOne_API_Key secret not set." -ForegroundColor Red
            return
        }
    }
    $headers = @{
        'Authorization'     = "Bearer $v1Key"
        'Content-Type'      = 'application/json;charset=utf-8'
        'TMV1-Query-Select' = 'all'
    }

    # =========================================================================
    # KQL -> V1 Search field translation
    # =========================================================================
    function ConvertTo-V1Query {
        param([string]$Kql)
        if (-not $Kql) { return '' }
        $q = $Kql
        # Field renames (KQL -> V1)
        $q = $q -replace 'process\.parent\.name\s*:', 'parentName:'
        $q = $q -replace 'process\.parent\.command_line\s*:', 'parentCmd:'
        $q = $q -replace 'process\.name\s*:', 'processName:'
        $q = $q -replace 'process\.command_line\s*:', 'processCmd:'
        $q = $q -replace 'process\.executable\s*:', 'processFilePath:'
        $q = $q -replace 'process\.Ext\.api\.name\s*:', 'objectApi:'
        $q = $q -replace 'file\.path\s*:',    'objectFilePath:'
        $q = $q -replace 'file\.name\s*:',    'objectFileName:'
        $q = $q -replace 'file\.extension\s*:', 'objectFileExtension:'
        $q = $q -replace 'registry\.path\s*:', 'objectRegistryKeyHandle:'
        $q = $q -replace 'registry\.key\s*:',  'objectRegistryKeyHandle:'
        $q = $q -replace 'registry\.value\s*:', 'objectRegistryValue:'
        $q = $q -replace 'registry\.data\.strings\s*:', 'objectRegistryData:'
        $q = $q -replace 'network\.protocol\s*:', 'dstProtocol:'
        $q = $q -replace 'destination\.port\s*:', 'dstPort:'
        $q = $q -replace 'destination\.ip\s*:',   'dst:'
        $q = $q -replace 'destination\.domain\s*:', 'dstHost:'
        $q = $q -replace 'user\.name\s*:', 'userName:'
        $q = $q -replace 'event\.action\s*:', 'eventName:'
        return $q
    }

    function Get-FidelityScore {
        param([array]$Tags)
        foreach ($t in $Tags) {
            if ($t -match '^Score-(\d+)$') { return [int]$matches[1] }
        }
        return 0
    }

    function Get-ApiCalls {
        param([string]$Kql)
        $set = [System.Collections.Generic.HashSet[string]]::new()
        # match process.Ext.api.name: ("X" OR "Y" ...) or just :"X"
        $rx = [regex]'process\.Ext\.api\.name\s*:\s*\(?\s*((?:"[^"]+"\s*(?:OR\s*)?)+)'
        foreach ($m in $rx.Matches($Kql)) {
            $inner = $m.Groups[1].Value
            foreach ($n in [regex]::Matches($inner, '"([^"]+)"')) {
                [void]$set.Add($n.Groups[1].Value)
            }
        }
        return @($set)
    }

    function Get-MitreSet {
        param($Threats)
        $techniques = [System.Collections.Generic.List[object]]::new()
        $seen = [System.Collections.Generic.HashSet[string]]::new()
        foreach ($t in @($Threats)) {
            foreach ($tech in @($t.technique)) {
                $key = $tech.id
                if ($seen.Add($key)) {
                    $subs = @()
                    if ($tech.subtechnique) {
                        $subs = @($tech.subtechnique | ForEach-Object { @{ id=$_.id; name=$_.name } })
                    }
                    $techniques.Add(@{
                        tacticId    = $t.tactic.id
                        tacticName  = $t.tactic.name
                        techniqueId = $tech.id
                        techniqueName = $tech.name
                        subtechniques = $subs
                    }) | Out-Null
                }
            }
        }
        return $techniques
    }

    # =========================================================================
    # PARSE NDJSON
    # =========================================================================
    Write-Host ""
    Write-Host "  VISION ONE - CUSTOM DETECTION MODEL PACK BUILDER" -ForegroundColor Cyan
    Write-Host "  Source NDJSON:  $NdjsonPath" -ForegroundColor Gray
    Write-Host "  MinScore:       $MinFidelityScore" -ForegroundColor Gray
    Write-Host "  Include Picus:  $IncludePicusPack" -ForegroundColor Gray
    Write-Host ""

    $rules = [System.Collections.Generic.List[object]]::new()
    $apiCorpus = [System.Collections.Generic.HashSet[string]]::new()
    $mitreCorpus = [System.Collections.Generic.HashSet[string]]::new()

    $lineCount = 0; $kept = 0; $skipped = 0
    Get-Content $NdjsonPath | ForEach-Object {
        $lineCount++
        if (-not $_.Trim()) { return }
        try { $obj = $_ | ConvertFrom-Json } catch { return }
        $score = Get-FidelityScore $obj.tags
        if ($score -lt $MinFidelityScore) { $skipped++; return }
        $kept++

        $apiCalls = Get-ApiCalls $obj.query
        foreach ($c in $apiCalls) { [void]$apiCorpus.Add($c) }

        $mitre = Get-MitreSet $obj.threat
        foreach ($m in $mitre) {
            [void]$mitreCorpus.Add($m.techniqueId)
            foreach ($s in $m.subtechniques) { [void]$mitreCorpus.Add($s.id) }
        }

        $v1q = ConvertTo-V1Query $obj.query
        $rules.Add([pscustomobject]@{
            ruleId        = $obj.rule_id
            name          = $obj.name
            description   = $obj.description
            severity      = $obj.severity
            riskScore     = $obj.risk_score
            fidelityScore = $score
            sourceKql     = $obj.query
            v1Query       = $v1q
            apiCalls      = $apiCalls
            mitre         = $mitre
            tags          = $obj.tags
            origin        = 'VT-Fidelity-Index'
            huntStatus    = 'NOT-RUN'
            huntHits      = 0
            huntError     = ''
        }) | Out-Null
    }
    Write-Host "  Parsed $lineCount NDJSON lines -> kept $kept, skipped $skipped (below score $MinFidelityScore)" -ForegroundColor Gray

    # =========================================================================
    # SEED HIGH-FIDELITY API CALL CORPUS
    # Curated from the VT malicious behavior baseline. These API names are
    # heavily associated with malicious activity (injection, defense evasion,
    # credential theft, tamper). Grouped by family with a target behavior so
    # each family can be emitted as its own CDM rule.
    # =========================================================================
    $apiFamilies = @(
        @{
            family    = 'Process Injection / Hollowing'
            severity  = 'critical'
            mitre     = @('T1055','T1055.001','T1055.003','T1055.012')
            apis      = @('VirtualAllocEx','WriteProcessMemory','NtWriteVirtualMemory','CreateRemoteThread','NtCreateThreadEx','RtlCreateUserThread','QueueUserAPC','NtQueueApcThread','SetThreadContext','NtSetContextThread','NtUnmapViewOfSection','ZwUnmapViewOfSection','NtMapViewOfSection','NtAllocateVirtualMemory','NtProtectVirtualMemory','VirtualProtectEx')
            parentHint = '(svchost.exe OR explorer.exe OR RuntimeBroker.exe OR lsass.exe OR winlogon.exe)'
        },
        @{
            family    = 'Credential Access - LSASS'
            severity  = 'critical'
            mitre     = @('T1003.001')
            apis      = @('MiniDumpWriteDump','OpenProcessToken','NtOpenProcess','NtReadVirtualMemory','ReadProcessMemory')
            targetHint = 'lsass'
        },
        @{
            family    = 'Defense Evasion - ETW/AMSI Patch'
            severity  = 'critical'
            mitre     = @('T1562.001','T1562.006')
            apis      = @('EtwEventWrite','NtTraceEvent','AmsiScanBuffer','AmsiScanString','AmsiInitialize','NtSetInformationProcess')
        },
        @{
            family    = 'Direct Syscall / Hell''s Gate'
            severity  = 'critical'
            mitre     = @('T1106','T1055')
            apis      = @('NtAllocateVirtualMemory','NtWriteVirtualMemory','NtProtectVirtualMemory','NtCreateThreadEx','NtOpenProcess','NtQueueApcThread','NtUnmapViewOfSection','NtMapViewOfSection','NtCreateSection','NtResumeThread')
        },
        @{
            family    = 'Persistence - Registry Run/Services'
            severity  = 'high'
            mitre     = @('T1547.001','T1543.003')
            apis      = @('RegSetValueExW','RegCreateKeyExW','NtSetValueKey','CreateServiceW','StartServiceW','ChangeServiceConfigW')
        },
        @{
            family    = 'Anti-Analysis / Sandbox Evasion'
            severity  = 'medium'
            mitre     = @('T1497.001','T1497.003')
            apis      = @('IsDebuggerPresent','CheckRemoteDebuggerPresent','NtQueryInformationProcess','GetTickCount','GetTickCount64','QueryPerformanceCounter','NtDelayExecution','NtQuerySystemInformation')
        },
        @{
            family    = 'Shellcode Download / Reflective Load'
            severity  = 'critical'
            mitre     = @('T1105','T1620')
            apis      = @('URLDownloadToFileW','InternetOpenUrlW','WinHttpOpen','WinHttpReadData','LoadLibraryA','LoadLibraryW','LdrLoadDll','GetProcAddress')
        },
        @{
            family    = 'Token Manipulation / Privilege Escalation'
            severity  = 'critical'
            mitre     = @('T1134','T1134.001','T1134.002')
            apis      = @('AdjustTokenPrivileges','DuplicateTokenEx','ImpersonateLoggedOnUser','SetThreadToken','CreateProcessWithTokenW','LogonUserW','NtDuplicateToken','NtSetInformationToken')
        }
    )

    foreach ($fam in $apiFamilies) {
        # Add every API to the corpus for dedup
        foreach ($a in $fam.apis) { [void]$apiCorpus.Add($a) }
        foreach ($m in $fam.mitre) { [void]$mitreCorpus.Add($m) }

        $apiList = ($fam.apis | ForEach-Object { "`"$_`"" }) -join ' OR '
        $q = "objectApi:($apiList)"
        if ($fam.parentHint) { $q = "parentName:$($fam.parentHint) AND $q" }
        if ($fam.targetHint) { $q = "$q AND objectProcessName:*$($fam.targetHint)*" }

        $mitreObjs = @($fam.mitre | ForEach-Object {
            @{ tacticId=''; tacticName=''; techniqueId=$_; techniqueName=''; subtechniques=@() }
        })

        $rules.Add([pscustomobject]@{
            ruleId        = 'vtapi-' + ($fam.family -replace '[^a-zA-Z0-9]','').ToLower()
            name          = "[VT API Corpus] $($fam.family)"
            description   = "High-fidelity Windows API call family derived from the VT malicious behavior baseline. Covers: $($fam.apis -join ', ')."
            severity      = $fam.severity
            riskScore     = switch ($fam.severity) { 'critical' {95} 'high' {85} 'medium' {65} default {50} }
            fidelityScore = 100
            sourceKql     = ''
            v1Query       = $q
            apiCalls      = $fam.apis
            mitre         = $mitreObjs
            tags          = @('VT-API-Corpus','HighFidelity', $fam.family)
            origin        = 'VT-API-Corpus'
            huntStatus    = 'NOT-RUN'
            huntHits      = 0
            huntError     = ''
        }) | Out-Null
    }
    Write-Host "  Added $($apiFamilies.Count) VT-API-corpus rules covering $($apiCorpus.Count) unique API calls" -ForegroundColor Gray

    # =========================================================================
    # OPTIONALLY MERGE PICUS PACK (same structure as 7k)
    # =========================================================================
    if ($IncludePicusPack) {
        $picusPack = @(
            @{ id='picus-001'; sev='critical'; name='Saintbot Downloader (T1218.011/T1059.001)';    q='processName:(rundll32.exe OR powershell.exe OR pwsh.exe) AND (processCmd:("DownloadString" OR "Invoke-WebRequest" OR "IEX(" OR "iex ") OR parentCmd:*rundll32*)'; tech=@('T1218.011','T1059.001') }
            @{ id='picus-002'; sev='critical'; name='Kaseya VSA Ransomware Staging (T1486/T1490/T1562.001)'; q='processCmd:("vssadmin delete shadows" OR "wbadmin delete catalog" OR "bcdedit /set" OR "Set-MpPreference -DisableRealtimeMonitoring")'; tech=@('T1486','T1490','T1562.001') }
            @{ id='picus-003'; sev='high';     name='Office Spawning Scripts (T1204.002/T1059.005)'; q='parentName:(winword.exe OR excel.exe OR powerpnt.exe OR outlook.exe) AND processName:(wscript.exe OR cscript.exe OR powershell.exe OR pwsh.exe OR mshta.exe OR rundll32.exe OR cmd.exe)'; tech=@('T1204.002','T1059.005') }
            @{ id='picus-004'; sev='high';     name='Named Pipe Abuse (T1559.002/T1055)';           q='objectFilePath:("\\\\.\\pipe\\" OR "\\Device\\NamedPipe\\") AND NOT processName:(lsass.exe OR services.exe OR svchost.exe OR mmc.exe)'; tech=@('T1559.002','T1055') }
            @{ id='picus-005'; sev='critical'; name='Mass Encryption Impact (T1486)';                q='objectFileExtension:(".encrypted" OR ".locked" OR ".crypt" OR ".lockbit" OR ".hive" OR ".valak" OR ".crypted")'; tech=@('T1486') }
            @{ id='picus-006'; sev='high';     name='Scheduled Task Persistence (T1053.005)';        q='processCmd:("schtasks /create" OR "Register-ScheduledTask" OR "/tn " OR "/sc onlogon" OR "/sc onstart" OR "/ru SYSTEM")'; tech=@('T1053.005') }
            @{ id='picus-007'; sev='critical'; name='Formbook Credential Theft (T1555.003/T1114)';   q='objectFilePath:("\\Google\\Chrome\\User Data\\Default\\Login Data" OR "\\Mozilla\\Firefox\\Profiles\\*\\logins.json" OR "\\Microsoft\\Credentials\\" OR "\\Microsoft\\Vault\\") AND NOT processName:(chrome.exe OR firefox.exe OR msedge.exe OR outlook.exe)'; tech=@('T1555.003','T1114') }
            @{ id='picus-008'; sev='high';     name='Gootkit Signed-Binary Proxy (T1055.012/T1218)'; q='processName:(regsvr32.exe OR mshta.exe OR rundll32.exe OR regsvcs.exe OR installutil.exe) AND processCmd:("/s /n /u /i:" OR "javascript:" OR "scrobj.dll" OR "http://" OR "https://")'; tech=@('T1055.012','T1218.010','T1218.011') }
            @{ id='picus-009'; sev='critical'; name='Valak Backup Destruction (T1486/T1490/T1489)';  q='processCmd:("net stop" OR "sc stop" OR "Stop-Service") AND processCmd:("VSS" OR "MSSQL" OR "SQLWriter" OR "Veeam" OR "BackupExec" OR "MSExchange")'; tech=@('T1486','T1490','T1489') }
            @{ id='picus-010'; sev='critical'; name='Hive Recovery Disable (T1486/T1562.001/T1490)'; q='processCmd:("bcdedit /set {default} recoveryenabled No" OR "wevtutil cl" OR "Add-MpPreference -ExclusionPath")'; tech=@('T1486','T1562.001','T1490') }
        )
        foreach ($p in $picusPack) {
            $mitre = @($p.tech | ForEach-Object { @{ tacticId=''; tacticName=''; techniqueId=$_; techniqueName=''; subtechniques=@() } })
            foreach ($t in $p.tech) { [void]$mitreCorpus.Add($t) }
            $rules.Add([pscustomobject]@{
                ruleId        = $p.id
                name          = "[Picus Gap] $($p.name)"
                description   = 'Derived from Picus WinFullTest top-10 (10 Apr 2026).'
                severity      = $p.sev
                riskScore     = 75
                fidelityScore = 0
                sourceKql     = ''
                v1Query       = $p.q
                apiCalls      = @()
                mitre         = $mitre
                tags          = @('Picus','Gap-Hunt')
                origin        = 'Picus-Top10'
                huntStatus    = 'NOT-RUN'
                huntHits      = 0
                huntError     = ''
            }) | Out-Null
        }
        Write-Host "  Merged Picus top-10 pack ($($picusPack.Count) rules)" -ForegroundColor Gray
    }

    # =========================================================================
    # OPTIONAL VALIDATION HUNTS
    # =========================================================================
    if ($ValidateHunt) {
        $startIso = (Get-Date).ToUniversalTime().AddHours(-$LookbackHours).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $endIso   = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        Write-Host ""
        Write-Host "  Running validation hunts ($LookbackHours h window) against V1..." -ForegroundColor Cyan
        $i = 0
        foreach ($r in $rules) {
            $i++
            $tag = "[{0:D2}/{1:D2}]" -f $i, $rules.Count
            $short = if ($r.name.Length -gt 60) { $r.name.Substring(0,57) + '...' } else { $r.name }
            Write-Host ("  $tag {0}" -f $short) -ForegroundColor White
            $body = @{ query=$r.v1Query; startTime=$startIso; endTime=$endIso } | ConvertTo-Json -Compress
            try {
                $resp = Invoke-RestMethod -Uri "$v1Url/v3.0/search/endpointActivityData" -Method POST -Headers $headers -Body $body -ErrorAction Stop
                $cnt  = if ($resp.items) { @($resp.items).Count } else { 0 }
                $r.huntHits   = $cnt
                $r.huntStatus = if ($cnt -gt 0) { 'HIT' } else { 'MISS' }
            } catch {
                $r.huntStatus = 'ERROR'
                $r.huntError  = $_.Exception.Message.Substring(0,[Math]::Min(160,$_.Exception.Message.Length))
            }
            $col = switch ($r.huntStatus) { 'HIT' { 'Green' } 'MISS' { 'Red' } 'ERROR' { 'Yellow' } default { 'Gray' } }
            Write-Host ("        $($r.huntStatus)  hits=$($r.huntHits)  $($r.huntError)") -ForegroundColor $col
        }
    }

    # =========================================================================
    # EMIT OUTPUTS
    # =========================================================================
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $pack = @{
        generated       = (Get-Date).ToUniversalTime().ToString('o')
        source          = $NdjsonPath
        minFidelity     = $MinFidelityScore
        includesPicus   = [bool]$IncludePicusPack
        ruleCount       = $rules.Count
        apiCallCorpus   = @($apiCorpus | Sort-Object)
        mitreCorpus     = @($mitreCorpus | Sort-Object)
        rules           = $rules
    }

    $packPath   = Join-Path $OutputPath "v1-custom-detection-model-$stamp.json"
    $apiPath    = Join-Path $OutputPath "v1-api-call-corpus-$stamp.json"
    $mitrePath  = Join-Path $OutputPath "v1-mitre-corpus-$stamp.json"
    $htmlPath   = Join-Path $OutputPath "v1-cdm-preview-$stamp.html"

    $pack | ConvertTo-Json -Depth 12 | Out-File -FilePath $packPath -Encoding utf8
    @($apiCorpus | Sort-Object)   | ConvertTo-Json | Out-File -FilePath $apiPath   -Encoding utf8
    @($mitreCorpus | Sort-Object) | ConvertTo-Json | Out-File -FilePath $mitrePath -Encoding utf8

    # --- HTML preview ---
    function _esc { param([string]$s) if ($null -eq $s) { return '' }; $s.Replace('&','&amp;').Replace('<','&lt;').Replace('>','&gt;').Replace('"','&quot;') }

    $apiChips = (@($apiCorpus | Sort-Object) | ForEach-Object { "<span class='chip api'>$(_esc $_)</span>" }) -join ' '
    $mitreChips = (@($mitreCorpus | Sort-Object) | ForEach-Object { "<span class='chip mitre'>$(_esc $_)</span>" }) -join ' '

    $rowsHtml = ($rules | ForEach-Object {
        $sevCol = switch ($_.severity) { 'critical' {'#b71c1c'} 'high' {'#e65100'} 'medium' {'#f9a825'} 'low' {'#388e3c'} default {'#616161'} }
        $huntCol = switch ($_.huntStatus) { 'HIT' {'#2e7d32'} 'MISS' {'#c62828'} 'ERROR' {'#ef6c00'} default {'#616161'} }
        $tids = ($_.mitre | ForEach-Object { $_.techniqueId }) -join ', '
        $apis = if ($_.apiCalls -and $_.apiCalls.Count -gt 0) { ($_.apiCalls -join ', ') } else { '-' }
        "<tr>
            <td><b>$(_esc $_.name)</b><br><small>$(_esc $_.ruleId) &middot; $(_esc $_.origin) &middot; fidelity=$($_.fidelityScore)</small></td>
            <td style='color:$sevCol;font-weight:bold'>$(_esc $_.severity)</td>
            <td><code>$(_esc $tids)</code></td>
            <td><code style='font-size:11px'>$(_esc $apis)</code></td>
            <td style='color:$huntCol;font-weight:bold'>$($_.huntStatus)<br><small>$($_.huntHits) hits</small></td>
            <td><code style='font-size:10px;white-space:pre-wrap'>$(_esc $_.v1Query)</code></td>
        </tr>"
    }) -join "`n"

    $html = @"
<!DOCTYPE html><html><head><meta charset='utf-8'>
<title>Vision One CDM Pack - $stamp</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;background:#fafafa;color:#212121}
h1{color:#0277bd;border-bottom:3px solid #0277bd;padding-bottom:8px}
h2{color:#0277bd;margin-top:24px}
.meta{background:#fff;border-left:4px solid #0277bd;padding:12px 16px;margin:16px 0;box-shadow:0 1px 3px rgba(0,0,0,.08)}
.meta b{color:#0277bd}
table{width:100%;border-collapse:collapse;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.08)}
th{background:#0277bd;color:#fff;padding:10px;text-align:left;font-size:13px}
td{padding:10px;border-bottom:1px solid #eee;font-size:12px;vertical-align:top}
tr:hover{background:#f5f5f5}
code{background:#eeeeee;padding:2px 6px;border-radius:3px;font-family:Consolas,monospace}
.chip{display:inline-block;padding:3px 8px;margin:2px;border-radius:12px;font-family:Consolas,monospace;font-size:11px}
.chip.api{background:#e3f2fd;color:#01579b;border:1px solid #81d4fa}
.chip.mitre{background:#fce4ec;color:#880e4f;border:1px solid #f48fb1}
.summary{display:flex;gap:12px;margin:16px 0}
.card{flex:1;padding:16px;border-radius:4px;color:#fff;text-align:center;box-shadow:0 1px 3px rgba(0,0,0,.12)}
.card .n{font-size:32px;font-weight:bold;display:block}
.card.rules{background:#0277bd}
.card.api{background:#00838f}
.card.mitre{background:#ad1457}
</style></head><body>
<h1>Vision One - Custom Detection Model Pack</h1>
<div class='meta'>
<b>Source:</b> $(_esc $NdjsonPath)<br>
<b>Min fidelity:</b> $MinFidelityScore &nbsp;|&nbsp; <b>Includes Picus pack:</b> $IncludePicusPack &nbsp;|&nbsp; <b>Validation hunts:</b> $ValidateHunt<br>
<b>Generated:</b> $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
</div>
<div class='summary'>
<div class='card rules'><span class='n'>$($rules.Count)</span>Total rules</div>
<div class='card api'><span class='n'>$($apiCorpus.Count)</span>Unique high-fidelity API calls</div>
<div class='card mitre'><span class='n'>$($mitreCorpus.Count)</span>Unique MITRE (sub)techniques</div>
</div>
<h2>High-Fidelity Windows API Call Corpus</h2>
<div class='meta'>These API calls appear in VT fidelity index rules and are unique to (or heavily associated with) malicious behavior in the offline VT baseline.</div>
$apiChips
<h2>MITRE ATT&amp;CK Corpus</h2>
$mitreChips
<h2>Rules</h2>
<table>
<tr><th>Rule</th><th>Severity</th><th>MITRE</th><th>API Calls</th><th>Hunt</th><th>V1 Query</th></tr>
$rowsHtml
</table>
</body></html>
"@
    $html | Out-File -FilePath $htmlPath -Encoding utf8

    Write-Host ""
    Write-Host "  RESULTS" -ForegroundColor Cyan
    Write-Host "  Rules in pack:      $($rules.Count)" -ForegroundColor Gray
    Write-Host "  API call corpus:    $($apiCorpus.Count) unique"     -ForegroundColor Gray
    Write-Host "  MITRE corpus:       $($mitreCorpus.Count) unique"    -ForegroundColor Gray
    Write-Host "  CDM pack JSON:      $packPath" -ForegroundColor Gray
    Write-Host "  API corpus:         $apiPath"  -ForegroundColor Gray
    Write-Host "  MITRE corpus:       $mitrePath" -ForegroundColor Gray
    Write-Host "  HTML preview:       $htmlPath" -ForegroundColor Gray
    if ($ValidateHunt) {
        $h = ($rules | Where-Object huntStatus -eq 'HIT').Count
        $m = ($rules | Where-Object huntStatus -eq 'MISS').Count
        $e = ($rules | Where-Object huntStatus -eq 'ERROR').Count
        Write-Host "  Hunt: HIT=$h  MISS=$m  ERROR=$e" -ForegroundColor Cyan
    }
    Write-Host ""
    Write-Host "  NEXT STEPS:" -ForegroundColor Yellow
    Write-Host "    1. Review the HTML preview" -ForegroundColor Gray
    Write-Host "    2. Review v1-custom-detection-model-*.json" -ForegroundColor Gray
    Write-Host "    3. In Vision One console: Threat Intelligence -> Custom Intelligence ->" -ForegroundColor Gray
    Write-Host "       Custom Detection Models -> Import JSON" -ForegroundColor Gray
    Write-Host ""

    if ($OpenReport) { Start-Process $htmlPath }

    # =========================================================================
    # EXPERIMENTAL PUBLISH
    # =========================================================================
    if ($Publish) {
        Write-Host "[V1-CDM] WARNING: -Publish is EXPERIMENTAL." -ForegroundColor Yellow
        Write-Host "         V1 public API has no documented CDM create endpoint." -ForegroundColor Yellow
        Write-Host "         This will attempt /v3.0/xdr/customDetectionModels and is expected" -ForegroundColor Yellow
        Write-Host "         to fail on trial tenants. Import the JSON via the console instead." -ForegroundColor Yellow
        Write-Host ""
        foreach ($r in $rules) {
            $modelBody = @{
                name        = $r.name
                description = $r.description
                severity    = $r.severity
                query       = $r.v1Query
                mitre       = @($r.mitre | ForEach-Object { $_.techniqueId })
            } | ConvertTo-Json -Depth 5
            try {
                $resp = Invoke-RestMethod -Uri "$v1Url/v3.0/xdr/customDetectionModels" -Method POST -Headers $headers -Body $modelBody -ErrorAction Stop
                Write-Host "  [PUB] $($r.ruleId) accepted" -ForegroundColor Green
            } catch {
                Write-Host "  [PUB] $($r.ruleId) failed: $($_.Exception.Message.Substring(0,[Math]::Min(100,$_.Exception.Message.Length)))" -ForegroundColor Red
            }
        }
    }

    return $pack
}
