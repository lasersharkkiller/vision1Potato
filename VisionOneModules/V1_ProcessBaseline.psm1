function Get-V1ProcessBaseline {
    <#
    .SYNOPSIS
        Vision One equivalent of the Elastic / Defender / S1 process baseline modules.
        Uses the Trend Micro Vision One Search API (endpointActivityData) to find new
        process hashes in your tenant, then enriches via VirusTotal.

    .PARAMETER Mode
        UnverifiedProcs | UnsignedWin | UnsignedLinux | Drivers | SpecificProc

    .NOTES
        Required secrets:
          Set-Secret -Name 'VisionOne_URL'     -Secret 'https://api.xdr.trendmicro.com'
          Set-Secret -Name 'VisionOne_API_Key' -Secret '<your-key>'
        Optional:
          Set-Secret -Name 'VT_API_Key_1' -Secret '<vt-key>'   # for VirusTotal enrichment

        Field names below approximate the V1 endpointActivityData schema. If your
        tenant uses different field names, tune the $kqlQuery values. The aggregation
        downstream assumes results contain SHA256, FileName, FilePath, HostName.
    #>
    param([string]$Mode = '')

    # ---- AUTH ---------------------------------------------------------------
    $v1Url = $null; $v1Key = $null
    try {
        $v1Url = (Get-Secret -Name 'VisionOne_URL'     -AsPlainText -ErrorAction Stop).TrimEnd('/')
        $v1Key = Get-Secret  -Name 'VisionOne_API_Key' -AsPlainText -ErrorAction Stop
    } catch {
        Write-Host "[V1] ERROR: VisionOne_URL or VisionOne_API_Key secret not set." -ForegroundColor Red
        Write-Host "     Set-Secret -Name 'VisionOne_URL'     -Secret 'https://api.xdr.trendmicro.com'" -ForegroundColor Yellow
        Write-Host "     Set-Secret -Name 'VisionOne_API_Key' -Secret '<your-key>'" -ForegroundColor Yellow
        return
    }
    $headers = @{
        'Authorization'      = "Bearer $v1Key"
        'Content-Type'       = 'application/json'
        'TMV1-Query-Select'  = 'all'
    }

    function Invoke-V1Search {
        param([string]$Query, [string]$StartIso, [string]$EndIso)
        $all   = [System.Collections.Generic.List[object]]::new()
        $next  = $null
        do {
            $body = @{ query = $Query; startTime = $StartIso; endTime = $EndIso } | ConvertTo-Json -Compress
            $uri  = "$v1Url/v3.0/search/endpointActivityData"
            if ($next) { $uri = $next }
            try {
                $resp = Invoke-RestMethod -Uri $uri -Method POST -Headers $headers -Body $body -ErrorAction Stop
            } catch {
                Write-Host "  [ERROR] V1 search failed: $($_.Exception.Message)" -ForegroundColor Red
                break
            }
            if ($resp.items) { foreach ($i in $resp.items) { $all.Add($i) } }
            $next = $resp.nextLink
        } while ($next)
        return $all
    }

    if (-not (Test-Path 'output')) { New-Item -Path 'output' -ItemType Directory | Out-Null }

    if (-not $Mode) {
        Write-Host 'Select baseline mode:' -ForegroundColor DarkCyan
        Write-Host '  1) UnverifiedProcs  - processes with no/invalid signer info'
        Write-Host '  2) UnsignedWin      - Windows processes with untrusted/missing signature'
        Write-Host '  3) UnsignedLinux    - Linux process hashes'
        Write-Host '  4) Drivers          - new .sys driver loads'
        Write-Host '  5) SpecificProc     - baseline a specific process by name'
        $choice = Read-Host 'Enter number'
        $Mode = switch ($choice) {
            '1' { 'UnverifiedProcs' }   '2' { 'UnsignedWin' }
            '3' { 'UnsignedLinux' }     '4' { 'Drivers' }
            '5' { 'SpecificProc' }
            default { Write-Host 'Invalid.' -ForegroundColor Red; return }
        }
    }

    $queryDays = Read-Host 'Days to look back (default: 7)'; if (-not $queryDays) { $queryDays = 7 }
    $startIso = (Get-Date).AddDays(-[int]$queryDays).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $endIso   = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

    # Baseline file paths
    $baselineFiles = @{
        UnverifiedProcs  = 'output\V1_unverifiedProcsBaseline.json'
        UnsignedWin      = 'output\V1_unsignedWinProcsBaseline.json'
        UnsignedLinux    = 'output\V1_unsignedLinuxProcsBaseline.json'
        Drivers          = 'output\V1_driversBaseline.json'
        SpecificProc     = 'output\V1_specificProcBaseline.json'
    }
    $maliciousFile = 'output\V1_maliciousProcsBaseline.json'
    $pendingFile   = 'output\V1_pendingManualReview.json'

    # ---- Build V1 query per mode -------------------------------------------
    # Field-name notes: the Trend Vision One Search API treats hash/path/signer
    # fields as strings; "*" matches any, "-field:value" excludes. If your tenant
    # surfaces different field names, edit these queries.
    $procName = ''
    $v1Query = switch ($Mode) {
        'UnverifiedProcs' {
            'eventName:TELEMETRY_PROCESS AND processFileHashSha256:* AND -processFileSignerValid:true'
        }
        'UnsignedWin' {
            'eventName:TELEMETRY_PROCESS AND processFileHashSha256:* AND osName:Windows AND -processFileSignerValid:true'
        }
        'UnsignedLinux' {
            'eventName:TELEMETRY_PROCESS AND processFileHashSha256:* AND osName:Linux'
        }
        'Drivers' {
            'objectFilePath:*.sys AND objectFileHashSha256:*'
        }
        'SpecificProc' {
            $procName = Read-Host 'Enter process name (e.g. lsass.exe)'
            "eventName:TELEMETRY_PROCESS AND processName:`"$procName`" AND processFileHashSha256:*"
        }
    }

    Write-Host "`n[Phase 1] Running V1 search for $Mode ..." -ForegroundColor DarkCyan
    Write-Host "  Query: $v1Query" -ForegroundColor DarkGray
    $rawEvents = Invoke-V1Search -Query $v1Query -StartIso $startIso -EndIso $endIso
    if ($rawEvents.Count -eq 0) { Write-Host '  No results found.' -ForegroundColor Yellow; return }
    Write-Host "  Returned $($rawEvents.Count) raw event(s)." -ForegroundColor Green

    # ---- Aggregate flat events into unique hash records --------------------
    # Drivers mode pulls fields from object*; everything else from process*.
    $useObjectFields = ($Mode -eq 'Drivers')
    $byHash = @{}
    foreach ($e in $rawEvents) {
        $sha256   = if ($useObjectFields) { $e.objectFileHashSha256 } else { $e.processFileHashSha256 }
        $fileName = if ($useObjectFields) { $e.objectFileName       } else { $e.processName }
        $filePath = if ($useObjectFields) { $e.objectFilePath       } else { $e.processFilePath }
        $hostName = $e.endpointHostName
        if (-not $sha256) { continue }
        if (-not $byHash[$sha256]) {
            $byHash[$sha256] = [PSCustomObject]@{
                SHA256   = $sha256
                FileName = $fileName
                FilePath = $filePath
                Hosts    = New-Object System.Collections.Generic.HashSet[string]
            }
        }
        if ($hostName) { [void]$byHash[$sha256].Hosts.Add($hostName) }
    }
    $queryResults = foreach ($kv in $byHash.GetEnumerator()) {
        $hosts = @($kv.Value.Hosts)
        [PSCustomObject]@{
            SHA256      = $kv.Value.SHA256
            FileName    = $kv.Value.FileName
            FolderPath  = $kv.Value.FilePath
            DeviceCount = $hosts.Count
            Devices     = ($hosts | Select-Object -First 5)
        }
    }
    Write-Host "  Aggregated to $($queryResults.Count) unique hash(es)." -ForegroundColor Green

    # ---- Load existing baselines -------------------------------------------
    $baselineFile = $baselineFiles[$Mode]
    $existingBaseline = @()
    if (Test-Path $baselineFile) {
        try { $existingBaseline = Get-Content $baselineFile -Raw | ConvertFrom-Json } catch {}
    }
    $existingHashes = @{}
    foreach ($e in $existingBaseline) { if ($e.SHA256) { $existingHashes[$e.SHA256] = $true } }
    $maliciousBaseline = @()
    if (Test-Path $maliciousFile) { try { $maliciousBaseline = Get-Content $maliciousFile -Raw | ConvertFrom-Json } catch {} }
    $maliciousHashes = @{}
    foreach ($e in $maliciousBaseline) { if ($e.SHA256) { $maliciousHashes[$e.SHA256] = $true } }
    $pendingBaseline = @()
    if (Test-Path $pendingFile) { try { $pendingBaseline = Get-Content $pendingFile -Raw | ConvertFrom-Json } catch {} }
    $pendingHashes = @{}
    foreach ($e in $pendingBaseline) { if ($e.SHA256) { $pendingHashes[$e.SHA256] = $true } }

    # ---- Find new hashes ---------------------------------------------------
    $newEntries = $queryResults | Where-Object { $_.SHA256 -and -not $existingHashes[$_.SHA256] -and -not $maliciousHashes[$_.SHA256] -and -not $pendingHashes[$_.SHA256] }
    Write-Host "  $($newEntries.Count) new hash(es) not yet in baseline." -ForegroundColor DarkCyan
    if ($newEntries.Count -eq 0) { Write-Host '  Baseline is up to date.' -ForegroundColor Green; return }

    # ---- VT enrichment -----------------------------------------------------
    $vtKey = ''
    try { $vtKey = Get-Secret -Name 'VT_API_Key_1' -AsPlainText } catch {}
    $vtHeaders = @{ 'x-apikey' = $vtKey }

    $newBaseline    = [System.Collections.Generic.List[object]]::new()
    $newMalicious   = [System.Collections.Generic.List[object]]::new()
    $newPending     = [System.Collections.Generic.List[object]]::new()
    $processedCount = 0

    foreach ($entry in $newEntries) {
        $sha256 = $entry.SHA256
        if (-not $sha256 -or $sha256.Length -ne 64) { continue }
        $processedCount++
        Write-Host "  [$processedCount/$($newEntries.Count)] Checking VT: $sha256 ($($entry.FileName))" -ForegroundColor Gray

        $vtResult = $null
        if ($vtKey) {
            try {
                $vtResult = Invoke-RestMethod -Uri "https://www.virustotal.com/api/v3/files/$sha256" -Headers $vtHeaders -Method Get -ErrorAction Stop
            } catch {
                if ($_.Exception.Response.StatusCode -eq 404) {
                    $rec = [PSCustomObject]@{ SHA256=$sha256; FileName=$entry.FileName; FolderPath=$entry.FolderPath; DeviceCount=$entry.DeviceCount; Devices=$entry.Devices; VTStatus='NotFound'; AddedAt=(Get-Date -Format 'yyyy-MM-ddTHH:mm:ss') }
                    $newPending.Add($rec)
                    Write-Host '    -> VT: Not Found (pending manual review)' -ForegroundColor Yellow
                    Start-Sleep -Seconds 15; continue
                }
                Write-Host "    -> VT error: $_" -ForegroundColor Red
                Start-Sleep -Seconds 15; continue
            }
        }

        if ($vtResult) {
            $malCount  = $vtResult.data.attributes.last_analysis_stats.malicious
            $totalEng  = ($vtResult.data.attributes.last_analysis_stats.PSObject.Properties | Measure-Object -Property Value -Sum).Sum
            $vtStatus  = "Malicious:$malCount/$totalEng"
            $rec = [PSCustomObject]@{ SHA256=$sha256; FileName=$entry.FileName; FolderPath=$entry.FolderPath; DeviceCount=$entry.DeviceCount; Devices=$entry.Devices; VTStatus=$vtStatus; MaliciousDetections=$malCount; TotalEngines=$totalEng; AddedAt=(Get-Date -Format 'yyyy-MM-ddTHH:mm:ss') }
            if ($malCount -gt 5) {
                $newMalicious.Add($rec)
                Write-Host "    -> VT MALICIOUS: $malCount/$totalEng detections" -ForegroundColor Red
            } else {
                $newBaseline.Add($rec)
                Write-Host "    -> VT OK: $malCount/$totalEng detections" -ForegroundColor Green
            }
        } else {
            $rec = [PSCustomObject]@{ SHA256=$sha256; FileName=$entry.FileName; FolderPath=$entry.FolderPath; DeviceCount=$entry.DeviceCount; Devices=$entry.Devices; VTStatus='NoVTKey'; AddedAt=(Get-Date -Format 'yyyy-MM-ddTHH:mm:ss') }
            $newBaseline.Add($rec)
        }
        if ($vtKey -and $processedCount -lt $newEntries.Count) { Start-Sleep -Seconds 15 }
    }

    # ---- Save results ------------------------------------------------------
    if ($newBaseline.Count -gt 0) {
        $merged = @($existingBaseline) + @($newBaseline)
        $merged | ConvertTo-Json -Depth 5 | Out-File $baselineFile -Encoding UTF8
        Write-Host "`n  Added $($newBaseline.Count) new entry/entries to $baselineFile" -ForegroundColor Green
    }
    if ($newMalicious.Count -gt 0) {
        $merged = @($maliciousBaseline) + @($newMalicious)
        $merged | ConvertTo-Json -Depth 5 | Out-File $maliciousFile -Encoding UTF8
        Write-Host "  Added $($newMalicious.Count) MALICIOUS entry/entries to $maliciousFile" -ForegroundColor Red
    }
    if ($newPending.Count -gt 0) {
        $merged = @($pendingBaseline) + @($newPending)
        $merged | ConvertTo-Json -Depth 5 | Out-File $pendingFile -Encoding UTF8
        Write-Host "  Added $($newPending.Count) entry/entries to pending review: $pendingFile" -ForegroundColor Yellow
    }
    Write-Host "`n  Done. Baseline: $($newBaseline.Count) | Malicious: $($newMalicious.Count) | Pending: $($newPending.Count)" -ForegroundColor DarkCyan
}

Export-ModuleMember -Function Get-V1ProcessBaseline
