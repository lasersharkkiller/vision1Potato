function Get-ServiceAvailability {
    <#
    .SYNOPSIS
        Monitor scored service availability. Loops until stopped.

    .DESCRIPTION
        Tests TCP connectivity and HTTP responses for a defined list of services,
        printing a color-coded dashboard. Critical for maintaining awareness of
        which scored services are alive.

        Run with -Continuous to poll every N seconds until Ctrl+C.
        Run once (default) for a single pass.

    .PARAMETER ServiceList
        Hashtable array defining services to check. Each entry needs:
          Name, Host, Port, [Protocol: tcp|http|https]
        If omitted, uses a default service template.

    .PARAMETER Continuous
        Poll continuously until Ctrl+C.

    .PARAMETER IntervalSeconds
        Polling interval when -Continuous is set. Default: 30

    .PARAMETER TimeoutMs
        TCP connection timeout in milliseconds. Default: 2000

    .PARAMETER HostsFile
        Path to a simple CSV with columns: Name,Host,Port,Protocol
        Overrides ServiceList if provided.
    #>
    [CmdletBinding()]
    param(
        [object[]]$ServiceList      = $null,
        [switch]$Continuous,
        [int]$IntervalSeconds       = 30,
        [int]$TimeoutMs             = 2000,
        [string]$HostsFile          = ''
    )

    # Default service template for common enterprise infrastructure
    $defaultServices = @(
        @{ Name='DC01 LDAP';    Host='dc01';    Port=389;  Protocol='tcp' },
        @{ Name='DC01 LDAPS';   Host='dc01';    Port=636;  Protocol='tcp' },
        @{ Name='DC01 Kerb';    Host='dc01';    Port=88;   Protocol='tcp' },
        @{ Name='DC01 DNS';     Host='dc01';    Port=53;   Protocol='tcp' },
        @{ Name='DC01 SMB';     Host='dc01';    Port=445;  Protocol='tcp' },
        @{ Name='Web HTTP';     Host='web01';   Port=80;   Protocol='http' },
        @{ Name='Web HTTPS';    Host='web01';   Port=443;  Protocol='https' },
        @{ Name='Mail SMTP';    Host='mail01';  Port=25;   Protocol='tcp' },
        @{ Name='Mail IMAPS';   Host='mail01';  Port=993;  Protocol='tcp' },
        @{ Name='DNS Primary';  Host='dns01';   Port=53;   Protocol='tcp' },
        @{ Name='CA HTTP';      Host='ca01';    Port=80;   Protocol='http' },
        @{ Name='VPN/GW';       Host='gw01';    Port=443;  Protocol='tcp' },
        @{ Name='DB Server';    Host='db01';    Port=1433; Protocol='tcp' },
        @{ Name='SCADA HMI';    Host='hmi01';   Port=80;   Protocol='http' }
    )

    # Load from CSV if provided
    if ($HostsFile -and (Test-Path $HostsFile)) {
        $csvRows = Import-Csv $HostsFile -ErrorAction SilentlyContinue
        $ServiceList = $csvRows | ForEach-Object {
            @{ Name=$_.Name; Host=$_.Host; Port=[int]$_.Port; Protocol=$_.Protocol }
        }
        Write-Host "[SvcAvail] Loaded $($ServiceList.Count) services from $HostsFile" -ForegroundColor Cyan
    }

    if (-not $ServiceList) { $ServiceList = $defaultServices }

    function Test-Service {
        param($svc)
        $proto = if ($svc.Protocol) { $svc.Protocol.ToLower() } else { 'tcp' }
        $up    = $false
        $ms    = 0
        $note  = ''

        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            if ($proto -in 'http','https') {
                $url = "${proto}://$($svc.Host):$($svc.Port)/"
                $req = [System.Net.WebRequest]::Create($url)
                $req.Timeout = $TimeoutMs
                $req.AllowAutoRedirect = $true
                # Skip cert errors for HTTPS
                [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
                $res = $req.GetResponse()
                $code = [int]$res.StatusCode
                $res.Close()
                $up   = ($code -lt 500)
                $note = "HTTP $code"
            } else {
                $tcp = New-Object System.Net.Sockets.TcpClient
                $ar  = $tcp.BeginConnect($svc.Host, $svc.Port, $null, $null)
                $ok  = $ar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
                if ($ok -and $tcp.Connected) { $tcp.EndConnect($ar); $up = $true }
                $tcp.Close()
            }
        } catch {
            $note = $_.Exception.Message.Substring(0,[Math]::Min(40,$_.Exception.Message.Length))
        }
        $sw.Stop()
        $ms = $sw.ElapsedMilliseconds
        return @{ Up=$up; Ms=$ms; Note=$note }
    }

    function Show-Dashboard {
        param($services, $results, $iteration)
        Clear-Host
        $ts = Get-Date -Format 'HH:mm:ss'
        Write-Host ""
        Write-Host "  SERVICE AVAILABILITY   [$ts]  Pass: $iteration" -ForegroundColor Cyan
        Write-Host ("  " + "="*65) -ForegroundColor DarkCyan
        Write-Host ("  {0,-22} {1,-18} {2,-8} {3,-8} {4}" -f "SERVICE","HOST:PORT","STATUS","RTT","NOTE") -ForegroundColor Cyan
        Write-Host ("  " + "-"*65) -ForegroundColor DarkGray

        $up = 0; $down = 0
        for ($i = 0; $i -lt $services.Count; $i++) {
            $s = $services[$i]
            $r = $results[$i]
            $status = if ($r.Up) { $up++; "UP" } else { $down++; "DOWN" }
            $col    = if ($r.Up) { 'Green' } else { 'Red' }
            $rtt    = if ($r.Ms -gt 0) { "$($r.Ms)ms" } else { '--' }
            $addr   = "$($s.Host):$($s.Port)"
            Write-Host ("  {0,-22} {1,-18} {2,-8} {3,-8} {4}" -f $s.Name, $addr, $status, $rtt, $r.Note) `
                       -ForegroundColor $col
        }
        Write-Host ("  " + "-"*65) -ForegroundColor DarkGray
        $totalCol = if ($down -gt 0) { 'Yellow' } else { 'Green' }
        Write-Host ("  UP: $up   DOWN: $down   TOTAL: $($services.Count)") -ForegroundColor $totalCol
        if ($Continuous) {
            Write-Host "  [Ctrl+C to stop. Refreshing every ${IntervalSeconds}s]" -ForegroundColor DarkGray
        }
        Write-Host ""
        return $down
    }

    $iteration = 1
    do {
        $results = @()
        foreach ($s in $ServiceList) {
            $r = Test-Service -svc $s
            $results += $r
        }
        $downCount = Show-Dashboard -services $ServiceList -results $results -iteration $iteration
        $iteration++

        if ($Continuous) {
            if ($downCount -gt 0) {
                Write-Host "  [!] $downCount service(s) DOWN - check immediately!" -ForegroundColor Red
            }
            Start-Sleep -Seconds $IntervalSeconds
        }
    } while ($Continuous)
}
