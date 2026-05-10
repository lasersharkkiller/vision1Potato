#Requirements
#Install-Module -Scope CurrentUser Microsoft.PowerShell.SecretManagement, Microsoft.Powershell.SecretStore -Force
#Register-SecretVault -Name LocalSecrets -ModuleName Microsoft.PowerShell.SecretStore -DefaultVault
#Vision One (Trend Micro XDR)
#Set-Secret -Name 'VisionOne_URL'     -Secret 'https://api.xdr.trendmicro.com'
#Set-Secret -Name 'VisionOne_API_Key' -Secret '<your-key>'
#Optional - VirusTotal enrichment in Group 2 baseline checks
#Set-Secret -Name 'VT_API_Key_1' -Secret 'API_Key_Here'


# Vision One modules
Import-Module -Name ".\VisionOneModules\Get-XDRKeyTerrain.psm1"
Import-Module -Name ".\VisionOneModules\Invoke-VisionOneWindowsTriage.psm1"
Import-Module -Name ".\VisionOneModules\Invoke-VisionOneLinuxTriage.psm1"
Import-Module -Name ".\VisionOneModules\Invoke-V1BlockIOC.psm1"
Import-Module -Name ".\VisionOneModules\Invoke-V1IsolateHost.psm1"
Import-Module -Name ".\VisionOneModules\Invoke-ADAttackDetector.psm1"
Import-Module -Name ".\VisionOneModules\Get-ServiceAvailability.psm1"
Import-Module -Name ".\VisionOneModules\New-IncidentReport.psm1"
Import-Module -Name ".\VisionOneModules\Invoke-PKIHealthCheck.psm1"
Import-Module -Name ".\VisionOneModules\Get-ForensicSnapshot.psm1"
Import-Module -Name ".\VisionOneModules\Invoke-V1PicusGapHunt.psm1"
Import-Module -Name ".\VisionOneModules\New-V1CustomDetectionModel.psm1"
Import-Module -Name ".\VisionOneModules\V1_ProcessBaseline.psm1"

# Connectivity check
try {
    $ping = Test-Connection -ComputerName "8.8.8.8" -Count 1 -Quiet
    if (-not $ping) { Write-Host "Unable to reach 8.8.8.8 - network connectivity may be limited" }
} catch {
    Write-Host "Unable to reach 8.8.8.8 - network connectivity may be limited"
}

Write-Host "vision1Potato - Trend Micro Vision One (XDR) triage toolkit"
Write-Host "Choose which function you would like to use:"
Write-Host ""

# -- GROUP 1: Vision One (XDR) -------------------------------------------------
Write-Host "  $([char]27)[4m+----------------------------------------------+$([char]27)[24m" -ForegroundColor Cyan
Write-Host "  $([char]27)[4m|               Vision One (XDR)                 |$([char]27)[24m" -ForegroundColor Cyan
Write-Host "  $([char]27)[4m+----------------------------------------------+$([char]27)[24m" -ForegroundColor Cyan
Write-Host "1a) Map Environment & Identify Key Terrain" -ForegroundColor Cyan
Write-Host "1b) [AI Agent] Vision One Windows Alert Triage (VT Enrichment)" -ForegroundColor Cyan
Write-Host "1c) [AI Agent] Vision One Linux Alert Triage (Forensic Analysis)" -ForegroundColor Cyan
Write-Host "1d) Block IOC in Vision One (IP / Domain / Hash / URL)" -ForegroundColor Cyan
Write-Host "1e) Isolate / Restore Host via Vision One" -ForegroundColor Cyan
Write-Host "1f) AD Attack Detector (Kerberoasting / DCSync / GPO abuse)" -ForegroundColor Cyan
Write-Host "1g) Service Availability Monitor (scored services dashboard)" -ForegroundColor Cyan
Write-Host "1h) Generate Incident Report (interactive)" -ForegroundColor Cyan
Write-Host "1i) PKI / ADCS Health Check (ESC1, ESC2, ESC3, ESC8)" -ForegroundColor Cyan
Write-Host "1j) Rapid Forensic Snapshot (processes, netstat, tasks, events)" -ForegroundColor Cyan
Write-Host "1k) Picus Gap Hunt (hunt top-10 Picus findings in V1 telemetry)" -ForegroundColor Cyan
Write-Host "1l) Build V1 Custom Detection Model Pack (VT Fidelity + Picus + MITRE)" -ForegroundColor Cyan
Write-Host ""

# -- GROUP 2: Vision One Process Baseline -------------------------------------
Write-Host "  $([char]27)[4m+----------------------------------------------------------+$([char]27)[24m" -ForegroundColor DarkCyan
Write-Host "  $([char]27)[4m|  (Vision One env) Baseline New Processes in the Env      |$([char]27)[24m" -ForegroundColor DarkCyan
Write-Host "  $([char]27)[4m+----------------------------------------------------------+$([char]27)[24m" -ForegroundColor DarkCyan
Write-Host "2a) Specific Process Name" -ForegroundColor DarkCyan
Write-Host "2b) New Drivers in the Env" -ForegroundColor DarkCyan
Write-Host "2c) New Unverified Processes" -ForegroundColor DarkCyan
Write-Host "2d) New Unsigned Windows Processes" -ForegroundColor DarkCyan
Write-Host "2e) New Unsigned Linux Processes" -ForegroundColor DarkCyan
Write-Host ""


$functionChoice = (Read-Host "Please enter an option").Trim().ToLowerInvariant()

# -- GROUP 1: Vision One (XDR) -------------------------------------------------
if ($functionChoice -eq "1a") {
    Get-XDRKeyTerrain
}
elseif ($functionChoice -eq "1b") {
    Invoke-VisionOneWindowsTriage
}
elseif ($functionChoice -eq "1c") {
    Invoke-VisionOneLinuxTriage
}
elseif ($functionChoice -eq "1d") {
    Invoke-V1BlockIOC
}
elseif ($functionChoice -eq "1e") {
    Invoke-V1IsolateHost
}
elseif ($functionChoice -eq "1f") {
    Invoke-ADAttackDetector
}
elseif ($functionChoice -eq "1g") {
    Get-ServiceAvailability -Continuous
}
elseif ($functionChoice -eq "1h") {
    New-IncidentReport -OpenReport
}
elseif ($functionChoice -eq "1i") {
    Invoke-PKIHealthCheck -OpenReport
}
elseif ($functionChoice -eq "1j") {
    Get-ForensicSnapshot
}
elseif ($functionChoice -eq "1k") {
    Invoke-V1PicusGapHunt -OpenReport
}
elseif ($functionChoice -eq "1l") {
    function _YesNo {
        param([string]$Prompt, [bool]$Default = $false)
        $def = if ($Default) { 'Y' } else { 'N' }
        $hint = if ($Default) { '[Y/n]' } else { '[y/N]' }
        $ans  = (Read-Host "  $Prompt $hint").Trim().ToUpper()
        if (-not $ans) { $ans = $def }
        return ($ans -eq 'Y')
    }

    Write-Host ""
    Write-Host "  VISION ONE - CUSTOM DETECTION MODEL PACK BUILDER" -ForegroundColor Cyan
    Write-Host "  Answer y/n (or press Enter for the default in CAPS)" -ForegroundColor DarkGray
    Write-Host ""

    $includePicus = _YesNo -Prompt 'Merge Picus top-10 gap pack?'          -Default $true
    $validateHunt = _YesNo -Prompt 'Run validation hunts against live V1?' -Default $false
    $openReport   = _YesNo -Prompt 'Open HTML preview when finished?'      -Default $true
    $publish      = $false
    if ($validateHunt) {
        $publish = _YesNo -Prompt 'EXPERIMENTAL auto-publish to V1 CDM endpoint? (likely fails on trial)' -Default $false
    }

    $minScoreRaw = Read-Host "  Minimum fidelity score [80]"
    $minScore    = if ([string]::IsNullOrWhiteSpace($minScoreRaw)) { 80 } else { [int]$minScoreRaw }

    $lookbackRaw = 72
    if ($validateHunt) {
        $lookbackIn = Read-Host "  Validation hunt lookback hours [72]"
        if (-not [string]::IsNullOrWhiteSpace($lookbackIn)) { $lookbackRaw = [int]$lookbackIn }
    }

    $cdmArgs = @{ MinFidelityScore = $minScore; LookbackHours = $lookbackRaw }
    if ($includePicus) { $cdmArgs['IncludePicusPack'] = $true }
    if ($validateHunt) { $cdmArgs['ValidateHunt']     = $true }
    if ($openReport)   { $cdmArgs['OpenReport']       = $true }
    if ($publish)      { $cdmArgs['Publish']          = $true }

    New-V1CustomDetectionModel @cdmArgs
}

# -- GROUP 2: Vision One Process Baseline -------------------------------------
elseif ($functionChoice -eq "2a") {
    Get-V1ProcessBaseline -Mode SpecificProc
}
elseif ($functionChoice -eq "2b") {
    Get-V1ProcessBaseline -Mode Drivers
}
elseif ($functionChoice -eq "2c") {
    Get-V1ProcessBaseline -Mode UnverifiedProcs
}
elseif ($functionChoice -eq "2d") {
    Get-V1ProcessBaseline -Mode UnsignedWin
}
elseif ($functionChoice -eq "2e") {
    Get-V1ProcessBaseline -Mode UnsignedLinux
}
else {
    Write-Host "Unknown option: $functionChoice" -ForegroundColor Red
}
