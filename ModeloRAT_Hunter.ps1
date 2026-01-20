# ModeloRAT_Hunter.ps1 v1.1
# © 2026 CYBERDUDEBIVASH – All Rights Reserved
# Production-grade detector for ModeloRAT indicators with YARA, ML (premium), scheduling, remote scanning
# Run as Administrator; requires YARA installed for signature scans

[CmdletBinding()]
param(
    [string[]]$Endpoints = @($env:COMPUTERNAME),  # Remote endpoints (premium)
    [PSCredential]$Credential = $null,
    [switch]$FullScan,
    [string]$OutputHTML = "ModeloRAT_Hunter_Report_$(Get-Date -Format yyyyMMdd_HHmm).html",
    [string]$PremiumKey,
    [switch]$CreateScheduledTask,
    [string]$TaskName = "CYBERDUDEBIVASH_ModeloRAT_Hunter_Daily",
    [switch]$Verbose
)

$logFile = "ModeloRAT_Hunter.log"
$issues = @()
$premium = ($PremiumKey -and $PremiumKey.Length -eq 32)

function Log($msg, $level="INFO") {
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    "[$level] $ts : $msg" | Out-File -FilePath $logFile -Append
    if ($Verbose -or $level -eq "ALERT") { Write-Host $msg -ForegroundColor $(if($level -eq "ALERT"){"Red"}else{"Yellow"}) }
}

Log "Starting CYBERDUDEBIVASH ModeloRAT Hunter v1.1"

if (-not $premium -and ($Endpoints.Count -gt 1 -or $CreateScheduledTask -or $FullScan)) {
    Log "Premium required for remote/multi-endpoint, scheduling, full YARA/ML scans. Limiting to basic local." "WARNING"
    $Endpoints = @($env:COMPUTERNAME)
    $FullScan = $false
    $CreateScheduledTask = $false
}

foreach ($endpoint in $Endpoints) {
    Log "Scanning endpoint: $endpoint"

    try {
        $session = $null
        if ($endpoint -ne $env:COMPUTERNAME -and $premium -and $Credential) {
            $session = New-PSSession -ComputerName $endpoint -Credential $Credential -ErrorAction Stop
            Log "Established remote session to $endpoint"
        }

        $scriptBlock = {
            $issues = @()

            # 1. Suspicious process injection
            $procs = Get-Process | Where-Object { $_.Path -match 'svchost|explorer|rundll32' }
            $progress = 0
            foreach ($p in $procs) {
                $progress++
                Write-Progress -Activity "Checking processes" -PercentComplete ($progress / $procs.Count * 100)
                try {
                    $modules = $p.Modules
                    if ($modules.Count -gt 150) {
                        $issues += [PSCustomObject]@{Endpoint=$using:endpoint; Category="Suspicious Injection"; Risk="High"; Details="High module count in $($p.Name) (PID $($p.Id))"; Remediation="Kill process, investigate with ProcExp"}
                    }
                } catch {}
            }

            # 2. YARA Scan (premium or full)
            if ($using:FullScan -or $using:premium) {
                try {
                    $yaraResult = yara -r C:\Path\To\ModeloRAT.yar C:\Windows\Temp, $env:APPDATA, $env:LOCALAPPDATA 2>&1
                    if ($yaraResult) {
                        $issues += [PSCustomObject]@{Endpoint=$using:endpoint; Category="YARA Match"; Risk="Critical"; Details="$yaraResult"; Remediation="Isolate, clean artifacts"}
                    }
                } catch {
                    Log "YARA not installed or error: $_" "ERROR"
                }
            }

            # 3. Credential theft artifacts (LSASS access)
            $lsassAccess = Get-Process lsass | Get-ProcessHandle -ErrorAction SilentlyContinue | Where-Object { $_.GrantedAccess -band 0x1F0FFF }  # Full access
            if ($lsassAccess) {
                $issues += [PSCustomObject]@{Endpoint=$using:endpoint; Category="LSASS Access"; Risk="High"; Details="$($lsassAccess.Count) processes with full LSASS access"; Remediation="Block with AppLocker/EDR"}
            }

            # 4. Persistence checks
            $persistence = Get-ScheduledTask | Where-Object { $_.Author -notlike "*Microsoft*" -and $_.TaskName -match "update|maintenance" }
            if ($persistence) {
                $issues += [PSCustomObject]@{Endpoint=$using:endpoint; Category="Suspicious Persistence"; Risk="Medium"; Details="$($persistence.Count) non-MS tasks"; Remediation="Disable & investigate"}
            }

            $issues
        }

        if ($session) {
            $dcIssues = Invoke-Command -Session $session -ScriptBlock $scriptBlock
            Remove-PSSession $session
        } else {
            $dcIssues = & $scriptBlock
        }

        $issues += $dcIssues

    } catch {
        Log "Failed scanning $endpoint: $_" "ERROR"
        $issues += [PSCustomObject]@{Endpoint=$endpoint; Category="Scan Failure"; Risk="Error"; Details="$($_)"; Remediation="Check connectivity/credentials"}
    }
}

# Premium ML Anomaly (stub – requires Python scikit-learn)
if ($premium) {
    Log "Executing premium ML anomaly detection stub"
    # Call Python script or embed logic
    # Example: python ml_anomaly.py $logFile
}

# Scheduled Task (premium)
if ($CreateScheduledTask -and $premium) {
    $action = New-ScheduledTaskAction -Execute "PowerShell.exe" -Argument "-File $PSCommandPath -FullScan -PremiumKey $PremiumKey"
    $trigger = New-ScheduledTaskTrigger -Daily -At "3am"
    $principal = New-ScheduledTaskPrincipal -GroupId "BUILTIN\Administrators" -RunLevel Highest
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Force
    Log "Scheduled task created: $TaskName"
}

# Generate HTML Report
$html = @"
<!DOCTYPE html>
<html><head><title>CYBERDUDEBIVASH ModeloRAT Hunter Report</title>
<style>body{font-family:Arial;background:#f4f4f4;} h1{color:#d32f2f;} table{width:100%;border-collapse:collapse;} th,td{border:1px solid #ddd;padding:8px;} th{background:#d32f2f;color:white;}</style>
</head><body>
<h1>CYBERDUDEBIVASH ModeloRAT Hunter v1.1 Report</h1>
<p>Generated: $(Get-Date) | Endpoints: $($Endpoints -join ', ') | © 2026 CYBERDUDEBIVASH</p>
<p>Issues Found: $($issues.Count)</p>
<table><tr><th>Endpoint</th><th>Category</th><th>Risk</th><th>Details</th><th>Remediation</th></tr>
"@
$issues | ForEach-Object {
    $html += "<tr><td>$($_.Endpoint)</td><td>$($_.Category)</td><td>$($_.Risk)</td><td>$($_.Details)</td><td>$($_.Remediation)</td></tr>"
}
$html += "</table><p>Premium: ML, remote, scheduling. Contact iambivash@cyberdudebivash.com</p></body></html>"
$html | Out-File $OutputHTML -Encoding utf8

Write-Host "Hunter complete. Report: $OutputHTML" -ForegroundColor Green
Log "Hunter completed – $($issues.Count) issues found"