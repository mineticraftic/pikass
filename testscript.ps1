# Display Service Status
$services = @("SysMain", "PcaSvc", "DPS", "EventLog", "Schedule", "Bam", "Dusmsvc", "CDPSvc", "DcomLaunch", "PlugPlay")
$serviceTable = foreach ($service in $services) {
$status = Get-Service -Name $service -ErrorAction SilentlyContinue
[PSCustomObject]@{
'Service' = $service
'Full Name' = if ($status) { $status.DisplayName } else { "Not Found" }
'Status' = if ($status -and $status.Status -eq "Running") { "Running" } else { "Stopped" }
}
}
$serviceTable | Format-Table -AutoSize
# Display Settings Status
$settings = @(
@{ Name = "CMD"; Path = "HKCU:\Software\Policies\Microsoft\Windows\System"; Key = "DisableCMD"; Warning = "Disabled"; Safe = "Available" },
@{ Name = "PowerShell Logging"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"; Key = "EnableScriptBlockLogging"; Warning = "Disabled"; Safe = "Enabled" },
@{ Name = "Activities Cache"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System"; Key = "EnableActivityFeed"; Warning = "Disabled"; Safe = "Enabled" }
)
foreach ($s in $settings) {
$status = Get-ItemProperty -Path $s.Path -Name $s.Key -ErrorAction SilentlyContinue
Write-Host "$($s.Name): " -NoNewLine
if ($status -and $status.$($s.Key) -eq 0) {
Write-Host "$($s.Warning)" -ForegroundColor Red
} else {
Write-Host "$($s.Safe)" -ForegroundColor Green
}
}
# Check 'Show recommended files in Start...' status
$recStatus = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" -Name "Start_TrackDocs" -ErrorAction SilentlyContinue
Write-Host "Recent Files/Jump Lists: " -NoNewLine
if ($recStatus -and $recStatus.Start_TrackDocs -eq 1) {
Write-Host "Enabled" -ForegroundColor Green
} else {
Write-Host "Disabled" -ForegroundColor Red
}
# Display USN Journal Last Modified Time
function UsnJrnl_LastModified {
foreach ($disk in Get-WmiObject Win32_LogicalDisk | Where-Object { $_.FileSystem -eq "NTFS" }) {
$journalPath = "$($disk.DeviceID)\`$Extend\`$UsnJrnl:`$J"
$fsutilOutput = cmd /c "fsutil file layout $journalPath" 2>&1
if ($fsutilOutput -match "Error" -or $fsutilOutput -match "not found") { continue }
$lastWriteTime = ($fsutilOutput | Select-String "Last Write Time") -replace 'Last Write Time\s+: ', ''
Write-Host "$($disk.DeviceID) Journal Modified: $lastWriteTime UTC" -ForegroundColor "Green"
}
}
UsnJrnl_LastModified
Write-Host "`nCheck complete."
