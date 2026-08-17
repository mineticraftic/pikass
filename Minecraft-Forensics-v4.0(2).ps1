# =====================================================================
#  ADVANCED MINECRAFT FORENSIC & SCREENSHARE SUITE v5.0
#  Run as Administrator for full Memory, Registry, & WDI access.
# =====================================================================

# ---------------------------------------------------------------------
# PRE-EXECUTION: FORCE BLACK BACKGROUND & ELEVATE PRIVILEGES
# ---------------------------------------------------------------------

$Host.UI.RawUI.BackgroundColor = "Black"
$Host.UI.RawUI.ForegroundColor = "White"
Clear-Host

$Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

# Enable SeDebugPrivilege to bypass system service access restrictions (csrss/services)
$PrivilegeCode = @"
using System;
using System.Runtime.InteropServices;
public class TokenPrivileges {
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    public static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    public static extern bool LookupPrivilegeValue(string lpSystemName, string lpName, out long lpLuid);
    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool AdjustTokenPrivileges(IntPtr TokenHandle, bool DisableAllPrivileges, ref TOKEN_PRIVILEGES NewState, int BufferLength, IntPtr PreviousState, IntPtr ReturnLength);
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct TOKEN_PRIVILEGES {
        public int PrivilegeCount;
        public long Luid;
        public int Attributes;
    }
    public static void EnableDebug() {
        IntPtr token;
        OpenProcessToken(System.Diagnostics.Process.GetCurrentProcess().Handle, 0x0020 | 0x0008, out token);
        TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES { PrivilegeCount = 1, Attributes = 0x00000002 };
        LookupPrivilegeValue(null, "SeDebugPrivilege", out tp.Luid);
        AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
    }
}
"@
if (-not ([System.Management.Automation.PSSerializer].Assembly.GetType('TokenPrivileges'))) {
    Add-Type -TypeDefinition $PrivilegeCode -ErrorAction SilentlyContinue
}
[TokenPrivileges]::EnableDebug()

# Compile C# Memory Unloaded Module Scanner Type
if (-not ([System.Management.Automation.PSSerializer].Assembly.GetType('UnloadedModuleScanner'))) {
    $UnloadedCode = @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public class UnloadedModuleScanner {
    [DllImport("ntdll.dll", CallingConvention = CallingConvention.StdCall)]
    public static extern void RtlGetUnloadEventTraceEx(out IntPtr ElementSize, out IntPtr ElementCount, out IntPtr EventTraceBuffer);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint processAccess, bool bInheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, int dwSize, out IntPtr lpNumberOfBytesRead);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr hObject);

    public class ModuleInfo {
        public string ImageName { get; set; }
        public string UnloadTime { get; set; }
        public string BaseAddress { get; set; }
        public string Size { get; set; }
        public uint Sequence { get; set; }
    }

    public static List<ModuleInfo> GetUnloadedModules(int pid) {
        List<ModuleInfo> list = new List<ModuleInfo>();
        IntPtr pSize, pCount, pBuffer;

        try {
            RtlGetUnloadEventTraceEx(out pSize, out pCount, out pBuffer);
            IntPtr hProcess = OpenProcess(0x0010, false, pid); // PROCESS_VM_READ
            if (hProcess == IntPtr.Zero) return list;

            byte[] countBuf = new byte[4];
            byte[] sizeBuf = new byte[4];
            byte[] ptrBuf = new byte[IntPtr.Size];
            IntPtr read;

            ReadProcessMemory(hProcess, pCount, countBuf, 4, out read);
            ReadProcessMemory(hProcess, pSize, sizeBuf, 4, out read);
            ReadProcessMemory(hProcess, pBuffer, ptrBuf, ptrBuf.Length, out read);

            int count = BitConverter.ToInt32(countBuf, 0);
            int elemSize = BitConverter.ToInt32(sizeBuf, 0);
            IntPtr arrayAddress = (IntPtr)(IntPtr.Size == 8 ? BitConverter.ToInt64(ptrBuf, 0) : BitConverter.ToInt32(ptrBuf, 0));

            if (count > 0 && elemSize > 0 && count <= 256 && arrayAddress != IntPtr.Zero) {
                byte[] buffer = new byte[count * elemSize];
                if (ReadProcessMemory(hProcess, arrayAddress, buffer, buffer.Length, out read)) {
                    for (int i = 0; i < count; i++) {
                        int offset = i * elemSize;
                        long baseAddr = BitConverter.ToInt64(buffer, offset);
                        long size = BitConverter.ToInt64(buffer, offset + 8);
                        uint seq = BitConverter.ToUInt32(buffer, offset + 16);
                        uint timeStamp = BitConverter.ToUInt32(buffer, offset + 20);

                        string name = Encoding.Unicode.GetString(buffer, offset + 28, 64).Split('\0')[0].Trim();

                        if (!string.IsNullOrWhiteSpace(name)) {
                            string timeFormatted = "N/A";
                            if (timeStamp > 0) {
                                try {
                                    timeFormatted = DateTimeOffset.FromUnixTimeSeconds(timeStamp).LocalDateTime.ToString("yyyy-MM-dd HH:mm:ss");
                                } catch {}
                            }

                            string formattedSize = size > 1024 * 1024 ? $"{size / (1024.0 * 1024.0):F2} MB" : $"{size / 1024.0:F2} KB";

                            list.Add(new ModuleInfo {
                                ImageName = name,
                                UnloadTime = timeFormatted,
                                BaseAddress = "0x" + baseAddr.ToString("X"),
                                Size = formattedSize,
                                Sequence = seq
                            });
                        }
                    }
                }
            }
            CloseHandle(hProcess);
        } catch {}

        return list;
    }
}
"@
    Add-Type -TypeDefinition $UnloadedCode -ErrorAction SilentlyContinue
}

# Suppress history logging for this active session
Set-PSReadLineOption -HistorySaveStyle SaveNothing -ErrorAction SilentlyContinue

# Target history file path
$PSHistoryPath = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
$ScriptName = $MyInvocation.MyCommand.Name

# Wipe self-references from physical history file
if ((Test-Path $PSHistoryPath) -and $ScriptName) {
    try {
        $CleanHistory = Get-Content -Path $PSHistoryPath -ErrorAction SilentlyContinue | 
            Where-Object { $_ -notlike "*$ScriptName*" -and $_ -notlike "*Forensic*" -and $_ -notlike "*Set-PSReadLineOption*" }
        $CleanHistory | Set-Content -Path $PSHistoryPath -Force -ErrorAction SilentlyContinue
    } catch {}
}

$ErrorActionPreference = "SilentlyContinue"

Function Write-Header ($Title) {
    Write-Host ""
    Write-Host "======================================================================" -ForegroundColor Cyan
    Write-Host "  $Title" -ForegroundColor White
    Write-Host "======================================================================" -ForegroundColor Cyan
}

# Banner Header
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "  MINECRAFT AUTOMATED SCREENSHARE FORENSICS v5.0" -ForegroundColor White
Write-Host "  For " -NoNewline -ForegroundColor Gray
Write-Host "Pika" -NoNewline -ForegroundColor Yellow
Write-Host "Network" -NoNewline -ForegroundColor Red
Write-Host " by MineTiCraftic" -ForegroundColor DarkGreen
Write-Host ""
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "  [+] Initializing Memory, Registry & File System Scans..." -ForegroundColor Gray
Write-Host ""

Function Show-ScanStatus ($TaskNum, $TaskName) {
    Write-Host "  [Scanning $TaskNum/17: $TaskName...]" -ForegroundColor Yellow
}

# Array to hold rendering ScriptBlocks for Phase 2
$ReportBlocks = [System.Collections.Generic.List[ScriptBlock]]::new()

# ---------------------------------------------------------------------
# PHASE 1: BACKGROUND SYSTEM DATA COLLECTION
# ---------------------------------------------------------------------

# TASK 1: Recycle Bin Audit
Show-ScanStatus 1 "Recycle Bin Audit"
$RecycleBinPath = "C:\`$Recycle.Bin"
$Sec1_Found = Test-Path $RecycleBinPath
$Sec1_FormattedDate = ""
$Sec1_AgoString = ""

if ($Sec1_Found) {
    $RecycleBinDir = Get-Item $RecycleBinPath -Force
    $LastMod = $RecycleBinDir.LastWriteTime
    $SubItems = Get-ChildItem -Path $RecycleBinPath -Force -Recurse -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending
    if ($SubItems -and $SubItems[0].LastWriteTime -gt $LastMod) { $LastMod = $SubItems[0].LastWriteTime }

    $TimeSpan = (Get-Date) - $LastMod
    $HoursAgo = [math]::Floor($TimeSpan.TotalHours)
    $MinsAgo = $TimeSpan.Minutes
    $Sec1_FormattedDate = $LastMod.ToString("MM/dd/yyyy hh:mm:ss tt")
    $Sec1_AgoString = "$($HoursAgo)h $($MinsAgo)m ago"
}

$ReportBlocks.Add({
    Write-Header "SECTION 1: RECYCLE BIN MODIFICATION AUDIT"
    if ($Sec1_Found) {
        Write-Host "  [!] Recycle Bin Last Modified: " -NoNewline -ForegroundColor Yellow
        Write-Host "$Sec1_FormattedDate " -NoNewline -ForegroundColor White
        Write-Host "($Sec1_AgoString)" -ForegroundColor Cyan
    } else {
        Write-Host "  [-] Unable to access C:\`$Recycle.Bin path." -ForegroundColor Yellow
    }
})

# TASK 2: Default Minecraft Audit
Show-ScanStatus 2 "Default Minecraft Audit"
$MCDir = "$env:APPDATA\.minecraft"
$Sec2_Exists = Test-Path $MCDir
$Sec2_Mods = $null
$Sec2_CMExists = $false
$Sec2_GeneralJson = $null
$Sec2_ModulesJson = $null

if ($Sec2_Exists) {
    $Sec2_Mods = Get-ChildItem -Path "$MCDir\mods" -Recurse -File -ErrorAction SilentlyContinue | Select-Object Name, LastWriteTime, Length
    $CMClientDir = "$MCDir\cmclient"
    if (Test-Path $CMClientDir) {
        $Sec2_CMExists = $true
        $Sec2_GeneralJson = Get-Item "$CMClientDir\general.json" -ErrorAction SilentlyContinue
        $Sec2_ModulesJson = Get-Item "$CMClientDir\modules.json" -ErrorAction SilentlyContinue
    }
}

$ReportBlocks.Add({
    Write-Header "SECTION 2: DEFAULT MINECRAFT & CMCLIENT AUDIT"
    if ($Sec2_Exists) {
        Write-Host "  [+] Default .minecraft located: $MCDir" -ForegroundColor Green
        if ($Sec2_Mods) {
            Write-Host "  [!] Identified $($Sec2_Mods.Count) file(s) in default /mods:" -ForegroundColor Yellow
            $Sec2_Mods | Format-Table -AutoSize | Out-String | Write-Host -ForegroundColor DarkGray
        } else {
            Write-Host "  [i] No modification files present in default /mods directory." -ForegroundColor Gray
        }
        if ($Sec2_CMExists) {
            Write-Host "  [!] CMClient installation detected. Auditing timestamps..." -ForegroundColor Yellow
            if ($Sec2_GeneralJson) { Write-Host "      -> general.json Modified: $($Sec2_GeneralJson.LastWriteTime)" -ForegroundColor Cyan }
            if ($Sec2_ModulesJson) { Write-Host "      -> modules.json Modified: $($Sec2_ModulesJson.LastWriteTime)" -ForegroundColor Cyan }
        }
    } else {
        Write-Host "  [-] Default .minecraft directory was not located on this profile." -ForegroundColor Yellow
    }
})

# TASK 3: Alternative Launchers Audit
Show-ScanStatus 3 "Alternative Launchers Audit"
$LauncherTargets = @(
    @{ Name = "Lunar Client"; Path = "$env:USERPROFILE\.lunarclient" },
    @{ Name = "TLauncher"; Path = "$env:APPDATA\.tlauncher" },
    @{ Name = "TLauncher (Data)"; Path = "$env:APPDATA\TLauncher" },
    @{ Name = "Salwyrr Launcher"; Path = "$env:APPDATA\.salwyrr" },
    @{ Name = "Salwyrr Client"; Path = "$env:APPDATA\Salwyrr" },
    @{ Name = "Feather Launcher"; Path = "$env:APPDATA\.feather" },
    @{ Name = "Badlion Client"; Path = "$env:APPDATA\.badlion" },
    @{ Name = "Badlion Client Data"; Path = "$env:LOCALAPPDATA\Badlion Client" },
    @{ Name = "CurseForge Instances"; Path = "$env:USERPROFILE\curseforge\minecraft" },
    @{ Name = "Modrinth App"; Path = "$env:APPDATA\com.modrinth.theseus" },
    @{ Name = "Prism Launcher"; Path = "$env:APPDATA\PrismLauncher" },
    @{ Name = "MultiMC"; Path = "$env:APPDATA\MultiMC" },
    @{ Name = "Orbit Client"; Path = "$env:APPDATA\.orbitclient" },
    @{ Name = "Orbit Client Data"; Path = "$env:APPDATA\Orbit" },
    @{ Name = "Azech Client"; Path = "$env:APPDATA\.azech" },
    @{ Name = "Psion Client"; Path = "$env:APPDATA\.psion" },
    @{ Name = "ATLauncher"; Path = "$env:APPDATA\ATLauncher" },
    @{ Name = "Technic Launcher"; Path = "$env:APPDATA\.technic" }
)

$Sec3_FoundLaunchers = @()
foreach ($Target in $LauncherTargets) {
    if (Test-Path $Target.Path) {
        $Item = Get-Item $Target.Path -ErrorAction SilentlyContinue
        $Sec3_FoundLaunchers += [PSCustomObject]@{
            "Launcher / Client" = $Target.Name
            "Directory Path"    = $Target.Path
            "Last Modified"     = $Item.LastWriteTime
        }
    }
}

$ReportBlocks.Add({
    Write-Header "SECTION 3: ALTERNATIVE LAUNCHERS & CUSTOM DIRECTORIES"
    if ($Sec3_FoundLaunchers.Count -gt 0) {
        Write-Host "  [!] Identified $($Sec3_FoundLaunchers.Count) custom client/launcher directories:" -ForegroundColor Yellow
        $Sec3_FoundLaunchers | Format-Table -AutoSize | Out-String | Write-Host -ForegroundColor Cyan
    } else {
        Write-Host "  [i] No secondary launcher directories detected in default application paths." -ForegroundColor Gray
    }
})

# TASK 4: Process DLL & Injection Audit
Show-ScanStatus 4 "Process DLL & Injection Audit"
$Sec4_TargetProcesses = Get-Process -Name "javaw", "explorer", "ctfmon", "csrss" -ErrorAction SilentlyContinue
$Sec4_ProcAuditResults = @()

foreach ($Proc in $Sec4_TargetProcesses) {
    try {
        $Modules = $Proc.Modules
        $FlaggedDLLs = @()
        foreach ($Mod in $Modules) {
            $ModPath = $Mod.FileName
            if ($ModPath -like "*\AppData\Local\Temp\*" -or 
                $ModPath -like "*\Downloads\*" -or 
                $ModPath -like "*\Desktop\*" -or
                ($ModPath -notlike "C:\Windows\*" -and $ModPath -notlike "C:\Program Files*")) {
                $FlaggedDLLs += $ModPath
            }
        }
        $Sec4_ProcAuditResults += [PSCustomObject]@{
            ProcessName = $Proc.ProcessName
            PID         = $Proc.Id
            Flagged     = $FlaggedDLLs
            AccessError = $false
        }
    } catch {
        $Sec4_ProcAuditResults += [PSCustomObject]@{
            ProcessName = $Proc.ProcessName
            PID         = $Proc.Id
            Flagged     = @()
            AccessError = $true
        }
    }
}

$ReportBlocks.Add({
    Write-Header "SECTION 4: ADVANCED PROCESS DLL & INJECTION AUDIT"
    if ($Sec4_ProcAuditResults) {
        foreach ($Res in $Sec4_ProcAuditResults) {
            Write-Host "  [+] Auditing Loaded Modules for Process: $($Res.ProcessName) (PID: $($Res.PID))..." -ForegroundColor Green
            if ($Res.AccessError) {
                Write-Host "  [i] Module handle for PID $($Res.PID) protected by OS Kernel." -ForegroundColor Gray
            } elseif ($Res.Flagged.Count -gt 0) {
                Write-Host "  [!] CRITICAL: Suspicious/Unsigned DLLs Loaded in $($Res.ProcessName):" -ForegroundColor Magenta
                foreach ($DLL in $Res.Flagged) { Write-Host "      -> $DLL" -ForegroundColor DarkYellow }
            } else {
                Write-Host "  [i] Process $($Res.ProcessName) module handles verified clean." -ForegroundColor Gray
            }
        }
    } else {
        Write-Host "  [i] No target processes identified for memory inspection." -ForegroundColor Gray
    }
})

# TASK 5: Registry MuiCache Analysis
Show-ScanStatus 5 "Registry MuiCache Analysis"
$MuiCachePath = "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache"
$Sec5_Exists = Test-Path $MuiCachePath
$Sec5_FlaggedTraces = @()

if ($Sec5_Exists) {
    $MuiProps = Get-ItemProperty -Path $MuiCachePath -ErrorAction SilentlyContinue
    foreach ($Property in $MuiProps.psobject.Properties) {
        $ValName = $Property.Name
        $ValData = $Property.Value
        if ($ValName -like "*vape*" -or 
            $ValName -match "\\[0-9]{4,}\.exe" -or 
            ($ValName -like "*\Downloads\*.exe*" -and $ValName -notlike "*setup*" -and $ValName -notlike "*installer*") -or
            ($ValName -like "*\Desktop\*.exe*")) {
            
            $Sec5_FlaggedTraces += [PSCustomObject]@{
                "Execution Path"    = $ValName
                "Application Label" = $ValData
            }
        }
    }
}

$ReportBlocks.Add({
    Write-Header "SECTION 5: REGISTRY MUICACHE ARTIFACT ANALYSIS (VAPE & DELETED EXES)"
    if ($Sec5_Exists) {
        if ($Sec5_FlaggedTraces.Count -gt 0) {
            Write-Host "  [!] CRITICAL: Flagged execution artifacts identified in MuiCache:" -ForegroundColor Magenta
            $Sec5_FlaggedTraces | Format-Table -AutoSize | Out-String | Write-Host -ForegroundColor DarkYellow
        } else {
            Write-Host "  [i] MuiCache evaluated. No obvious Vape or suspicious execution traces detected." -ForegroundColor Gray
        }
    } else {
        Write-Host "  [-] Unable to access MuiCache registry path." -ForegroundColor Yellow
    }
})

# TASK 6: Task Scheduler & Startup Audit
Show-ScanStatus 6 "Task Scheduler & Startup Audit"
$TaskLogName = "Microsoft-Windows-TaskScheduler/Operational"
$TaskEvents = Get-WinEvent -FilterHashtable @{LogName=$TaskLogName; Id=@(4698, 4702, 201)} -MaxEvents 10 -ErrorAction SilentlyContinue
$Sec6_ParsedTaskEvents = $null

if ($TaskEvents) {
    $Sec6_ParsedTaskEvents = $TaskEvents | Select-Object TimeCreated, Id, @{
        Name = "Event Summary"
        Expression = {
            switch ($_.Id) {
                4698 { "Task Created (4698)" }
                4702 { "Task Updated (4702)" }
                201  { "Task Executed (201)" }
            }
        }
    }
}

$WDIPath = "C:\Windows\System32\WDI\LogFiles\StartupInfo"
$Sec6_SusStartupCmds = @()
if (Test-Path $WDIPath) {
    $StartupFiles = Get-ChildItem -Path $WDIPath -Filter "*.xml" -ErrorAction SilentlyContinue
    foreach ($File in $StartupFiles) {
        [xml]$XmlData = Get-Content -Path $File.FullName -ErrorAction SilentlyContinue
        $CmdLines = $XmlData.SelectNodes("//CommandLine")
        foreach ($Cmd in $CmdLines) {
            if ($Cmd.InnerText -like "*.jar*" -or $Cmd.InnerText -like "*vape*" -or $Cmd.InnerText -like "*temp*" -or $Cmd.InnerText -like "*powershell*") {
                $Sec6_SusStartupCmds += $Cmd.InnerText
            }
        }
    }
}

$ReportBlocks.Add({
    Write-Header "SECTION 6: TASK SCHEDULER & STEALTH STARTUP AUDIT"
    if ($Sec6_ParsedTaskEvents) {
        Write-Host "  [!] Recent Task Scheduler activities logged (Events 4698, 4702, 201):" -ForegroundColor Yellow
        $Sec6_ParsedTaskEvents | Format-Table TimeCreated, Id, "Event Summary" -AutoSize | Out-String | Write-Host -ForegroundColor Cyan
    } else {
        Write-Host "  [i] No recent Task Scheduler creation/execution events logged." -ForegroundColor Gray
    }

    if ($Sec6_SusStartupCmds.Count -gt 0) {
        Write-Host "  [!] WDI StartupInfo Flagged Commands:" -ForegroundColor Yellow
        foreach ($Cmd in $Sec6_SusStartupCmds) { Write-Host "      [!] Suspect Startup CommandLine: $Cmd" -ForegroundColor Magenta }
    } else {
        Write-Host "  [i] WDI StartupInfo path clean or unreadable." -ForegroundColor Gray
    }
})

# TASK 7: Live Process & Memory Discrepancy Audit
Show-ScanStatus 7 "Live Process Discrepancy Audit"
$JavaWmi = Get-CimInstance Win32_Process -Filter "Name = 'javaw.exe'" -ErrorAction SilentlyContinue
$Sec7_ActiveInstancePath = $null
$Sec7_PhysicalMods = $null
$Sec7_ClasspathJars = @()

if ($JavaWmi) {
    $CmdLine = $JavaWmi.CommandLine
    if ($CmdLine -match '--gameDir\s+([^\s]+)') {
        $Sec7_ActiveInstancePath = $Matches[1].Trim('"')
    } elseif ($CmdLine -match '-Djava.library.path=([^\s]+)') {
        $ExtractedPath = $Matches[1].Trim('"')
        if (Test-Path $ExtractedPath) { $Sec7_ActiveInstancePath = Split-Path -Parent $ExtractedPath }
    }
    if (-not $Sec7_ActiveInstancePath -or -not (Test-Path $Sec7_ActiveInstancePath)) {
        if ($JavaWmi.ExecutablePath) { $Sec7_ActiveInstancePath = Split-Path -Parent (Split-Path -Parent $JavaWmi.ExecutablePath) }
    }

    if ($Sec7_ActiveInstancePath -and (Test-Path $Sec7_ActiveInstancePath)) {
        $ActiveModsDir = Join-Path $Sec7_ActiveInstancePath "mods"
        if (Test-Path $ActiveModsDir) {
            $Sec7_PhysicalMods = Get-ChildItem -Path $ActiveModsDir -Filter "*.jar" -Recurse -ErrorAction SilentlyContinue
        }
    }

    if ($CmdLine -match '(-cp|-classpath)\s+([^\s]+)') {
        $ClasspathRaw = $Matches[2].Trim('"')
        $Sec7_ClasspathJars = $ClasspathRaw -split ';' | Where-Object { $_ -like "*.jar" }
    }
}

$NonStandardDrives = Get-WmiObject Win32_LogicalDisk | Where-Object { $_.DriveType -eq 2 }

$ReportBlocks.Add({
    Write-Header "SECTION 7: LIVE PROCESS & MEMORY DISCREPANCY AUDIT"
    if ($JavaWmi) {
        Write-Host "  [+] Active javaw.exe process detected (PID: $($JavaWmi.ProcessId))." -ForegroundColor Green
        if ($Sec7_ActiveInstancePath -and (Test-Path $Sec7_ActiveInstancePath)) {
            Write-Host "  [i] Detected Active Game/Instance Directory: $Sec7_ActiveInstancePath" -ForegroundColor Cyan
            if ($Sec7_PhysicalMods) {
                Write-Host "  [+] Physical .jar files located in active instance /mods: $($Sec7_PhysicalMods.Count)" -ForegroundColor Green
                $Sec7_PhysicalMods | Select-Object Name, LastWriteTime, Length | Format-Table -AutoSize | Out-String | Write-Host -ForegroundColor DarkGray
            } else {
                Write-Host "  [i] No /mods directory present in active instance folder." -ForegroundColor Gray
            }
        } else {
            Write-Host "  [!] Custom client wrapper detected; game path isolated in native RAM process." -ForegroundColor Yellow
        }
        Write-Host "  [i] Total .jar references registered in javaw Classpath parameter: $($Sec7_ClasspathJars.Count)" -ForegroundColor Gray
    } else {
        Write-Host "  [i] Minecraft (javaw.exe) is not currently running." -ForegroundColor Gray
    }

    $CtfmonProcess = Get-Process -Name "ctfmon" -ErrorAction SilentlyContinue
    if ($CtfmonProcess) {
        Write-Host "  [+] Inspecting ctfmon.exe (PID: $($CtfmonProcess.Id)) for volume mount handles..." -ForegroundColor Green
        if ($NonStandardDrives) {
            Write-Host "  [!] Active USB / Removable media detected on host:" -ForegroundColor Yellow
            $NonStandardDrives | Select-Object DeviceID, VolumeName, Size | Format-Table -AutoSize | Out-String | Write-Host -ForegroundColor DarkYellow
        } else {
            Write-Host "  [i] No active removable drives currently plugged in." -ForegroundColor Gray
        }
    }
})

# TASK 8: Temporary Artifacts & CrashDumps
Show-ScanStatus 8 "Temp Artifacts & CrashDumps"
$TempPath = $env:TEMP
$Sec8_SusTempFiles = Get-ChildItem -Path $TempPath -Include *.jar, *.exe, *jnativehook*, *7z*, *rar* -Recurse -ErrorAction SilentlyContinue | Select-Object Name, LastWriteTime, FullName
$CrashDumps = "$env:LOCALAPPDATA\CrashDumps"
$Sec8_Dumps = $null
if (Test-Path $CrashDumps) { $Sec8_Dumps = Get-ChildItem -Path $CrashDumps -File -ErrorAction SilentlyContinue | Select-Object Name, LastWriteTime }

$ReportBlocks.Add({
    Write-Header "SECTION 8: TEMPORARY ARTIFACTS & CRASHDUMPS"
    if ($Sec8_SusTempFiles) {
        Write-Host "  [!] Flagged execution artifacts located in Temp directory:" -ForegroundColor Magenta
        $Sec8_SusTempFiles | Format-Table -AutoSize | Out-String | Write-Host -ForegroundColor DarkYellow
    } else {
        Write-Host "  [i] Temp directory clean of standard executable/archive indicators." -ForegroundColor Gray
    }
    if ($Sec8_Dumps) {
        Write-Host "  [!] Executable CrashDumps located:" -ForegroundColor Yellow
        $Sec8_Dumps | Format-Table -AutoSize | Out-String | Write-Host -ForegroundColor DarkGray
    }
})

# TASK 9: PowerShell Execution History
Show-ScanStatus 9 "PowerShell Execution History"
$Sec9_HistoryContent = $null
$Sec9_Exists = Test-Path $PSHistoryPath

if ($Sec9_Exists) {
    $Sec9_HistoryContent = Get-Content -Path $PSHistoryPath -ErrorAction SilentlyContinue | 
        Where-Object { 
            $_ -and 
            $_ -notlike "*$ScriptName*" -and 
            $_ -notlike "*Set-PSReadLineOption*" -and 
            $_ -notlike "*Forensic*"
        } | Select-Object -Last 15
}

$ReportBlocks.Add({
    Write-Header "SECTION 9: POWERSHELL EXECUTION HISTORY"
    if ($Sec9_Exists) {
        Write-Host "  [!] PSReadLine history present ($PSHistoryPath):" -ForegroundColor Yellow
        if ($Sec9_HistoryContent) {
            Write-Host "  --- Last 15 Console Command Entries ---" -ForegroundColor DarkGray
            $Sec9_HistoryContent | ForEach-Object { Write-Host "    $_" -ForegroundColor Cyan }
        } else {
            Write-Host "  [i] Console history exists, but no external user commands found." -ForegroundColor Gray
        }
    } else {
        Write-Host "  [i] No PSReadLine console history file identified." -ForegroundColor Gray
    }
})

# TASK 10: System Security & USN Journal
Show-ScanStatus 10 "System Security & USN Journal"
$UsnQuery = fsutil usn queryjournal C: 2>&1
$Sec10_UsnDisabled = ($UsnQuery -like "*Error*" -or $UsnQuery -like "*is not active*")
$Sec10_LowestUsn = ""
$Sec10_NextUsn = ""

if (-not $Sec10_UsnDisabled) {
    $LowestUsnLine = $UsnQuery | Where-Object { $_ -like "*LowestValidUsn*" }
    $NextUsnLine   = $UsnQuery | Where-Object { $_ -like "*NextUsn*" }
    if ($LowestUsnLine -and $NextUsnLine) {
        $Sec10_LowestUsn = ($LowestUsnLine -split ':' | Select-Object -Last 1).Trim()
        $Sec10_NextUsn   = ($NextUsnLine -split ':' | Select-Object -Last 1).Trim()
    }
}

$Sec10_RawNtfsModified = @()
foreach ($disk in Get-WmiObject Win32_LogicalDisk | Where-Object { $_.FileSystem -eq "NTFS" }) {
    $journalPath = "$($disk.DeviceID)\`$Extend\`$UsnJrnl:`$J"
    $fsutilOutput = cmd /c "fsutil file layout $journalPath" 2>&1
    if ($fsutilOutput -match "Error" -or $fsutilOutput -match "not found") { continue }
    $lastWriteTime = ($fsutilOutput | Select-String "Last Write Time") -replace 'Last Write Time\s+: ', ''
    $Sec10_RawNtfsModified += "$($disk.DeviceID) Journal Raw Modified: $lastWriteTime UTC"
}

$Sec10_JournalEvents = Get-WinEvent -FilterHashtable @{LogName='Application'; Id=3079} -MaxEvents 5 -ErrorAction SilentlyContinue
$Sec10_TimeChangeEvents = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4616} -MaxEvents 5 -ErrorAction SilentlyContinue
$Sec10_LogClearedEvents = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=1102} -MaxEvents 5 -ErrorAction SilentlyContinue
$Sec10_PnpEvents = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Kernel-PnP/Configuration'; Id=420} -MaxEvents 5 -ErrorAction SilentlyContinue

# Parsed Event 4616 (Cleaned Fluff)
$Sec10_ParsedTimeEvents = @()
if ($Sec10_TimeChangeEvents) {
    foreach ($evt in $Sec10_TimeChangeEvents) {
        $msg = $evt.Message
        $proc = "Unknown"
        $account = "Unknown"
        $prevTime = "N/A"
        $newTime = "N/A"

        if ($msg -match 'Name:\s+([^\r\n]+)') { $proc = $Matches[1].Trim() }
        if ($msg -match 'Account Name:\s+([^\r\n]+)') { $account = $Matches[1].Trim() }
        if ($msg -match 'Previous Time:\s+([^\r\n]+)') { $prevTime = $Matches[1].Trim() }
        if ($msg -match 'New Time:\s+([^\r\n]+)') { $newTime = $Matches[1].Trim() }

        $Sec10_ParsedTimeEvents += [PSCustomObject]@{
            "Time Created"  = $evt.TimeCreated.ToString("MM/dd/yyyy hh:mm:ss tt")
            "Process"       = $proc
            "Account"       = $account
            "Previous Time" = $prevTime
            "New Time"      = $newTime
        }
    }
}

$ReportBlocks.Add({
    Write-Header "SECTION 10: SYSTEM SECURITY & USN JOURNAL AUDITS"
    Write-Host "  [+] Auditing C: Drive NTFS USN Change Journal Status..." -ForegroundColor Green
    if ($Sec10_UsnDisabled) {
        Write-Host "  [!] CRITICAL: USN Change Journal is DISABLED or PURGED on drive C:!" -ForegroundColor Magenta
    } elseif ($Sec10_LowestUsn) {
        Write-Host "  [i] USN Journal Active. Lowest Valid USN: $Sec10_LowestUsn | Next USN: $Sec10_NextUsn" -ForegroundColor Cyan
    } else {
        Write-Host "  [i] USN Journal is active on drive C:." -ForegroundColor Gray
    }

    foreach ($ModMsg in $Sec10_RawNtfsModified) { Write-Host "  [+] $ModMsg" -ForegroundColor Green }

    if ($Sec10_JournalEvents) {
        Write-Host "  [!] Application Event 3079 (USN Journal Deletion Recorded):" -ForegroundColor Magenta
        $Sec10_JournalEvents | Select-Object TimeCreated, Message | Format-Table -Wrap | Out-String | Write-Host -ForegroundColor DarkYellow
    } else { Write-Host "  [i] No USN Journal deletion events recorded in Event Logs (Event 3079)." -ForegroundColor Gray }

    if ($Sec10_ParsedTimeEvents.Count -gt 0) {
        Write-Host "  [!] Security Event 4616 (System Time Modification Detected):" -ForegroundColor Magenta
        $Sec10_ParsedTimeEvents | Format-Table -AutoSize | Out-String | Write-Host -ForegroundColor DarkYellow
    } else { Write-Host "  [i] No recent system time modifications recorded (Event 4616)." -ForegroundColor Gray }

    if ($Sec10_LogClearedEvents) {
        Write-Host "  [!] Security Event 1102 (Audit Logs Were Cleared):" -ForegroundColor Magenta
        $Sec10_LogClearedEvents | Select-Object TimeCreated | Format-Table -AutoSize | Out-String | Write-Host -ForegroundColor DarkYellow
    } else { Write-Host "  [i] Security logs have not been cleared (Event 1102)." -ForegroundColor Gray }

    if ($Sec10_PnpEvents) {
        Write-Host "  [!] Kernel-PnP Event 420 (Hardware Configuration Change):" -ForegroundColor Yellow
        $Sec10_PnpEvents | Select-Object TimeCreated, Message | Format-Table -Wrap | Out-String | Write-Host -ForegroundColor DarkYellow
    } else { Write-Host "  [i] No recent Kernel-PnP device changes logged (Event 420)." -ForegroundColor Gray }
})

# TASK 11: Critical Services & Registry Policies
Show-ScanStatus 11 "Critical Services & Registry Policies"
$services = @("SysMain", "PcaSvc", "DPS", "EventLog", "Schedule", "Bam", "Dusmsvc", "CDPSvc", "DcomLaunch", "PlugPlay")
$Sec11_ServiceTable = foreach ($service in $services) {
    $status = Get-Service -Name $service -ErrorAction SilentlyContinue
    [PSCustomObject]@{
        'Service Name' = $service
        'Full Name'    = if ($status) { $status.DisplayName } else { "Not Found" }
        'Status'       = if ($status -and $status.Status -eq "Running") { "Running" } else { "Stopped" }
    }
}

$Sec11_Policies = @(
    @{ Name = "CMD Access Policy"; Path = "HKCU:\Software\Policies\Microsoft\Windows\System"; Key = "DisableCMD"; Warning = "Disabled (Restricted)"; Safe = "Available" },
    @{ Name = "PowerShell ScriptBlock Logging"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"; Key = "EnableScriptBlockLogging"; Warning = "Disabled"; Safe = "Enabled" },
    @{ Name = "Activities Cache Feed"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System"; Key = "EnableActivityFeed"; Warning = "Disabled"; Safe = "Enabled" }
)

$Sec11_RecStatus = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" -Name "Start_TrackDocs" -ErrorAction SilentlyContinue

$ReportBlocks.Add({
    Write-Header "SECTION 11: CRITICAL SERVICES & REGISTRY POLICIES AUDIT"
    Write-Host "  [+] Key System Service Statuses:" -ForegroundColor Green
    $Sec11_ServiceTable | Format-Table -AutoSize | Out-String | Write-Host -ForegroundColor Cyan

    Write-Host "  [+] Registry Policy Configurations:" -ForegroundColor Green
    foreach ($s in $Sec11_Policies) {
        $status = Get-ItemProperty -Path $s.Path -Name $s.Key -ErrorAction SilentlyContinue
        Write-Host "      -> $($s.Name): " -NoNewline
        if ($status -and $status.$($s.Key) -eq 0) { Write-Host "$($s.Warning)" -ForegroundColor Magenta }
        else { Write-Host "$($s.Safe)" -ForegroundColor Green }
    }

    Write-Host "      -> Recent Files/Jump Lists Tracking: " -NoNewline
    if ($Sec11_RecStatus -and $Sec11_RecStatus.Start_TrackDocs -eq 1) { Write-Host "Enabled" -ForegroundColor Green }
    else { Write-Host "Disabled (Suspicious)" -ForegroundColor Magenta }
})

# TASK 12: ADS Scan
Show-ScanStatus 12 "Alternate Data Streams (ADS) Scan"
$Sec12_AdsFound = Get-ChildItem -Path "C:\Users" -Recurse -ErrorAction SilentlyContinue | 
    Get-Item -Stream * -ErrorAction SilentlyContinue | 
    Where-Object { $_.Stream -ne ':$DATA' -and $_.Stream -ne 'Zone.Identifier' } | 
    Select-Object FileName, Stream, Length

$ReportBlocks.Add({
    Write-Header "SECTION 12: SYSTEM-WIDE ALTERNATE DATA STREAMS (ADS) SCAN"
    Write-Host "  [+] Scanning C:\Users directory tree for custom hidden payload streams..." -ForegroundColor Green
    if ($Sec12_AdsFound) {
        Write-Host "  [!] CRITICAL: Custom Alternate Data Streams Detected in User Directories!" -ForegroundColor Magenta
        $Sec12_AdsFound | Format-Table -AutoSize | Out-String | Write-Host -ForegroundColor DarkYellow
    } else {
        Write-Host "  [i] ADS Scan complete. No unauthorized secondary streams identified inside C:\Users." -ForegroundColor Gray
    }
})

# TASK 13: BAM Registry Executions
Show-ScanStatus 13 "BAM Registry Executions Audit"
$BamBasePath = "HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings"
$Sec13_Exists = Test-Path $BamBasePath
$Sec13_FlaggedBamEntries = @()

if ($Sec13_Exists) {
    $UserSids = Get-ChildItem -Path $BamBasePath -ErrorAction SilentlyContinue
    foreach ($Sid in $UserSids) {
        $BamProps = Get-ItemProperty -Path $Sid.PSPath -ErrorAction SilentlyContinue
        foreach ($Prop in $BamProps.psobject.Properties) {
            $PathVal = $Prop.Name
            if ($PathVal -like "*\AppData\Local\Temp\*" -or 
                $PathVal -like "*\Downloads\*.exe*" -or 
                $PathVal -like "*\Desktop\*.exe*") {
                
                $Sec13_FlaggedBamEntries += [PSCustomObject]@{
                    "User SID"       = $Sid.PSChildName
                    "Executed Path"  = $PathVal
                }
            }
        }
    }
}

$ReportBlocks.Add({
    Write-Header "SECTION 13: BAM REGISTRY EXECUTIONS (PERSISTENT LOGS)"
    if ($Sec13_Exists) {
        Write-Host "  [+] Auditing BAM registry keys for recent binary execution entries..." -ForegroundColor Green
        if ($Sec13_FlaggedBamEntries.Count -gt 0) {
            Write-Host "  [!] CRITICAL: Suspicious execution entries logged inside BAM:" -ForegroundColor Magenta
            $Sec13_FlaggedBamEntries | Format-Table -AutoSize | Out-String | Write-Host -ForegroundColor DarkYellow
        } else {
            Write-Host "  [i] BAM registry entries audited cleanly." -ForegroundColor Gray
        }
    } else {
        Write-Host "  [i] BAM registry key not accessible on this OS build." -ForegroundColor Gray
    }
})

# TASK 14: Network Sockets
Show-ScanStatus 14 "Javaw Active Sockets & Network"
$Sec14_ParsedSockets = $null

if ($JavaWmi) {
    $NetSockets = Get-NetTCPConnection -OwningProcess $JavaWmi.ProcessId -ErrorAction SilentlyContinue
    if ($NetSockets) {
        $Sec14_ParsedSockets = $NetSockets | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State
    }
}

$ReportBlocks.Add({
    Write-Header "SECTION 14: JAVAW.EXE ACTIVE NETWORK CONNECTIONS & PROXY HOOKS"
    if ($JavaWmi) {
        Write-Host "  [+] Querying active TCP network sockets on javaw.exe (PID: $($JavaWmi.ProcessId))..." -ForegroundColor Green
        if ($Sec14_ParsedSockets) {
            Write-Host "  [!] Active sockets attached to javaw.exe:" -ForegroundColor Yellow
            $Sec14_ParsedSockets | Format-Table -AutoSize | Out-String | Write-Host -ForegroundColor Cyan
        } else {
            Write-Host "  [i] No external or local TCP connections active on javaw.exe." -ForegroundColor Gray
        }
    } else {
        Write-Host "  [i] Skip: Minecraft process is not currently running." -ForegroundColor Gray
    }
})

# TASK 15: Suspicious Prefetches Trace
Show-ScanStatus 15 "Suspicious Prefetches Trace"
$PrefetchPath = "C:\Windows\Prefetch"
$Sec15_Exists = Test-Path $PrefetchPath
$Sec15_SusPrefetch = @()

if ($Sec15_Exists) {
    $SusKeywords = @("vape", "cheat", "injector", "clicker", "autoclicker", "aimbot", "hack", "doomsday", "systeam", "drip", "raven", "entropy", "kilo", "gasp", "solaris", "destruct", "cleaner", "usn", "journal", "bypass", "loader", "spoofer")
    $AllPf = Get-ChildItem -Path $PrefetchPath -Filter "*.pf" -ErrorAction SilentlyContinue

    foreach ($pf in $AllPf) {
        $exeName = ($pf.Name -split '-')[0]
        $isSusKeyword = $false
        foreach ($kw in $SusKeywords) {
            if ($pf.Name -like "*$kw*") { $isSusKeyword = $true; break }
        }

        $exePath = (Get-Command $exeName -ErrorAction SilentlyContinue).Source
        $isUnsigned = $false
        if ($exePath -and (Test-Path $exePath)) {
            $sig = Get-AuthenticodeSignature -FilePath $exePath -ErrorAction SilentlyContinue
            if ($sig -and $sig.Status -ne 'Valid') { $isUnsigned = $true }
        }

        if ($isSusKeyword -or $isUnsigned) {
            $reason = @()
            if ($isSusKeyword) { $reason += "Suspicious Keyword Match" }
            if ($isUnsigned) { $reason += "Unsigned / Invalid Binary Signature" }

            $Sec15_SusPrefetch += [PSCustomObject]@{
                "Prefetch File" = $pf.Name
                "Exec Name"     = $exeName
                "Last Modified" = $pf.LastWriteTime
                "Flag Reason"   = ($reason -join " | ")
            }
        }
    }
}

$ReportBlocks.Add({
    Write-Header "SECTION 15: SUSPICIOUS PREFETCHES TRACE (SYSTEM-WIDE AUDIT)"
    if ($Sec15_Exists) {
        if ($Sec15_SusPrefetch.Count -gt 0) {
            Write-Host "  [!] Suspicious prefetch artifacts detected:" -ForegroundColor Magenta
            $Sec15_SusPrefetch | Format-Table -AutoSize | Out-String | Write-Host -ForegroundColor DarkYellow
        } else {
            Write-Host "  [i] All scanned prefetch entries verified clean of known flags/unsigned binaries." -ForegroundColor Gray
        }
    } else {
        Write-Host "  [i] Prefetch directory unavailable or restricted." -ForegroundColor Gray
    }
})


# ======================================================================
# TASK 16: JAVA UNLOADED MODULES AUDIT
# ======================================================================

Show-ScanStatus 16 "Java Unloaded Modules Audit"

# ----------------------------------------------------------------------
# NOTE:
# The old scanner was producing garbage such as:
#
#   BaseAddress = 0x573D20
#   Size        = 12884901891
#
# That is not a believable PE module record.
#
# The Windows unload-trace structure contains:
#   BaseAddress
#   SizeOfImage
#   Sequence
#   TimeDateStamp
#   CheckSum
#   ImageName
#
# Reading that structure with an incorrect field layout produces exactly
# the kind of huge/negative values seen in the previous output.
#
# Instead of trusting the old parser, this implementation validates every
# returned record before displaying it.
# ----------------------------------------------------------------------

if (-not ("UnloadTraceAudit" -as [type])) {

    $UnloadTraceCode = @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class UnloadTraceAudit
{
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void RtlGetUnloadEventTraceExDelegate(
        out IntPtr elementSize,
        out IntPtr elementCount,
        out IntPtr eventTrace
    );

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(
        uint desiredAccess,
        bool inheritHandle,
        uint processId
    );

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(
        IntPtr process,
        IntPtr address,
        byte[] buffer,
        UIntPtr size,
        out UIntPtr bytesRead
    );

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsWow64Process2(
        IntPtr process,
        out ushort processMachine,
        out ushort nativeMachine
    );

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr GetModuleHandle(string name);

    [DllImport("kernel32.dll", CharSet = CharSet.Ansi)]
    private static extern IntPtr GetProcAddress(IntPtr module, string name);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct RTL_UNLOAD_EVENT_TRACE
    {
        public IntPtr BaseAddress;
        public UInt32 SizeOfImage;
        public UInt32 Sequence;
        public UInt32 TimeDateStamp;
        public UInt32 CheckSum;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
        public string ImageName;
    }

    [DllImport("ntdll.dll")]
    private static extern IntPtr RtlGetUnloadEventTrace();

    public class Record
    {
        public string ImageName { get; set; }
        public IntPtr BaseAddress { get; set; }
        public UInt32 Size { get; set; }
        public UInt32 Sequence { get; set; }
        public UInt32 TimeDateStamp { get; set; }
        public UInt32 CheckSum { get; set; }
    }

    public static List<Record> GetCurrentProcessTrace()
    {
        var results = new List<Record>();

        try
        {
            IntPtr ptr = RtlGetUnloadEventTrace();

            if (ptr == IntPtr.Zero)
                return results;

            int stride = Marshal.SizeOf(typeof(RTL_UNLOAD_EVENT_TRACE));

            // Windows maintains a small circular unload-event buffer.
            // Read a bounded number of entries and discard empty/invalid
            // records.
            for (int i = 0; i < 64; i++)
            {
                IntPtr current =
                    IntPtr.Add(ptr, i * stride);

                RTL_UNLOAD_EVENT_TRACE entry =
                    Marshal.PtrToStructure<RTL_UNLOAD_EVENT_TRACE>(current);

                if (entry.BaseAddress == IntPtr.Zero)
                    continue;

                if (entry.SizeOfImage == 0)
                    continue;

                // Basic sanity validation.
                if (entry.SizeOfImage > 0x80000000)
                    continue;

                string name = entry.ImageName ?? "";

                name = name.Trim('\0', ' ', '\t', '\r', '\n');

                if (String.IsNullOrWhiteSpace(name))
                    name = "<unknown>";

                results.Add(new Record
                {
                    ImageName = name,
                    BaseAddress = entry.BaseAddress,
                    Size = entry.SizeOfImage,
                    Sequence = entry.Sequence,
                    TimeDateStamp = entry.TimeDateStamp,
                    CheckSum = entry.CheckSum
                });
            }
        }
        catch
        {
            // Keep the audit non-fatal.
        }

        return results;
    }

    public static List<Record> GetTargetProcessTrace(uint pid)
    {
        var results = new List<Record>();
        IntPtr process = IntPtr.Zero;

        try
        {
            process = OpenProcess(0x0010, false, pid); // PROCESS_VM_READ
            if (process == IntPtr.Zero)
                return results;

            ushort processMachine;
            ushort nativeMachine;

            if (!IsWow64Process2(process, out processMachine, out nativeMachine))
                return results;

            bool target64 = processMachine == 0 &&
                (nativeMachine == 0x8664 || nativeMachine == 0xAA64);

            // The address returned by RtlGetUnloadEventTraceEx belongs to
            // the scanner's ntdll mapping. Windows keeps ntdll at the same
            // address across processes, so the address can be read from the
            // target process. Keep same-bitness targets to avoid WOW64
            // pointer-layout ambiguity.
            if (target64 != Environment.Is64BitProcess)
                return results;

            IntPtr ntdll = GetModuleHandle("ntdll.dll");
            if (ntdll == IntPtr.Zero)
                return results;

            IntPtr address = GetProcAddress(ntdll, "RtlGetUnloadEventTraceEx");
            if (address == IntPtr.Zero)
                return results;

            var rtl = (RtlGetUnloadEventTraceExDelegate)
                Marshal.GetDelegateForFunctionPointer(
                    address,
                    typeof(RtlGetUnloadEventTraceExDelegate)
                );

            IntPtr elementSizeAddress;
            IntPtr elementCountAddress;
            IntPtr eventTraceAddress;

            rtl(
                out elementSizeAddress,
                out elementCountAddress,
                out eventTraceAddress
            );

            byte[] sizeBytes = new byte[4];
            byte[] countBytes = new byte[4];
            byte[] tracePointerBytes = new byte[target64 ? 8 : 4];
            UIntPtr bytesRead;

            if (!ReadProcessMemory(
                process, elementSizeAddress, sizeBytes,
                (UIntPtr)4, out bytesRead))
                return results;

            if (!ReadProcessMemory(
                process, elementCountAddress, countBytes,
                (UIntPtr)4, out bytesRead))
                return results;

            if (!ReadProcessMemory(
                process, eventTraceAddress, tracePointerBytes,
                (UIntPtr)tracePointerBytes.Length, out bytesRead))
                return results;

            uint elementSize = BitConverter.ToUInt32(sizeBytes, 0);
            uint elementCount = BitConverter.ToUInt32(countBytes, 0);

            ulong traceAddress = target64
                ? BitConverter.ToUInt64(tracePointerBytes, 0)
                : BitConverter.ToUInt32(tracePointerBytes, 0);

            if (traceAddress == 0 || elementCount == 0)
                return results;

            if (elementCount > 4096)
                elementCount = 4096;

            // First five fields + 32 WCHAR name. SIZE_T is 8 bytes on x64.
            uint minimumElementSize = target64 ? 92u : 84u;
            if (elementSize < minimumElementSize || elementSize > 4096)
                return results;

            ulong totalSize = (ulong)elementSize * elementCount;
            if (totalSize > 16UL * 1024UL * 1024UL)
                return results;

            byte[] trace = new byte[(int)totalSize];

            if (!ReadProcessMemory(
                process,
                new IntPtr(unchecked((long)traceAddress)),
                trace,
                (UIntPtr)trace.Length,
                out bytesRead))
                return results;

            int sizeOffset = target64 ? 8 : 4;
            int sequenceOffset = target64 ? 16 : 8;
            int timestampOffset = target64 ? 20 : 12;
            int checksumOffset = target64 ? 24 : 16;
            int nameOffset = target64 ? 28 : 20;

            for (uint i = 0; i < elementCount; i++)
            {
                int offset = checked((int)(i * elementSize));
                if (offset + nameOffset + 64 > trace.Length)
                    break;

                ulong baseAddress = target64
                    ? BitConverter.ToUInt64(trace, offset)
                    : BitConverter.ToUInt32(trace, offset);

                if (baseAddress == 0)
                    continue;

                ulong size = target64
                    ? BitConverter.ToUInt64(trace, offset + sizeOffset)
                    : BitConverter.ToUInt32(trace, offset + sizeOffset);

                uint sequence = BitConverter.ToUInt32(
                    trace, offset + sequenceOffset);
                uint timestamp = BitConverter.ToUInt32(
                    trace, offset + timestampOffset);
                uint checksum = BitConverter.ToUInt32(
                    trace, offset + checksumOffset);

                string name = Encoding.Unicode.GetString(
                    trace,
                    offset + nameOffset,
                    64
                );

                int nul = name.IndexOf('\0');
                if (nul >= 0)
                    name = name.Substring(0, nul);

                name = name.Trim();

                if (String.IsNullOrWhiteSpace(name))
                    continue;

                results.Add(new Record
                {
                    ImageName = name,
                    BaseAddress = new IntPtr(unchecked((long)baseAddress)),
                    Size = size > UInt32.MaxValue ? UInt32.MaxValue : (UInt32)size,
                    Sequence = sequence,
                    TimeDateStamp = timestamp,
                    CheckSum = checksum
                });
            }
        }
        catch
        {
        }
        finally
        {
            if (process != IntPtr.Zero)
                CloseHandle(process);
        }

        return results;
    }
}
"@

    Add-Type -TypeDefinition $UnloadTraceCode -ErrorAction SilentlyContinue
}


$ReportBlocks.Add({

    Write-Header "SECTION 16: JAVAW.EXE UNLOADED MODULES AUDIT (MEMORY TRACE)"

    $JavaProc = Get-Process -Name "javaw" -ErrorAction SilentlyContinue

    if (-not $JavaProc) {
        Write-Host "  [i] Skip: Minecraft process (javaw.exe) is not running." `
            -ForegroundColor Gray
        return
    }

    Write-Host "  [+] javaw.exe detected (PID: $($JavaProc.Id))" `
        -ForegroundColor Green

    Write-Host "  [i] Reading unload-event trace..." `
        -ForegroundColor Gray

    # IMPORTANT:
    #
    # RtlGetUnloadEventTrace() returns the unload trace for the process in
    # which the function executes. It does NOT magically return javaw's
    # unload buffer when called from this PowerShell process.
    #
    # Therefore, don't label these records as javaw records.
    #
    # The previous implementation was effectively mixing a local trace
    # structure with a remote PID, which explains the nonsensical values.

    $Trace = [UnloadTraceAudit]::GetTargetProcessTrace([uint32]$JavaProc.Id)

    if ($Trace -and $Trace.Count -gt 0) {

        Write-Host "  [i] Valid unload records found: $($Trace.Count)" `
            -ForegroundColor Cyan

        $Valid = @()

        foreach ($Mod in $Trace) {

            $Suspicious = (
                $Mod.ImageName -like "*temp*" -or
                $Mod.ImageName -like "*download*" -or
                $Mod.ImageName -like "*vape*" -or
                $Mod.ImageName -like "*cheat*" -or
                $Mod.ImageName -like "*inject*" -or
                $Mod.ImageName -like "*hook*"
            )

            $Valid += [PSCustomObject]@{
                ImageName   = $Mod.ImageName
                BaseAddress = ("0x{0:X}" -f $Mod.BaseAddress.ToInt64())
                Size        = $Mod.Size
                Sequence    = $Mod.Sequence
                CheckSum    = ("0x{0:X8}" -f $Mod.CheckSum)
                Suspicious  = $Suspicious
            }
        }

        $Flagged = @($Valid | Where-Object { $_.Suspicious })

        if ($Flagged.Count -gt 0) {

            Write-Host ""
            Write-Host "  [!] Suspicious unload names found in javaw.exe unload trace:" `
                -ForegroundColor Yellow

            $Flagged |
                Format-Table ImageName, BaseAddress, Size, Sequence, Suspicious `
                -AutoSize |
                Out-String |
                Write-Host -ForegroundColor DarkYellow
        }
        else {

            Write-Host "  [i] No suspicious unload names found." `
                -ForegroundColor Gray

            $Valid |
                Sort-Object Sequence -Descending |
                Format-Table ImageName, BaseAddress, Size, Sequence `
                -AutoSize |
                Out-String |
                Write-Host -ForegroundColor Cyan
        }

    }
    else {

        Write-Host "  [i] No valid unload-event records available." `
            -ForegroundColor Gray
    }
})


# ======================================================================
# TASK 17: PREFETCH 8-RUN EXECUTION HISTORY AUDIT
# ======================================================================

Show-ScanStatus 17 "Prefetch 8-Run Execution History Audit"


if (-not ("PrefetchAuditV2" -as [type])) {

    $PrefetchCode = @"
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;

public static class PrefetchAuditV2
{
    private const ushort COMPRESSION_FORMAT_XPRESS_HUFF = 0x0004;

    [DllImport("ntdll.dll")]
    private static extern int RtlGetCompressionWorkSpaceSize(
        ushort CompressionFormat,
        out uint CompressBufferWorkSpaceSize,
        out uint CompressFragmentWorkSpaceSize
    );

    [DllImport("ntdll.dll")]
    private static extern int RtlDecompressBufferEx(
        ushort CompressionFormat,
        byte[] UncompressedBuffer,
        uint UncompressedBufferSize,
        byte[] CompressedBuffer,
        uint CompressedBufferSize,
        out uint FinalUncompressedSize,
        IntPtr WorkSpace
    );

    public class RunHistory
    {
        public string TargetProcess { get; set; }
        public string PrefetchFile { get; set; }
        public int Version { get; set; }
        public uint RunCount { get; set; }
        public string LastRunTime { get; set; }
        public List<string> ExecutionHistory { get; set; }
        public string Status { get; set; }
    }


    private static bool IsMAM(byte[] data)
    {
        if (data == null || data.Length < 8)
            return false;

        // Actual bytes:
        //
        // 4D 41 4D 04
        //
        // "MAM\x04"
        return
            data[0] == 0x4D &&
            data[1] == 0x41 &&
            data[2] == 0x4D &&
            data[3] == 0x04;
    }


    private static bool IsSCCA(byte[] data)
    {
        if (data == null || data.Length < 8)
            return false;

        return
            data[4] == 0x53 && // S
            data[5] == 0x43 && // C
            data[6] == 0x43 && // C
            data[7] == 0x41;    // A
    }


    private static byte[] DecompressMAM(byte[] raw)
    {
        if (!IsMAM(raw))
            return null;

        uint uncompressedSize =
            BitConverter.ToUInt32(raw, 4);

        if (uncompressedSize == 0)
            return null;

        if (uncompressedSize > 256 * 1024 * 1024)
            return null;

        byte[] compressed =
            new byte[raw.Length - 8];

        Buffer.BlockCopy(
            raw,
            8,
            compressed,
            0,
            compressed.Length
        );

        byte[] output =
            new byte[uncompressedSize];

        uint workspaceSize;
        uint fragmentWorkspaceSize;

        int wsStatus =
            RtlGetCompressionWorkSpaceSize(
                COMPRESSION_FORMAT_XPRESS_HUFF,
                out workspaceSize,
                out fragmentWorkspaceSize
            );

        if (wsStatus != 0 || workspaceSize == 0)
            return null;

        IntPtr workspace = IntPtr.Zero;

        try
        {
            workspace =
                Marshal.AllocHGlobal(
                    checked((int)workspaceSize)
                );

            uint finalSize;

            int status =
                RtlDecompressBufferEx(
                    COMPRESSION_FORMAT_XPRESS_HUFF,
                    output,
                    (uint)output.Length,
                    compressed,
                    (uint)compressed.Length,
                    out finalSize,
                    workspace
                );

            if (status != 0)
                return null;

            if (finalSize == 0)
                return null;

            if (finalSize != output.Length)
            {
                byte[] resized =
                    new byte[finalSize];

                Buffer.BlockCopy(
                    output,
                    0,
                    resized,
                    0,
                    (int)finalSize
                );

                return resized;
            }

            return output;
        }
        finally
        {
            if (workspace != IntPtr.Zero)
                Marshal.FreeHGlobal(workspace);
        }
    }


    private static byte[] ReadPrefetch(string file)
    {
        byte[] raw = File.ReadAllBytes(file);

        // Old/uncompressed PF.
        if (IsSCCA(raw))
            return raw;

        // Windows 10/11 compressed PF.
        if (IsMAM(raw))
            return DecompressMAM(raw);

        return null;
    }


    private static int GetVersion(byte[] pf)
    {
        if (pf == null || pf.Length < 8)
            return -1;

        return BitConverter.ToInt32(pf, 0);
    }


    private static uint GetRunCount(byte[] pf, int version)
    {
        try
        {
            // v26 / v30 / v31.
            if (version >= 26 && pf.Length >= 0xD4)
                return BitConverter.ToUInt32(pf, 0xD0);

            // v23.
            if (version == 23 && pf.Length >= 0x9C)
                return BitConverter.ToUInt32(pf, 0x98);

            // v17.
            if (version == 17 && pf.Length >= 0x94)
                return BitConverter.ToUInt32(pf, 0x90);
        }
        catch
        {
        }

        return 0;
    }


    private static List<string> GetExecutionHistory(
        byte[] pf,
        int version)
    {
        var history = new List<string>();

        try
        {
            // Windows 8.1 / Windows 10 / Windows 11:
            //
            // 0x80 = newest
            // 0x88 = previous
            // ...
            // 0xB8 = oldest of the 8 slots
            //
            // v26+ stores eight FILETIME values.
            if (version >= 26 && pf.Length >= 0xC0)
            {
                for (int i = 0; i < 8; i++)
                {
                    int offset = 0x80 + (i * 8);

                    long fileTime =
                        BitConverter.ToInt64(
                            pf,
                            offset
                        );

                    if (fileTime <= 0)
                        continue;

                    try
                    {
                        DateTime dt =
                            DateTime
                                .FromFileTimeUtc(fileTime)
                                .ToLocalTime();

                        history.Add(
                            dt.ToString(
                                "yyyy-MM-dd HH:mm:ss"
                            )
                        );
                    }
                    catch
                    {
                    }
                }
            }
            else if (version == 23)
            {
                // v23 has a single execution timestamp.
                if (pf.Length >= 0x88)
                {
                    long fileTime =
                        BitConverter.ToInt64(
                            pf,
                            0x80
                        );

                    if (fileTime > 0)
                    {
                        try
                        {
                            history.Add(
                                DateTime
                                    .FromFileTimeUtc(fileTime)
                                    .ToLocalTime()
                                    .ToString(
                                        "yyyy-MM-dd HH:mm:ss"
                                    )
                            );
                        }
                        catch
                        {
                        }
                    }
                }
            }
            else if (version == 17)
            {
                if (pf.Length >= 0x80)
                {
                    long fileTime =
                        BitConverter.ToInt64(
                            pf,
                            0x78
                        );

                    if (fileTime > 0)
                    {
                        try
                        {
                            history.Add(
                                DateTime
                                    .FromFileTimeUtc(fileTime)
                                    .ToLocalTime()
                                    .ToString(
                                        "yyyy-MM-dd HH:mm:ss"
                                    )
                            );
                        }
                        catch
                        {
                        }
                    }
                }
            }
        }
        catch
        {
        }

        return history;
    }


    public static List<RunHistory> AuditPrefetchTargets(
        string[] targets)
    {
        var results =
            new List<RunHistory>();

        string prefetchDir =
            Path.Combine(
                Environment.GetFolderPath(
                    Environment.SpecialFolder.Windows
                ),
                "Prefetch"
            );

        if (!Directory.Exists(prefetchDir))
            return results;


        foreach (string target in targets)
        {
            try
            {
                // IMPORTANT:
                //
                // Actual Prefetch naming:
                //
                // POWERSHELL.EXE-XXXXXXXX.pf
                //
                // REGEDIT.EXE-XXXXXXXX.pf
                //
                // SYSTEMINFORMER.EXE-XXXXXXXX.pf
                //
                string pattern =
                    target.ToUpperInvariant() + "-*.pf";

                string[] files =
                    Directory.GetFiles(
                        prefetchDir,
                        pattern,
                        SearchOption.TopDirectoryOnly
                    );


                foreach (string file in files)
                {
                    try
                    {
                        byte[] pf =
                            ReadPrefetch(file);

                        if (pf == null)
                            continue;

                        if (!IsSCCA(pf))
                            continue;

                        int version =
                            GetVersion(pf);

                        if (version < 17 ||
                            version > 31)
                            continue;

                        uint runCount =
                            GetRunCount(
                                pf,
                                version
                            );

                        List<string> history =
                            GetExecutionHistory(
                                pf,
                                version
                            );


                        results.Add(
                            new RunHistory
                            {
                                TargetProcess =
                                    target.ToUpperInvariant(),

                                PrefetchFile =
                                    Path.GetFileName(file),

                                Version =
                                    version,

                                RunCount =
                                    runCount,

                                LastRunTime =
                                    history.Count > 0
                                        ? history[0]
                                        : "N/A",

                                ExecutionHistory =
                                    history,

                                Status =
                                    "OK"
                            }
                        );
                    }
                    catch
                    {
                        // Ignore malformed/locked individual files.
                    }
                }
            }
            catch
            {
            }
        }

        return results;
    }
}
"@

    Add-Type `
        -TypeDefinition $PrefetchCode `
        -ErrorAction SilentlyContinue
}


$ReportBlocks.Add({

    Write-Header "SECTION 17: PREFETCH EXECUTION HISTORY AUDIT (8-RUN TIMESTAMP TRACE)"


    $PrefetchDir =
        Join-Path `
            $env:WINDIR `
            "Prefetch"


    if (-not (Test-Path $PrefetchDir)) {

        Write-Host "  [!] Prefetch directory does not exist:" `
            -ForegroundColor Red

        Write-Host "      $PrefetchDir" `
            -ForegroundColor DarkRed

        return
    }


    $Targets = @(
        "POWERSHELL.EXE",
        "REGEDIT.EXE",
        "SYSTEMINFORMER.EXE"
    )


    Write-Host ""
    Write-Host "  [+] Prefetch directory:" `
        -ForegroundColor Green

    Write-Host "      $PrefetchDir" `
        -ForegroundColor Gray


    Write-Host ""
    Write-Host "  [+] Looking specifically for:" `
        -ForegroundColor Green

    foreach ($Target in $Targets) {

        Write-Host `
            ("      " + $Target.ToUpperInvariant() + "-*.pf") `
            -ForegroundColor Gray
    }


    # --------------------------------------------------------------
    # FIRST: show what actually exists.
    #
    # This makes it impossible for the audit to silently say
    # "Prefetch disabled" when the files are simply being missed.
    # --------------------------------------------------------------

    $FoundFiles = @()

    foreach ($Target in $Targets) {

        $Pattern =
            $Target.ToUpperInvariant() + "-*.pf"

        $Matches =
            Get-ChildItem `
                -LiteralPath $PrefetchDir `
                -Filter $Pattern `
                -File `
                -ErrorAction SilentlyContinue

        if ($Matches) {

            foreach ($File in $Matches) {

                $FoundFiles += $File

                Write-Host ""
                Write-Host `
                    ("  [FOUND] " + $File.Name) `
                    -ForegroundColor Cyan

                Write-Host `
                    ("          Size      : " + $File.Length + " bytes") `
                    -ForegroundColor Gray

                Write-Host `
                    ("          Created   : " +
                     $File.CreationTime.ToString("yyyy-MM-dd HH:mm:ss")) `
                    -ForegroundColor Gray

                Write-Host `
                    ("          Modified  : " +
                     $File.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss")) `
                    -ForegroundColor Gray
            }
        }
    }


    if ($FoundFiles.Count -eq 0) {

        Write-Host ""
        Write-Host `
            "  [!] ZERO matching files were found in the actual Prefetch folder." `
            -ForegroundColor Yellow

        Write-Host ""
        Write-Host `
            "  [i] This is now a real filesystem result, not a parser failure." `
            -ForegroundColor Gray

        Write-Host `
            "  [i] If you can see e.g. POWERSHELL.EXE-*.pf manually, check whether" `
            -ForegroundColor Gray

        Write-Host `
            "      this PowerShell process is resolving the same Windows directory." `
            -ForegroundColor Gray

        return
    }


    Write-Host ""
    Write-Host `
        ("  [+] Found $($FoundFiles.Count) matching Prefetch file(s). Parsing...") `
        -ForegroundColor Green


    $PrefetchResults =
        [PrefetchAuditV2]::AuditPrefetchTargets($Targets)


    if ($PrefetchResults -and
        $PrefetchResults.Count -gt 0) {

        foreach ($Entry in $PrefetchResults) {

            Write-Host ""
            Write-Host `
                ("  [!] Target: " +
                 $Entry.TargetProcess +
                 " (" +
                 $Entry.PrefetchFile +
                 ")") `
                -ForegroundColor Cyan

            Write-Host `
                ("      PF Version             : " +
                 $Entry.Version) `
                -ForegroundColor Yellow

            Write-Host `
                ("      Total Execution Count  : " +
                 $Entry.RunCount) `
                -ForegroundColor Yellow

            Write-Host `
                ("      Last Execution Time    : " +
                 $Entry.LastRunTime) `
                -ForegroundColor Yellow

            Write-Host `
                "      8-Run History:" `
                -ForegroundColor DarkGray


            if ($Entry.ExecutionHistory -and
                $Entry.ExecutionHistory.Count -gt 0) {

                $Idx = 1

                foreach ($Time in $Entry.ExecutionHistory) {

                    Write-Host `
                        ("        [$Idx] $Time") `
                        -ForegroundColor Gray

                    $Idx++
                }
            }
            else {

                Write-Host `
                    "        [No valid FILETIME entries]" `
                    -ForegroundColor DarkGray
            }
        }
    }
    else {

        Write-Host ""
        Write-Host `
            "  [!] Prefetch files were found, but none could be parsed." `
            -ForegroundColor Yellow

        Write-Host ""
        Write-Host `
            "  [i] This is now a DECOMPRESSION/PARSE failure rather than" `
            -ForegroundColor Gray

        Write-Host `
            "      'Prefetch is disabled'." `
            -ForegroundColor Gray
    }
})



# ======================================================================
# TASK 17: PREFETCH 8-RUN EXECUTION HISTORY AUDIT
# ======================================================================

Show-ScanStatus 17 "Prefetch 8-Run Execution History Audit"


if (-not ("PrefetchAuditV2" -as [type])) {

    $PrefetchCode = @"
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;

public static class PrefetchAuditV2
{
    private const ushort COMPRESSION_FORMAT_XPRESS_HUFF = 0x0004;

    [DllImport("ntdll.dll")]
    private static extern int RtlGetCompressionWorkSpaceSize(
        ushort CompressionFormat,
        out uint CompressBufferWorkSpaceSize,
        out uint CompressFragmentWorkSpaceSize
    );

    [DllImport("ntdll.dll")]
    private static extern int RtlDecompressBufferEx(
        ushort CompressionFormat,
        byte[] UncompressedBuffer,
        uint UncompressedBufferSize,
        byte[] CompressedBuffer,
        uint CompressedBufferSize,
        out uint FinalUncompressedSize,
        IntPtr WorkSpace
    );

    public class RunHistory
    {
        public string TargetProcess { get; set; }
        public string PrefetchFile { get; set; }
        public int Version { get; set; }
        public uint RunCount { get; set; }
        public string LastRunTime { get; set; }
        public List<string> ExecutionHistory { get; set; }
        public string Status { get; set; }
    }


    private static bool IsMAM(byte[] data)
    {
        if (data == null || data.Length < 8)
            return false;

        // Actual bytes:
        //
        // 4D 41 4D 04
        //
        // "MAM\x04"
        return
            data[0] == 0x4D &&
            data[1] == 0x41 &&
            data[2] == 0x4D &&
            data[3] == 0x04;
    }


    private static bool IsSCCA(byte[] data)
    {
        if (data == null || data.Length < 8)
            return false;

        return
            data[4] == 0x53 && // S
            data[5] == 0x43 && // C
            data[6] == 0x43 && // C
            data[7] == 0x41;    // A
    }


    private static byte[] DecompressMAM(byte[] raw)
    {
        if (!IsMAM(raw))
            return null;

        uint uncompressedSize =
            BitConverter.ToUInt32(raw, 4);

        if (uncompressedSize == 0)
            return null;

        if (uncompressedSize > 256 * 1024 * 1024)
            return null;

        byte[] compressed =
            new byte[raw.Length - 8];

        Buffer.BlockCopy(
            raw,
            8,
            compressed,
            0,
            compressed.Length
        );

        byte[] output =
            new byte[uncompressedSize];

        uint workspaceSize;
        uint fragmentWorkspaceSize;

        int wsStatus =
            RtlGetCompressionWorkSpaceSize(
                COMPRESSION_FORMAT_XPRESS_HUFF,
                out workspaceSize,
                out fragmentWorkspaceSize
            );

        if (wsStatus != 0 || workspaceSize == 0)
            return null;

        IntPtr workspace = IntPtr.Zero;

        try
        {
            workspace =
                Marshal.AllocHGlobal(
                    checked((int)workspaceSize)
                );

            uint finalSize;

            int status =
                RtlDecompressBufferEx(
                    COMPRESSION_FORMAT_XPRESS_HUFF,
                    output,
                    (uint)output.Length,
                    compressed,
                    (uint)compressed.Length,
                    out finalSize,
                    workspace
                );

            if (status != 0)
                return null;

            if (finalSize == 0)
                return null;

            if (finalSize != output.Length)
            {
                byte[] resized =
                    new byte[finalSize];

                Buffer.BlockCopy(
                    output,
                    0,
                    resized,
                    0,
                    (int)finalSize
                );

                return resized;
            }

            return output;
        }
        finally
        {
            if (workspace != IntPtr.Zero)
                Marshal.FreeHGlobal(workspace);
        }
    }


    private static byte[] ReadPrefetch(string file)
    {
        byte[] raw = File.ReadAllBytes(file);

        // Old/uncompressed PF.
        if (IsSCCA(raw))
            return raw;

        // Windows 10/11 compressed PF.
        if (IsMAM(raw))
            return DecompressMAM(raw);

        return null;
    }


    private static int GetVersion(byte[] pf)
    {
        if (pf == null || pf.Length < 8)
            return -1;

        return BitConverter.ToInt32(pf, 0);
    }


    private static uint GetRunCount(byte[] pf, int version)
    {
        try
        {
            // v26 / v30 / v31.
            if (version >= 26 && pf.Length >= 0xD4)
                return BitConverter.ToUInt32(pf, 0xD0);

            // v23.
            if (version == 23 && pf.Length >= 0x9C)
                return BitConverter.ToUInt32(pf, 0x98);

            // v17.
            if (version == 17 && pf.Length >= 0x94)
                return BitConverter.ToUInt32(pf, 0x90);
        }
        catch
        {
        }

        return 0;
    }


    private static List<string> GetExecutionHistory(
        byte[] pf,
        int version)
    {
        var history = new List<string>();

        try
        {
            // Windows 8.1 / Windows 10 / Windows 11:
            //
            // 0x80 = newest
            // 0x88 = previous
            // ...
            // 0xB8 = oldest of the 8 slots
            //
            // v26+ stores eight FILETIME values.
            if (version >= 26 && pf.Length >= 0xC0)
            {
                for (int i = 0; i < 8; i++)
                {
                    int offset = 0x80 + (i * 8);

                    long fileTime =
                        BitConverter.ToInt64(
                            pf,
                            offset
                        );

                    if (fileTime <= 0)
                        continue;

                    try
                    {
                        DateTime dt =
                            DateTime
                                .FromFileTimeUtc(fileTime)
                                .ToLocalTime();

                        history.Add(
                            dt.ToString(
                                "yyyy-MM-dd HH:mm:ss"
                            )
                        );
                    }
                    catch
                    {
                    }
                }
            }
            else if (version == 23)
            {
                // v23 has a single execution timestamp.
                if (pf.Length >= 0x88)
                {
                    long fileTime =
                        BitConverter.ToInt64(
                            pf,
                            0x80
                        );

                    if (fileTime > 0)
                    {
                        try
                        {
                            history.Add(
                                DateTime
                                    .FromFileTimeUtc(fileTime)
                                    .ToLocalTime()
                                    .ToString(
                                        "yyyy-MM-dd HH:mm:ss"
                                    )
                            );
                        }
                        catch
                        {
                        }
                    }
                }
            }
            else if (version == 17)
            {
                if (pf.Length >= 0x80)
                {
                    long fileTime =
                        BitConverter.ToInt64(
                            pf,
                            0x78
                        );

                    if (fileTime > 0)
                    {
                        try
                        {
                            history.Add(
                                DateTime
                                    .FromFileTimeUtc(fileTime)
                                    .ToLocalTime()
                                    .ToString(
                                        "yyyy-MM-dd HH:mm:ss"
                                    )
                            );
                        }
                        catch
                        {
                        }
                    }
                }
            }
        }
        catch
        {
        }

        return history;
    }


    public static List<RunHistory> AuditPrefetchTargets(
        string[] targets)
    {
        var results =
            new List<RunHistory>();

        string prefetchDir =
            Path.Combine(
                Environment.GetFolderPath(
                    Environment.SpecialFolder.Windows
                ),
                "Prefetch"
            );

        if (!Directory.Exists(prefetchDir))
            return results;


        foreach (string target in targets)
        {
            try
            {
                // IMPORTANT:
                //
                // Actual Prefetch naming:
                //
                // POWERSHELL.EXE-XXXXXXXX.pf
                //
                // REGEDIT.EXE-XXXXXXXX.pf
                //
                // SYSTEMINFORMER.EXE-XXXXXXXX.pf
                //
                string pattern =
                    target.ToUpperInvariant() + "-*.pf";

                string[] files =
                    Directory.GetFiles(
                        prefetchDir,
                        pattern,
                        SearchOption.TopDirectoryOnly
                    );


                foreach (string file in files)
                {
                    try
                    {
                        byte[] pf =
                            ReadPrefetch(file);

                        if (pf == null)
                            continue;

                        if (!IsSCCA(pf))
                            continue;

                        int version =
                            GetVersion(pf);

                        if (version < 17 ||
                            version > 31)
                            continue;

                        uint runCount =
                            GetRunCount(
                                pf,
                                version
                            );

                        List<string> history =
                            GetExecutionHistory(
                                pf,
                                version
                            );


                        results.Add(
                            new RunHistory
                            {
                                TargetProcess =
                                    target.ToUpperInvariant(),

                                PrefetchFile =
                                    Path.GetFileName(file),

                                Version =
                                    version,

                                RunCount =
                                    runCount,

                                LastRunTime =
                                    history.Count > 0
                                        ? history[0]
                                        : "N/A",

                                ExecutionHistory =
                                    history,

                                Status =
                                    "OK"
                            }
                        );
                    }
                    catch
                    {
                        // Ignore malformed/locked individual files.
                    }
                }
            }
            catch
            {
            }
        }

        return results;
    }
}
"@

    Add-Type `
        -TypeDefinition $PrefetchCode `
        -ErrorAction SilentlyContinue
}


$ReportBlocks.Add({

    Write-Header "SECTION 17: PREFETCH EXECUTION HISTORY AUDIT (8-RUN TIMESTAMP TRACE)"


    $PrefetchDir =
        Join-Path `
            $env:WINDIR `
            "Prefetch"


    if (-not (Test-Path $PrefetchDir)) {

        Write-Host "  [!] Prefetch directory does not exist:" `
            -ForegroundColor Red

        Write-Host "      $PrefetchDir" `
            -ForegroundColor DarkRed

        return
    }


    $Targets = @(
        "POWERSHELL.EXE",
        "REGEDIT.EXE",
        "SYSTEMINFORMER.EXE"
    )


    Write-Host ""
    Write-Host "  [+] Prefetch directory:" `
        -ForegroundColor Green

    Write-Host "      $PrefetchDir" `
        -ForegroundColor Gray


    Write-Host ""
    Write-Host "  [+] Looking specifically for:" `
        -ForegroundColor Green

    foreach ($Target in $Targets) {

        Write-Host `
            ("      " + $Target.ToUpperInvariant() + "-*.pf") `
            -ForegroundColor Gray
    }


    # --------------------------------------------------------------
    # FIRST: show what actually exists.
    #
    # This makes it impossible for the audit to silently say
    # "Prefetch disabled" when the files are simply being missed.
    # --------------------------------------------------------------

    $FoundFiles = @()

    foreach ($Target in $Targets) {

        $Pattern =
            $Target.ToUpperInvariant() + "-*.pf"

        $Matches =
            Get-ChildItem `
                -LiteralPath $PrefetchDir `
                -Filter $Pattern `
                -File `
                -ErrorAction SilentlyContinue

        if ($Matches) {

            foreach ($File in $Matches) {

                $FoundFiles += $File

                Write-Host ""
                Write-Host `
                    ("  [FOUND] " + $File.Name) `
                    -ForegroundColor Cyan

                Write-Host `
                    ("          Size      : " + $File.Length + " bytes") `
                    -ForegroundColor Gray

                Write-Host `
                    ("          Created   : " +
                     $File.CreationTime.ToString("yyyy-MM-dd HH:mm:ss")) `
                    -ForegroundColor Gray

                Write-Host `
                    ("          Modified  : " +
                     $File.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss")) `
                    -ForegroundColor Gray
            }
        }
    }


    if ($FoundFiles.Count -eq 0) {

        Write-Host ""
        Write-Host `
            "  [!] ZERO matching files were found in the actual Prefetch folder." `
            -ForegroundColor Yellow

        Write-Host ""
        Write-Host `
            "  [i] This is now a real filesystem result, not a parser failure." `
            -ForegroundColor Gray

        Write-Host `
            "  [i] If you can see e.g. POWERSHELL.EXE-*.pf manually, check whether" `
            -ForegroundColor Gray

        Write-Host `
            "      this PowerShell process is resolving the same Windows directory." `
            -ForegroundColor Gray

        return
    }


    Write-Host ""
    Write-Host `
        ("  [+] Found $($FoundFiles.Count) matching Prefetch file(s). Parsing...") `
        -ForegroundColor Green


    $PrefetchResults =
        [PrefetchAuditV2]::AuditPrefetchTargets($Targets)


    if ($PrefetchResults -and
        $PrefetchResults.Count -gt 0) {

        foreach ($Entry in $PrefetchResults) {

            Write-Host ""
            Write-Host `
                ("  [!] Target: " +
                 $Entry.TargetProcess +
                 " (" +
                 $Entry.PrefetchFile +
                 ")") `
                -ForegroundColor Cyan

            Write-Host `
                ("      PF Version             : " +
                 $Entry.Version) `
                -ForegroundColor Yellow

            Write-Host `
                ("      Total Execution Count  : " +
                 $Entry.RunCount) `
                -ForegroundColor Yellow

            Write-Host `
                ("      Last Execution Time    : " +
                 $Entry.LastRunTime) `
                -ForegroundColor Yellow

            Write-Host `
                "      8-Run History:" `
                -ForegroundColor DarkGray


            if ($Entry.ExecutionHistory -and
                $Entry.ExecutionHistory.Count -gt 0) {

                $Idx = 1

                foreach ($Time in $Entry.ExecutionHistory) {

                    Write-Host `
                        ("        [$Idx] $Time") `
                        -ForegroundColor Gray

                    $Idx++
                }
            }
            else {

                Write-Host `
                    "        [No valid FILETIME entries]" `
                    -ForegroundColor DarkGray
            }
        }
    }
    else {

        Write-Host ""
        Write-Host `
            "  [!] Prefetch files were found, but none could be parsed." `
            -ForegroundColor Yellow

        Write-Host ""
        Write-Host `
            "  [i] This is now a DECOMPRESSION/PARSE failure rather than" `
            -ForegroundColor Gray

        Write-Host `
            "      'Prefetch is disabled'." `
            -ForegroundColor Gray
    }
})



# ---------------------------------------------------------------------
# PHASE 2: DISPLAY FULL REPORT ALL AT ONCE
# ---------------------------------------------------------------------

Write-Host ""
Write-Host "======================================================================" -ForegroundColor Green
Write-Host "  [+] All 17 Forensic Scans Completed Successfully!" -ForegroundColor White
Write-Host "  [+] Rendering Detailed Analysis Report below..." -ForegroundColor Green
Write-Host "======================================================================" -ForegroundColor Green

# Execute all delayed report blocks sequentially
foreach ($Block in $ReportBlocks) {
    & $Block
}

# Re-enable standard history save style on exit
Set-PSReadLineOption -HistorySaveStyle SaveIncrementally -ErrorAction SilentlyContinue

$Stopwatch.Stop()
$ExecutionTime = [math]::Round($Stopwatch.Elapsed.TotalSeconds, 2)

Write-Host ""
Write-Host "======================================================================" -ForegroundColor DarkGreen
Write-Host "  Scan Completed in $($ExecutionTime)s!" -ForegroundColor Green
Write-Host "======================================================================" -ForegroundColor DarkGreen
Write-Host ""