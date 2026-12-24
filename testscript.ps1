# Scan-MinecraftMods.ps1
# Read-only: lists mods per client, per instance (version/loader).
# Usage: powershell -ExecutionPolicy Bypass -File .\Scan-MinecraftMods.ps1 [-OutCsv .\mods.csv]
# Run as Administrator to read other users' profiles.

param([string]$OutCsv)

Add-Type -AssemblyName System.IO.Compression.FileSystem

$skip  = 'Public', 'Default', 'Default User', 'All Users'
$users = Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue |
         Where-Object { $skip -notcontains $_.Name }

# Known launcher layouts (relative to each user profile).
# Multi = each subfolder is an instance; otherwise the folder itself is one instance.
$clients = @(
    @{ Name = 'Vanilla / TLauncher'; Rel = @('AppData\Roaming\.minecraft');                                                       Multi = $false },
    @{ Name = 'Prism / MultiMC';     Rel = @('AppData\Roaming\PrismLauncher\instances', 'AppData\Roaming\MultiMC\instances');   Multi = $true  },
    @{ Name = 'CurseForge';          Rel = @('curseforge\minecraft\Instances', 'Documents\curseforge\minecraft\Instances');     Multi = $true  },
    @{ Name = 'Modrinth App';        Rel = @('AppData\Roaming\ModrinthApp\profiles');                                           Multi = $true  },
    @{ Name = 'ATLauncher';          Rel = @('AppData\Roaming\ATLauncher\instances');                                           Multi = $true  },
    @{ Name = 'GDLauncher';          Rel = @('AppData\Roaming\gdlauncher_next\instances', 'AppData\Roaming\GDLauncher\instances'); Multi = $true }
)

function Get-InstanceInfo([string]$dir) {
    $mc = '?'; $loader = '?'
    $mmc  = Join-Path $dir 'mmc-pack.json'
    $cfi  = Join-Path $dir 'minecraftinstance.json'
    $prof = Join-Path $dir 'profile.json'
    try {
        if (Test-Path -LiteralPath $mmc) {                       # Prism / MultiMC
            $j = Get-Content -LiteralPath $mmc -Raw | ConvertFrom-Json
            foreach ($c in $j.components) {
                if ($c.uid -eq 'net.minecraft') { $mc = $c.version }
                elseif ($c.uid -match 'fabric|quilt|forge|neoforged') { $loader = "$($c.uid) $($c.version)" }
            }
        }
        elseif (Test-Path -LiteralPath $cfi) {                   # CurseForge
            $j = Get-Content -LiteralPath $cfi -Raw | ConvertFrom-Json
            if ($j.baseModLoader) { $loader = $j.baseModLoader.name; $mc = $j.baseModLoader.minecraftVersion }
        }
        elseif (Test-Path -LiteralPath $prof) {                  # Modrinth App
            $j = Get-Content -LiteralPath $prof -Raw | ConvertFrom-Json
            if ($j.metadata) { $mc = $j.metadata.game_version; $loader = $j.metadata.loader }
        }
    } catch {}
    if ($mc -eq '?' -and (Test-Path -LiteralPath (Join-Path $dir 'versions'))) {   # vanilla: shared mods folder
        $vers = (Get-ChildItem -LiteralPath (Join-Path $dir 'versions') -Directory -ErrorAction SilentlyContinue).Name
        $mc = 'shared (installed: ' + ($vers -join ', ') + ')'
    }
    [pscustomobject]@{ MC = $mc; Loader = $loader }
}

function Get-ModMeta([string]$jar) {
    $id = [IO.Path]::GetFileNameWithoutExtension($jar); $ver = '?'
    $zip = $null
    try {
        $zip = [IO.Compression.ZipFile]::OpenRead($jar)
        $read = {
            param($name)
            $e = $zip.GetEntry($name)
            if (-not $e) { return $null }
            $sr = New-Object IO.StreamReader($e.Open())
            try { $sr.ReadToEnd() } finally { $sr.Dispose() }
        }
        if ($t = & $read 'fabric.mod.json') {
            $j = $t | ConvertFrom-Json
            if ($j.id) { $id = $j.id; $ver = $j.version }
        }
        elseif ($t = & $read 'quilt.mod.json') {
            $j = $t | ConvertFrom-Json
            if ($j.quilt_loader.id) { $id = $j.quilt_loader.id; $ver = $j.quilt_loader.version }
        }
        else {
            $t = & $read 'META-INF/neoforge.mods.toml'
            if (-not $t) { $t = & $read 'META-INF/mods.toml' }
            if ($t) {
                if ($t -match 'modId\s*=\s*"([^"]+)"') { $id = $matches[1] }
                if ($t -match '(?m)^\s*version\s*=\s*"([^"]+)"') { $ver = $matches[1] }
            }
            elseif ($t = & $read 'mcmod.info') {
                $m = @(($t | ConvertFrom-Json))[0]
                if ($m.modid) { $id = $m.modid; $ver = $m.version }
            }
        }
    } catch {}
    finally { if ($zip) { $zip.Dispose() } }
    [pscustomobject]@{ ModId = $id; ModVersion = $ver }
}

# ---- find instances ----
$instances = @()
foreach ($u in $users) {
    foreach ($c in $clients) {
        foreach ($rel in $c.Rel) {
            $root = Join-Path $u.FullName $rel
            if (-not (Test-Path -LiteralPath $root)) { continue }
            $dirs = if ($c.Multi) {
                Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue
            } else {
                Get-Item -LiteralPath $root
            }
            foreach ($d in $dirs) {
                $modsDir = @('mods', 'minecraft\mods', '.minecraft\mods') |
                           ForEach-Object { Join-Path $d.FullName $_ } |
                           Where-Object { Test-Path -LiteralPath $_ } |
                           Select-Object -First 1
                $instances += [pscustomobject]@{
                    User = $u.Name; Client = $c.Name; Name = $d.Name; Dir = $d.FullName; ModsDir = $modsDir
                }
            }
        }
    }
}

if ($instances.Count -eq 0) {
    Write-Host 'No launcher folders found.' -ForegroundColor Yellow
    return
}

# ---- list mods per client, per instance ----
$rows = New-Object System.Collections.Generic.List[object]
foreach ($i in ($instances | Sort-Object Client, Name)) {
    $info = Get-InstanceInfo $i.Dir
    $jars = @()
    if ($i.ModsDir) { $jars = @(Get-ChildItem -LiteralPath $i.ModsDir -Filter '*.jar' -File -ErrorAction SilentlyContinue) }

    Write-Host ''
    Write-Host ("[{0}] {1}  |  MC: {2}  |  Loader: {3}  |  User: {4}" -f $i.Client, $i.Name, $info.MC, $info.Loader, $i.User) -ForegroundColor Cyan
    Write-Host ("    {0}" -f $i.Dir) -ForegroundColor DarkGray

    if (-not $i.ModsDir) { Write-Host '    no mods folder' -ForegroundColor DarkGray; continue }

    $mods = @(foreach ($j in $jars) {
        $m = Get-ModMeta $j.FullName
        [pscustomobject]@{
            Client = $i.Client; User = $i.User; Instance = $i.Name
            MinecraftVersion = $info.MC; Loader = $info.Loader
            ModId = $m.ModId; ModVersion = $m.ModVersion; File = $j.Name
        }
    })

    Write-Host ("    {0} mod(s)" -f $mods.Count) -ForegroundColor Green
    if ($mods.Count) {
        $mods | Sort-Object ModId | Format-Table ModId, ModVersion, File -AutoSize | Out-Host
        $rows.AddRange([object[]]$mods)
    }
}

if ($OutCsv) {
    $rows | Export-Csv -LiteralPath $OutCsv -NoTypeInformation -Encoding UTF8
    Write-Host "`nCSV written: $OutCsv" -ForegroundColor Green
}
