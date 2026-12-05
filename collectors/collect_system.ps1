[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$OutputPath
)

$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"

# Provider-level collection evidence distinguishes an empty result from a failed query.
$collectionStatus = @()

function Add-CollectionStatus {
    param(
        [string]$Provider,
        [string]$Source,
        [string]$Status,
        [int]$RecordCount = 0,
        [string]$ErrorMessage = $null
    )
    $script:collectionStatus += [pscustomobject]@{
        Provider = $Provider
        Source = $Source
        Status = $Status
        RecordCount = $RecordCount
        Error = $ErrorMessage
    }
}

function Get-SafeCim {
    param([string]$ClassName, [string]$Namespace = "root/cimv2")
    try {
        $records = @(Get-CimInstance -ClassName $ClassName -Namespace $Namespace -ErrorAction Stop)
        $status = if ($records.Count -gt 0) { "SUCCESS" } else { "SUCCESS_EMPTY" }
        Add-CollectionStatus -Provider "CIM" -Source "$Namespace/$ClassName" -Status $status -RecordCount $records.Count
        return $records
    }
    catch {
        Add-CollectionStatus -Provider "CIM" -Source "$Namespace/$ClassName" -Status "FAILED" -ErrorMessage $_.Exception.Message
        return @()
    }
}

$started = Get-Date
$computerRecords = Get-SafeCim "Win32_ComputerSystem"
$osRecords = Get-SafeCim "Win32_OperatingSystem"
$computer = $computerRecords | Select-Object -First 1
$os = $osRecords | Select-Object -First 1
$cpu = Get-SafeCim "Win32_Processor"
$gpu = Get-SafeCim "Win32_VideoController"
$baseboard = Get-SafeCim "Win32_BaseBoard"
$bios = Get-SafeCim "Win32_BIOS"
$memory = Get-SafeCim "Win32_PhysicalMemory"
$disks = Get-SafeCim "Win32_DiskDrive"
$logical = Get-SafeCim "Win32_LogicalDisk"
$partitions = Get-SafeCim "Win32_DiskPartition"
$batteries = Get-SafeCim "Win32_Battery"
$batteryStatic = Get-SafeCim "BatteryStaticData" "root/wmi"
$batteryFull = Get-SafeCim "BatteryFullChargedCapacity" "root/wmi"
$batteryCapacityMetrics = @()
foreach ($static in $batteryStatic) {
    $full = $batteryFull | Where-Object { $_.InstanceName -eq $static.InstanceName } | Select-Object -First 1
    $design = 0; $fullCharge = 0
    try { $design = [int64]$static.DesignedCapacity } catch {}
    try { if ($full) { $fullCharge = [int64]$full.FullChargedCapacity } } catch {}
    if ($design -gt 0 -and $fullCharge -gt 0) { $batteryCapacityMetrics += [pscustomobject]@{ InstanceName=$static.InstanceName; DesignedCapacity=$design; FullChargeCapacity=$fullCharge } }
}
$pnps = Get-SafeCim "Win32_PnPEntity"
$signedDrivers = Get-SafeCim "Win32_PnPSignedDriver"
$services = Get-SafeCim "Win32_Service"
$processes = Get-SafeCim "Win32_Process"
$hotfixes = Get-SafeCim "Win32_QuickFixEngineering"

# Point-in-time memory telemetry from the Windows OS provider (values are KB).
$memoryUsage = $null
if ($os) {
    try {
        $totalKb = [double]$os.TotalVisibleMemorySize
        $freeKb = [double]$os.FreePhysicalMemory
        if ($totalKb -gt 0 -and $freeKb -ge 0 -and $freeKb -le $totalKb) {
            $usedKb = $totalKb - $freeKb
            $memoryUsage = [pscustomobject]@{
                TotalVisibleMemoryKB = [int64]$totalKb
                AvailablePhysicalMemoryKB = [int64]$freeKb
                UsedPhysicalMemoryKB = [int64]$usedKb
                UsedPercent = [math]::Round(($usedKb / $totalKb) * 100, 1)
                SampledAt = (Get-Date).ToString("o")
            }
        }
    } catch {}
}

# Keep only selected boot/shutdown event metadata; do not collect event message text.
$bootReliability = @()
try {
    $bootEvents = @(Get-WinEvent -FilterHashtable @{LogName="System"; Id=@(41,6008,1074); StartTime=(Get-Date).AddDays(-30)} -MaxEvents 200 -ErrorAction Stop)
    $bootReliability = @($bootEvents | Select-Object @{n="TimeCreated";e={$_.TimeCreated.ToString("o")}}, Id, ProviderName, LevelDisplayName)
} catch {
    $bootReliability = @([pscustomobject]@{CollectionError=$_.Exception.Message})
}


# Installed applications: read-only registry inventory. Do not collect uninstall commands.
$installedApps = @()
$uninstallRoots = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"
)
foreach ($root in $uninstallRoots) {
    try {
        $installedApps += Get-ItemProperty -Path $root -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName } |
            Select-Object @{n="Name";e={$_.DisplayName}},
                          @{n="Version";e={$_.DisplayVersion}},
                          @{n="Publisher";e={$_.Publisher}},
                          @{n="InstallDate";e={$_.InstallDate}}
    } catch {}
}

# Startup inventory: retain executable path only; never persist command-line arguments.
function Get-StartupExecutablePath {
    param([string]$Command)
    if ([string]::IsNullOrWhiteSpace($Command)) { return $null }
    $expanded = [Environment]::ExpandEnvironmentVariables($Command.Trim())
    if ($expanded -match '^"([^"\r\n]+\.exe)"') { return $matches[1] }
    if ($expanded -match '^(.+?\.exe)(?:\s|$)') { return $matches[1].Trim().Trim('"') }
    return $null
}
function New-StartupRecord {
    param([string]$Source, [string]$Name, [string]$Command)
    $exe = Get-StartupExecutablePath $Command
    $status = if (-not $exe) { "Path not resolved" } elseif (Test-Path -LiteralPath $exe -PathType Leaf) { "Present" } else { "Missing" }
    [pscustomobject]@{ Source=$Source; Name=$Name; CommandPath=$Command; ExecutablePath=$exe; PathStatus=$status }
}
$startupItems = @()
$runKeys = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
)
foreach ($key in $runKeys) {
    try {
        $props = Get-ItemProperty -Path $key -ErrorAction Stop
        foreach ($prop in $props.PSObject.Properties) {
            if ($prop.Name -notmatch "^PS") {
                $startupItems += New-StartupRecord -Source $key -Name $prop.Name -Command ([string]$prop.Value)
            }
        }
    } catch {}
}
$startupFolders = @(
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
)
foreach ($folder in $startupFolders) {
    try {
        Get-ChildItem -LiteralPath $folder -File -ErrorAction SilentlyContinue |
            ForEach-Object {
                $startupItems += [pscustomobject]@{Source=$folder;Name=$_.Name;CommandPath=$_.FullName;ExecutablePath=$_.FullName;PathStatus="Present"}
            }
    } catch {}
}

$defender = $null
try {
    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        $d = Get-MpComputerStatus
        $defender = [pscustomobject]@{
            AntivirusEnabled=$d.AntivirusEnabled
            RealTimeProtectionEnabled=$d.RealTimeProtectionEnabled
            BehaviorMonitorEnabled=$d.BehaviorMonitorEnabled
            IoavProtectionEnabled=$d.IoavProtectionEnabled
            AntivirusSignatureAge=$d.AntivirusSignatureAge
            AntivirusSignatureLastUpdated=$d.AntivirusSignatureLastUpdated
            AMServiceEnabled=$d.AMServiceEnabled
        }
    }
} catch {}

$firewall = @()
try {
    if (Get-Command Get-NetFirewallProfile -ErrorAction SilentlyContinue) {
        $firewall = @(Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction)
    }
} catch {}

$tpm = $null
try {
    if (Get-Command Get-Tpm -ErrorAction SilentlyContinue) {
        $t = Get-Tpm
        $tpm = [pscustomobject]@{
            TpmPresent=$t.TpmPresent
            TpmReady=$t.TpmReady
            TpmEnabled=$t.TpmEnabled
            TpmActivated=$t.TpmActivated
            ManufacturerIdTxt=$t.ManufacturerIdTxt
        }
    }
} catch {}

$secureBoot = $null
try { $secureBoot = Confirm-SecureBootUEFI -ErrorAction Stop } catch {}

$bitlocker = @()
try {
    if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
        $bitlocker = @(Get-BitLockerVolume | Select-Object MountPoint, VolumeType, VolumeStatus, ProtectionStatus, EncryptionMethod, EncryptionPercentage)
    }
} catch {}

$network = @()
try {
    $network = @(Get-NetIPConfiguration -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{
            InterfaceAlias=$_.InterfaceAlias
            InterfaceDescription=$_.InterfaceDescription
            NetProfileName=$_.NetProfile.Name
            IPv4Address=@($_.IPv4Address | ForEach-Object {$_.IPv4Address})
            IPv4DefaultGateway=@($_.IPv4DefaultGateway | ForEach-Object {$_.NextHop})
            DNSServer=@($_.DNSServer | ForEach-Object {$_.ServerAddresses})
        }
    })
} catch {}

$netAdapters = @()
try {
    $netAdapters = @(Get-NetAdapter -ErrorAction Stop | Select-Object Name, InterfaceDescription, Status, LinkSpeed, MediaType, PhysicalMediaType, DriverInformation)
} catch {}

$bluetooth = @($pnps | Where-Object {
    $_.PNPClass -eq "Bluetooth" -or $_.Name -match "Bluetooth"
} | Select-Object Name, Manufacturer, Status, ConfigManagerErrorCode, PNPDeviceID)

$storageReliability = @()
try {
    $storageReliability = @(Get-CimInstance -Namespace "root/Microsoft/Windows/Storage" -ClassName MSFT_StorageReliabilityCounter -ErrorAction Stop |
        Select-Object Temperature, Wear, PowerOnHours, ReadErrorsTotal, ReadErrorsUncorrected, WriteErrorsTotal, WriteErrorsUncorrected)
} catch {}

$eventSummary = @()
$eventDetails = @()
foreach ($logName in @("System", "Application")) {
    try {
        $events = @(Get-WinEvent -FilterHashtable @{LogName=$logName; StartTime=(Get-Date).AddDays(-7); Level=@(1,2,3)} -MaxEvents 250 -ErrorAction Stop)
        $eventSummary += [pscustomobject]@{
            Log=$logName
            LookbackDays=7
            ReturnedCount=$events.Count
            SampleCapped=($events.Count -ge 250)
            CriticalCount=@($events | Where-Object {$_.Level -eq 1}).Count
            ErrorCount=@($events | Where-Object {$_.Level -eq 2}).Count
            WarningCount=@($events | Where-Object {$_.Level -eq 3}).Count
        }
        $eventDetails += @($events | Select-Object @{n="Log";e={$logName}}, TimeCreated, Id, ProviderName, LevelDisplayName, Message)
    } catch {
        $eventSummary += [pscustomobject]@{Log=$logName;LookbackDays=7;ReturnedCount=$null;Error=$_.Exception.Message}
    }
}

$osBuild = $null
$uptimeSeconds = $null
if ($os) {
    $osBuild = "$($os.Version) (Build $($os.BuildNumber))"
    try { $uptimeSeconds = [math]::Max(0, [math]::Floor(($started - [datetime]$os.LastBootUpTime).TotalSeconds)) } catch {}
}

$data = [ordered]@{
    schema_version = "1.4.0"
    audit = [ordered]@{
        started_at = $started.ToString("o")
        completed_at = (Get-Date).ToString("o")
        collector = "PC Deep Audit PowerShell Collector"
        collector_version = "1.5.0"
        powershell_version = $PSVersionTable.PSVersion.ToString()
        is_admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        read_only_policy = $true
        lookback_days_for_events = 7
    }
    system = [ordered]@{
        manufacturer = $computer.Manufacturer
        model = $computer.Model
        system_type = $computer.SystemType
        total_physical_memory_bytes = $computer.TotalPhysicalMemory
        domain_or_workgroup = $computer.Domain
        os_caption = $os.Caption
        os_version = $os.Version
        os_build = $os.BuildNumber
        os_architecture = $os.OSArchitecture
        install_date = $os.InstallDate
        last_boot_time = $os.LastBootUpTime
        uptime_seconds = $uptimeSeconds
        windows_directory = $os.WindowsDirectory
    }
    cpu = @($cpu | Select-Object Name, Manufacturer, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed, CurrentClockSpeed, LoadPercentage, AddressWidth, DataWidth, SocketDesignation)
    gpu = @($gpu | Select-Object Name, AdapterRAM, DriverVersion, DriverDate, VideoProcessor, CurrentHorizontalResolution, CurrentVerticalResolution, CurrentRefreshRate, Status)
    motherboard = @($baseboard | Select-Object Manufacturer, Product, Version)
    bios = @($bios | Select-Object Manufacturer, SMBIOSBIOSVersion, ReleaseDate, SMBIOSMajorVersion, SMBIOSMinorVersion)
    memory_modules = @($memory | Select-Object Manufacturer, Capacity, Speed, ConfiguredClockSpeed, FormFactor, DeviceLocator, BankLabel, DataWidth, TotalWidth)
    memory_usage = $memoryUsage
    boot_reliability_events = $bootReliability
    disks = @($disks | Select-Object Model, Manufacturer, InterfaceType, MediaType, Size, FirmwareRevision, Status, Partitions)
    logical_disks = @($logical | Select-Object DeviceID, VolumeName, FileSystem, Size, FreeSpace, DriveType, Status)
    partitions = @($partitions | Select-Object Name, Type, Size, BootPartition, PrimaryPartition, StartingOffset)
    storage_reliability_counters = $storageReliability
    battery_capacity_metrics = $batteryCapacityMetrics
    batteries = @($batteries | ForEach-Object {
        $runtime = $_.EstimatedRunTime
        # Win32_Battery uses 71582788 to mean that runtime is unknown.
        if ($runtime -eq 71582788 -or $runtime -lt 0) { $runtime = $null }
        [pscustomobject]@{
            Name=$_.Name; DeviceID=$_.DeviceID; Status=$_.Status; BatteryStatus=$_.BatteryStatus
            EstimatedChargeRemaining=$_.EstimatedChargeRemaining; EstimatedRunTime=$runtime; DesignVoltage=$_.DesignVoltage
        }
    })
    pnp_devices_with_problems = @($pnps | Where-Object {$_.ConfigManagerErrorCode -ne 0 -or $_.Status -ne "OK"} |
        Select-Object Name, Manufacturer, PNPClass, Status, ConfigManagerErrorCode, PNPDeviceID)
    signed_drivers = @($signedDrivers | Select-Object DeviceName, Manufacturer, DriverVersion, DriverDate, InfName, IsSigned, Signer)
    services_summary = [pscustomobject]@{
        Total=$services.Count
        Running=@($services | Where-Object {$_.State -eq "Running"}).Count
        Automatic=@($services | Where-Object {$_.StartMode -eq "Auto"}).Count
        Disabled=@($services | Where-Object {$_.StartMode -eq "Disabled"}).Count
    }
    processes_summary = [pscustomobject]@{
        Count=$processes.Count
        TopByWorkingSet=@($processes | Sort-Object WorkingSetSize -Descending | Select-Object -First 20 Name, ProcessId, WorkingSetSize)
    }
    installed_applications = @($installedApps | Sort-Object Name -Unique)
    startup_items = $startupItems
    windows_updates = @($hotfixes | Sort-Object InstalledOn -Descending | Select-Object -First 40 HotFixID, Description, InstalledBy, InstalledOn)
    security = [ordered]@{
        defender = $defender
        firewall_profiles = $firewall
        tpm = $tpm
        secure_boot = $secureBoot
        bitlocker_volumes = $bitlocker
    }
    network = [ordered]@{
        adapters = $netAdapters
        configurations = $network
        bluetooth_devices = $bluetooth
    }
    event_log_summary = $eventSummary
    event_log_details = $eventDetails
    collection_status = $collectionStatus
    collection_notes = @(
        "Memory usage is a point-in-time Windows OS provider snapshot, not a sustained pressure measurement.",
        "Boot reliability events are selected System log IDs 41, 6008 and 1074 from the last 30 days; they are evidence clues, not a complete boot history.",
        "No repair or configuration-changing command was run.",
        "No stress test or benchmark was run.",
        "CPU/GPU temperature may not be exposed by standard Windows providers.",
        "Driver freshness is not inferred from version number alone.",
        "Win32_Product was intentionally not queried because its provider may trigger MSI consistency checks."
    )
}

$json = $data | ConvertTo-Json -Depth 8
$parent = Split-Path -Parent $OutputPath
if (-not (Test-Path $parent)) { New-Item -ItemType Directory -Path $parent | Out-Null }
Set-Content -LiteralPath $OutputPath -Value $json -Encoding UTF8
Write-Host "Collected diagnostic data." -ForegroundColor Green
