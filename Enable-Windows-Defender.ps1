param(
    [switch]$Phase1,    # Phase 1: Enable basic functions
    [switch]$Phase2,    # Phase 2: Enable services and registry
    [switch]$Phase3,    # Phase 3: Enable advanced settings
    [switch]$All        # Execute all phases at once
)

# ==============================================================================
# Windows Defender Enable Script v2.0
# Undo all modifications made by Disable-Windows-Defender.ps1
# Supports Windows 11 24H2/25H2 with TrustedInstaller method
# ==============================================================================

# Define status symbols - using text symbols to avoid encoding issues
$script:StatusSymbols = @{
    Success = "[OK]"     # Success
    Warning = "[!]"      # Warning  
    Error = "[X]"        # Error
    Info = "[i]"         # Info
    Rocket = "[>>]"      # Execution
}

# Set console encoding to UTF-8 for consistent display
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    [Console]::InputEncoding = [System.Text.Encoding]::UTF8
    $OutputEncoding = [System.Text.Encoding]::UTF8
} catch {
    # Encoding setting failed, continue with default
}

# Global variable for Windows 11 25H2 detection
$script:Windows11_25H2 = $false

# Detect Windows 11 25H2 or newer
function Test-Windows11-25H2 {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $build = [int]$os.BuildNumber
    if ($build -ge 26100) {
        $script:Windows11_25H2 = $true
        return $true
    }
    elseif ($build -ge 26000) {
        $script:Windows11_25H2 = $true
        return $true
    }
    return $false
}

# Run command with TrustedInstaller privileges (for Win11 25H2)
function Invoke-TrustedInstaller {
    param([string]$Command)
    
    try {
        Stop-Service -Name TrustedInstaller -Force -ErrorAction SilentlyContinue
        
        # Get original bin path
        $service = Get-WmiObject -Class Win32_Service -Filter "Name='TrustedInstaller'"
        
        # Convert command to base64 to avoid errors with spaces
        $bytes = [System.Text.Encoding]::Unicode.GetBytes($Command)
        $base64Command = [Convert]::ToBase64String($bytes)
        
        # Change bin to command
        sc.exe config TrustedInstaller binPath= "cmd.exe /c powershell.exe -encodedcommand $base64Command" 2>$null | Out-Null
        
        # Run the command
        sc.exe start TrustedInstaller 2>$null | Out-Null
        Start-Sleep -Milliseconds 500
        
        # Set bin back to default
        sc.exe config TrustedInstaller binpath= "`"$($service.PathName)`"" 2>$null | Out-Null
        Stop-Service -Name TrustedInstaller -Force -ErrorAction SilentlyContinue
        
        return $true
    }
    catch {
        Write-Host "    $($script:StatusSymbols.Error) TrustedInstaller execution failed: $($_.Exception.Message)" -ForegroundColor Red
        return $false
    }
}

# ==============================================================================
# Initialization and Helper Functions
# ==============================================================================

# Check administrator privileges
if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "$($script:StatusSymbols.Error) This script requires administrator privileges to run" -ForegroundColor Red
    exit 1
}

# Global variables
$script:Results = [ordered]@{}
$script:StartTime = Get-Date
$script:PsExecPath = $null

# Initialize script
function Initialize-Script {
    Write-Host "============================================" -ForegroundColor Cyan
    Write-Host "   Windows Defender Enable Script v2.0" -ForegroundColor Cyan
    Write-Host "============================================" -ForegroundColor Cyan
    Write-Host ""
    
    # Check Windows version
    Test-Windows11-25H2 | Out-Null
    
    # Check PsExec
    $psExecInScript = Join-Path $PSScriptRoot "PsExec.exe"
    if (Test-Path $psExecInScript) {
        $script:PsExecPath = $psExecInScript
    } else {
        $psExecInPath = Get-Command PsExec -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
        if ($null -ne $psExecInPath) {
            $script:PsExecPath = $psExecInPath
        } else {
            Write-Host "$($script:StatusSymbols.Warning) PsExec not found" -ForegroundColor Yellow
        }
    }
    
    # Check Tamper Protection status
    Test-TamperProtectionStatus
}

# Check if Tamper Protection is disabled (required before enabling Defender)
function Test-TamperProtectionStatus {
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Features'
    $tamperValue = $null
    
    try {
        $tamperValue = (Get-ItemProperty -Path $key -Name 'TamperProtection' -ErrorAction SilentlyContinue).TamperProtection
    } catch {
        return
    }
    
    if ($tamperValue -eq 5) {
        Write-Host "$($script:StatusSymbols.Warning) 防篡改保护已开启! 部分操作可能失败" -ForegroundColor Red
        Write-Host "  关闭方法: 安全中心 -> 病毒和威胁防护 -> 管理设置 -> 关闭篡改保护" -ForegroundColor Yellow
        Write-Host ""
        $response = Read-Host "是否继续? (Y/N)"
        if ($response -notmatch '^[Yy]') { exit 0 }
        Write-Host ""
    }
}

# Record results
function Add-Result {
    param($Name, $Success, $Details = "")
    $script:Results[$Name] = @{
        Success = $Success
        Details = $Details
        Timestamp = Get-Date
    }
}

# ==============================================================================
# Phase 1: Enable Basic Functions
# ==============================================================================

function Invoke-RestorePhase1 {
    Write-Host "$($script:StatusSymbols.Rocket) Phase 1: Basic Functions" -ForegroundColor Cyan
    
    $realtimeResult = Enable-RealtimeProtection
    Add-Result "RealtimeProtection" $realtimeResult
    
    $smartAppResult = Clear-SmartAppControlSettings
    Add-Result "SmartAppControl" $smartAppResult
    
    $tamperResult = Enable-TamperProtection
    Add-Result "TamperProtection" $tamperResult
    
    Show-PhaseResults @("RealtimeProtection", "SmartAppControl", "TamperProtection")
}

function Enable-RealtimeProtection {
    try {
        # For Windows 11 25H2, use TrustedInstaller to remove disable entries
        if ($script:Windows11_25H2) {
            try {
                $tiCommand = @"
Reg.exe delete 'HKLM\SOFTWARE\Microsoft\Windows Defender' /v 'DisableAntiSpyware' /f 2>`$null
Reg.exe delete 'HKLM\SOFTWARE\Microsoft\Windows Defender' /v 'DisableAntiVirus' /f 2>`$null
Reg.exe delete 'HKLM\SOFTWARE\Microsoft\Windows Defender' /v 'PassiveMode' /f 2>`$null
Reg.exe add 'HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection' /v 'DisableRealtimeMonitoring' /t REG_DWORD /d '0' /f
Reg.exe add 'HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection' /v 'DisableBehaviorMonitoring' /t REG_DWORD /d '0' /f
Reg.exe add 'HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection' /v 'DisableOnAccessProtection' /t REG_DWORD /d '0' /f
Reg.exe add 'HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection' /v 'DisableScanOnRealtimeEnable' /t REG_DWORD /d '0' /f
"@
                Invoke-TrustedInstaller -Command $tiCommand | Out-Null
                Start-Sleep -Seconds 2
            }
            catch { }
        }
        
        # Remove disable entries from registry
        $rtPath = "HKLM:\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection"
        if (Test-Path $rtPath) {
            Remove-ItemProperty -Path $rtPath -Name "DisableRealtimeMonitoring" -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $rtPath -Name "DisableBehaviorMonitoring" -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $rtPath -Name "DisableOnAccessProtection" -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $rtPath -Name "DisableScanOnRealtimeEnable" -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $rtPath -Name "DisableIOAVProtection" -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $rtPath -Name "DisableIntrusionPreventionSystem" -ErrorAction SilentlyContinue
        }
        
        # Remove direct Windows Defender disable entries
        $defenderPath = "HKLM:\SOFTWARE\Microsoft\Windows Defender"
        if (Test-Path $defenderPath) {
            Remove-ItemProperty -Path $defenderPath -Name "DisableAntiSpyware" -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $defenderPath -Name "DisableAntiVirus" -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $defenderPath -Name "PassiveMode" -ErrorAction SilentlyContinue
        }
        
        # Enable using PowerShell cmdlet
        Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction SilentlyContinue
        Set-MpPreference -DisableIntrusionPreventionSystem $false -ErrorAction SilentlyContinue
        Set-MpPreference -DisableBehaviorMonitoring $false -ErrorAction SilentlyContinue
        Set-MpPreference -DisableBlockAtFirstSeen $false -ErrorAction SilentlyContinue
        Set-MpPreference -DisableIOAVProtection $false -ErrorAction SilentlyContinue
        Set-MpPreference -DisableScriptScanning $false -ErrorAction SilentlyContinue
        
        # Additional registry-based enabling
        try {
            if (Test-Path $rtPath) {
                Set-ItemProperty -Path $rtPath -Name "DisableRealtimeMonitoring" -Value 0 -Type DWORD -Force -ErrorAction SilentlyContinue
                Set-ItemProperty -Path $rtPath -Name "DisableBehaviorMonitoring" -Value 0 -Type DWORD -Force -ErrorAction SilentlyContinue
            }
        } catch {}
        
        # Wait a moment for changes to take effect
        Start-Sleep -Seconds 2
        
        # Verify status
        $status = (Get-MpComputerStatus -ErrorAction SilentlyContinue).RealTimeProtectionEnabled
        if ($status -eq $true) {
            Write-Host "  $($script:StatusSymbols.Success) RealtimeProtection" -ForegroundColor Green
            return $true
        } else {
            Write-Host "  $($script:StatusSymbols.Warning) RealtimeProtection - 需手动启用" -ForegroundColor Yellow
            return $false
        }
    } catch {
        Write-Host "  $($script:StatusSymbols.Error) RealtimeProtection" -ForegroundColor Red
        return $false
    }
}

function Clear-SmartAppControlSettings {
    try {
        $k='HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy'
        if (Test-Path $k) {
            Remove-ItemProperty -Path $k -Name 'VerifiedAndReputablePolicyState' -ErrorAction SilentlyContinue
        }
        Write-Host "  $($script:StatusSymbols.Success) SmartAppControl" -ForegroundColor Green
        return $true
    } catch {
        Write-Host "  $($script:StatusSymbols.Error) SmartAppControl" -ForegroundColor Red
        return $false
    }
}

function Enable-TamperProtection {
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Features'
    $currentValue = (Get-ItemProperty -Path $key -Name 'TamperProtection' -ErrorAction SilentlyContinue).TamperProtection
    
    if ($currentValue -eq 5) {
        Write-Host "  $($script:StatusSymbols.Success) TamperProtection" -ForegroundColor Green
        return $true
    }
    
    # Try to enable using PsExec with SYSTEM privileges
    if ($script:PsExecPath) {
        try {
            $tempScript = Join-Path $env:TEMP "EnableTamperProtection.ps1"
            @"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
`$key='HKLM:\SOFTWARE\Microsoft\Windows Defender\Features'
if (!(Test-Path `$key)) { exit 2 }
try {
    `$currentValue = (Get-ItemProperty -Path `$key -Name 'TamperProtection' -ErrorAction SilentlyContinue).TamperProtection
    if (`$currentValue -eq 5) { exit 0 }
    Set-ItemProperty -Path `$key -Name 'TamperProtection' -Value 5 -Force -ErrorAction Stop
    `$newValue = (Get-ItemProperty -Path `$key -Name 'TamperProtection' -ErrorAction SilentlyContinue).TamperProtection
    if (`$newValue -eq 5) { exit 0 } else { exit 1 }
} catch { exit 1 }
"@ | Out-File -FilePath $tempScript -Encoding UTF8
            
            $process = Start-Process -FilePath $script:PsExecPath -ArgumentList "-accepteula", "-s", "-nobanner", "powershell.exe", "-ExecutionPolicy", "Bypass", "-File", "`"$tempScript`"" -Wait -PassThru -NoNewWindow
            Remove-Item -Path $tempScript -Force -ErrorAction SilentlyContinue
            
            $tamperValue = (Get-ItemProperty -Path $key -Name 'TamperProtection' -ErrorAction SilentlyContinue).TamperProtection
            if ($tamperValue -eq 5 -or $process.ExitCode -eq 0) {
                Write-Host "  $($script:StatusSymbols.Success) TamperProtection" -ForegroundColor Green
                return $true
            }
        } catch { }
    }
    
    # Regular method attempt
    try {
        if (!(Test-Path $key)) { return $false }
        Set-ItemProperty -Path $key -Name 'TamperProtection' -Value 5 -Force -ErrorAction Stop
        Start-Sleep -Seconds 1
        $newValue = (Get-ItemProperty -Path $key -Name 'TamperProtection' -ErrorAction SilentlyContinue).TamperProtection
        if ($newValue -eq 5) {
            Write-Host "  $($script:StatusSymbols.Success) TamperProtection" -ForegroundColor Green
            return $true
        }
    } catch { }

    Write-Host "  $($script:StatusSymbols.Warning) TamperProtection - 需在安全中心手动开启" -ForegroundColor Yellow
    return $false
}

# ==============================================================================
# Phase 2: Enable Services and Registry Configuration
# ==============================================================================

function Invoke-RestorePhase2 {
    Write-Host "$($script:StatusSymbols.Rocket) Phase 2: Services and Registry" -ForegroundColor Cyan
    
    $policyResult = Restore-GroupPolicies
    Add-Result "GroupPolicies" $policyResult

    $servicesResult = Enable-DefenderServices
    Add-Result "DefenderServices" $servicesResult
    
    $spyNetResult = Enable-SpyNetReporting
    Add-Result "SpyNetReporting" $spyNetResult
    
    $notificationResult = Enable-DefenderNotifications
    Add-Result "DefenderNotifications" $notificationResult
    
    $contextMenuResult = Restore-DefenderContextMenu
    Add-Result "ContextMenu" $contextMenuResult
    
    Show-PhaseResults @("GroupPolicies", "DefenderServices", "SpyNetReporting", "DefenderNotifications", "ContextMenu")
}

function Restore-GroupPolicies {
    $allSuccess = $true

    $policyPaths = @(
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Signature Updates',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\MpEngine',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Scan',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Notifications',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\App and Browser protection',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Virus and threat protection',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Device performance and health',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Family options',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Firewall and network protection',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Account protection'
    )
    
    if ($script:Windows11_25H2) {
        $policyPaths += @(
            'HKLM:\SOFTWARE\Microsoft\PolicyManager\default\Defender\AllowRealtimeMonitoring',
            'HKLM:\SOFTWARE\Microsoft\PolicyManager\default\Defender\AllowBehaviorMonitoring',
            'HKLM:\SOFTWARE\Microsoft\PolicyManager\default\Defender\AllowCloudProtection',
            'HKLM:\SOFTWARE\Microsoft\PolicyManager\default\Defender\AllowIOAVProtection',
            'HKLM:\SOFTWARE\Microsoft\PolicyManager\default\Defender\AllowOnAccessProtection',
            'HKLM:\SOFTWARE\Microsoft\PolicyManager\default\Defender\EnableNetworkProtection'
        )
        
        try {
            $tiCommand = @"
Reg.exe delete 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender' /f 2>`$null
Reg.exe delete 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender Security Center' /f 2>`$null
Reg.exe delete 'HKLM\SOFTWARE\Microsoft\Windows Defender' /v 'DisableAntiSpyware' /f 2>`$null
Reg.exe delete 'HKLM\SOFTWARE\Microsoft\Windows Defender' /v 'DisableAntiVirus' /f 2>`$null
Reg.exe delete 'HKLM\SOFTWARE\Microsoft\Windows Defender' /v 'PassiveMode' /f 2>`$null
"@
            Invoke-TrustedInstaller -Command $tiCommand | Out-Null
        }
        catch { }
    }

    foreach ($path in $policyPaths) {
        try {
            if (Test-Path $path) {
                try {
                    $regPath = $path -replace "HKLM:", "HKEY_LOCAL_MACHINE"
                    & takeown /f $regPath /r /d y 2>$null | Out-Null
                    & icacls $regPath /grant administrators:F /t 2>$null | Out-Null
                } catch {}
                Remove-Item -Path $path -Recurse -Force -ErrorAction Stop
            }
        } catch { }
    }
    
    # Use PsExec to remove stubborn policies if available
    if ($script:PsExecPath) {
        $tempScript = Join-Path $env:TEMP "RemoveSecurityCenterPolicies.ps1"
        @"
`$ErrorActionPreference = 'SilentlyContinue'
Remove-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center' -Recurse -Force 2>`$null
Remove-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -Recurse -Force 2>`$null
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Security Center' -Name 'FirstRunDisabled' -Force 2>`$null
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Security Center' -Name 'AntiVirusOverride' -Force 2>`$null
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Security Center' -Name 'FirewallOverride' -Force 2>`$null
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Security Center\Svc' -Name 'AntiVirusOverride' -Force 2>`$null
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Security Center\Svc' -Name 'FirewallOverride' -Force 2>`$null
exit 0
"@ | Out-File -FilePath $tempScript -Encoding ASCII
        
        Start-Process -FilePath $script:PsExecPath -ArgumentList "-accepteula", "-s", "-nobanner", "powershell.exe", "-ExecutionPolicy", "Bypass", "-File", "`"$tempScript`"" -Wait -NoNewWindow -ErrorAction SilentlyContinue
        Remove-Item -Path $tempScript -Force -ErrorAction SilentlyContinue
    }
    
    Write-Host "  $($script:StatusSymbols.Success) GroupPolicies" -ForegroundColor Green
    return $allSuccess
}

function Enable-DefenderServices {
    $coreServices = @("WinDefend", "SecurityHealthService")
    $optionalServices = @("WdNisSvc", "WdNisDrv", "WdFilter", "WdBoot", "Sense")
    
    if ($script:Windows11_25H2) {
        $optionalServices += @("MsSecCore", "MsSecFlt", "MsSecWfp", "webthreatdefusrsvc", "webthreatdefsvc", "SgrmAgent", "SgrmBroker")
        
        try {
            $tiCommand = @"
Reg.exe add 'HKLM\SYSTEM\CurrentControlSet\Services\WinDefend' /v 'Start' /t REG_DWORD /d '2' /f
Reg.exe add 'HKLM\SYSTEM\CurrentControlSet\Services\SecurityHealthService' /v 'Start' /t REG_DWORD /d '2' /f
Reg.exe add 'HKLM\SYSTEM\CurrentControlSet\Services\WdNisSvc' /v 'Start' /t REG_DWORD /d '3' /f
Reg.exe add 'HKLM\SYSTEM\CurrentControlSet\Services\wscsvc' /v 'Start' /t REG_DWORD /d '2' /f
"@
            Invoke-TrustedInstaller -Command $tiCommand | Out-Null
            Start-Sleep -Seconds 2
        }
        catch { }
    }
    
    if ($script:PsExecPath) {
        $tempScriptContent = @"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
`$coreServices = @("WinDefend", "SecurityHealthService")
`$optionalServices = @("WdNisSvc", "WdNisDrv", "WdFilter", "WdBoot", "Sense")
`$global:exitCode = 0
foreach (`$service in `$coreServices) {
    try {
        `$servicePath = "HKLM:\SYSTEM\CurrentControlSet\Services\`$service"
        if (Test-Path `$servicePath) {
            `$svc = Get-Service -Name `$service -ErrorAction SilentlyContinue
            if (`$svc) {
                Set-ItemProperty -Path `$servicePath -Name "Start" -Value 2 -Type DWORD -Force -ErrorAction SilentlyContinue
                Set-Service -Name `$service -StartupType Automatic -ErrorAction SilentlyContinue
                if ((Get-ItemProperty -Path `$servicePath -Name "Start" -ErrorAction SilentlyContinue).Start -ne 2) { `$global:exitCode = 1 }
            }
        }
    } catch { `$global:exitCode = 1 }
}
foreach (`$service in `$optionalServices) {
    try {
        `$servicePath = "HKLM:\SYSTEM\CurrentControlSet\Services\`$service"
        if (Test-Path `$servicePath) {
            `$svc = Get-Service -Name `$service -ErrorAction SilentlyContinue
            if (`$svc) {
                Set-ItemProperty -Path `$servicePath -Name "Start" -Value 2 -Type DWORD -Force -ErrorAction SilentlyContinue
                Set-Service -Name `$service -StartupType Automatic -ErrorAction SilentlyContinue
            }
        }
    } catch { }
}
exit `$global:exitCode
"@
        $tempScript = Join-Path $env:TEMP "EnableServices.ps1"
        $tempScriptContent | Out-File -FilePath $tempScript -Encoding UTF8
        
        Start-Process -FilePath $script:PsExecPath -ArgumentList "-accepteula", "-s", "-nobanner", "powershell.exe", "-ExecutionPolicy", "Bypass", "-File", "`"$tempScript`"" -Wait -PassThru -NoNewWindow | Out-Null
        Remove-Item $tempScript -Force -ErrorAction SilentlyContinue

        $coreSuccess = $true
        foreach ($service in $coreServices) {
            $servicePath = "HKLM:\SYSTEM\CurrentControlSet\Services\$service"
            if (Test-Path $servicePath) {
                $svc = Get-Service -Name $service -ErrorAction SilentlyContinue
                if ($svc) {
                    $startValue = (Get-ItemProperty -Path $servicePath -Name "Start" -ErrorAction SilentlyContinue).Start
                    if ($startValue -ne 2) { $coreSuccess = $false }
                }
            }
        }
        
        if ($coreSuccess) {
            Write-Host "  $($script:StatusSymbols.Success) DefenderServices" -ForegroundColor Green
        } else {
            Write-Host "  $($script:StatusSymbols.Warning) DefenderServices - 部分服务启用失败" -ForegroundColor Yellow
        }
        return $coreSuccess
    }

    # Regular method
    $allServices = $coreServices + $optionalServices
    $coreSuccess = $true
    
    foreach ($service in $allServices) {
        try {
            $servicePath = "HKLM:\SYSTEM\CurrentControlSet\Services\$service"
            if (Test-Path $servicePath) {
                $svc = Get-Service -Name $service -ErrorAction SilentlyContinue
                if ($svc) {
                    Set-ItemProperty -Path $servicePath -Name "Start" -Value 2 -Type DWORD -Force
                    Set-Service -Name $service -StartupType Automatic -ErrorAction SilentlyContinue
                    Start-Service -Name $service -ErrorAction SilentlyContinue
                    if ((Get-ItemProperty -Path $servicePath -Name "Start").Start -ne 2) {
                        if ($service -in $coreServices) { $coreSuccess = $false }
                    }
                }
            }
        } catch {
            if ($service -in $coreServices) { $coreSuccess = $false }
        }
    }
    if ($coreSuccess) {
        Write-Host "  $($script:StatusSymbols.Success) DefenderServices" -ForegroundColor Green
    } else {
        Write-Host "  $($script:StatusSymbols.Warning) DefenderServices - 部分服务启用失败" -ForegroundColor Yellow
    }
    return $coreSuccess
}

function Enable-SpyNetReporting {
    try {
        $spyNetPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet'
        if (Test-Path $spyNetPath) {
            Remove-Item -Path $spyNetPath -Recurse -Force
        }
        Write-Host "  $($script:StatusSymbols.Success) SpyNetReporting" -ForegroundColor Green
        return $true
    } catch {
        Write-Host "  $($script:StatusSymbols.Error) SpyNetReporting" -ForegroundColor Red
        return $false
    }
}

function Enable-DefenderNotifications {
    try {
        $notifPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Notifications'
        if (Test-Path $notifPath) {
            Remove-Item -Path $notifPath -Recurse -Force
        }
        Write-Host "  $($script:StatusSymbols.Success) DefenderNotifications" -ForegroundColor Green
        return $true
    } catch {
        Write-Host "  $($script:StatusSymbols.Error) DefenderNotifications" -ForegroundColor Red
        return $false
    }
}

# Restore Defender Context Menu
function Restore-DefenderContextMenu {
    $defenderCLSID = "{09A47860-11B0-4DA5-AFA5-26D86198A780}"
    $contextPaths = @(
        @{ Path = 'HKLM:\SOFTWARE\Classes\*\shellex\ContextMenuHandlers\EPP'; Value = $defenderCLSID },
        @{ Path = 'HKLM:\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers\EPP'; Value = $defenderCLSID },
        @{ Path = 'HKLM:\SOFTWARE\Classes\Drive\shellex\ContextMenuHandlers\EPP'; Value = $defenderCLSID }
    )
    
    $allSuccess = $true
    foreach ($item in $contextPaths) {
        try {
            if (!(Test-Path -LiteralPath $item.Path)) {
                New-Item -Path $item.Path -Force | Out-Null
            }
            Set-ItemProperty -LiteralPath $item.Path -Name '(Default)' -Value $item.Value -Force
        }
        catch { $allSuccess = $false }
    }
    if ($allSuccess) {
        Write-Host "  $($script:StatusSymbols.Success) ContextMenu" -ForegroundColor Green
    } else {
        Write-Host "  $($script:StatusSymbols.Warning) ContextMenu - 部分失败" -ForegroundColor Yellow
    }
    return $allSuccess
}

# ==============================================================================
# Phase 3: Enable Advanced Settings
# ==============================================================================

function Invoke-RestorePhase3 {
    Write-Host "$($script:StatusSymbols.Rocket) Phase 3: Advanced Settings" -ForegroundColor Cyan
    
    $smartScreenResult = Enable-SmartScreen
    Add-Result "SmartScreen" $smartScreenResult
    
    $scheduledTaskResult = Enable-DefenderScheduledTasks
    Add-Result "ScheduledTasks" $scheduledTaskResult
    
    $showSettingsResult = Show-WindowsSecuritySettings
    Add-Result "ShowSettingsPage" $showSettingsResult
    
    $updateRestoreResult = Restore-DefenderUpdates
    Add-Result "RestoreDefenderUpdates" $updateRestoreResult
    
    $processLaunchResult = Restore-DefenderProcessLaunch
    Add-Result "RestoreProcessLaunch" $processLaunchResult
    
    $secCenterResult = Restore-SecurityCenterSettings
    Add-Result "SecurityCenterSettings" $secCenterResult
    
    $startupResult = Restore-SecurityHealthStartup
    Add-Result "SecurityHealthStartup" $startupResult
    
    $wscsvcResult = Restore-WscsvcService
    Add-Result "WscsvcService" $wscsvcResult
    
    $appResult = Restore-WindowsSecurityApp
    Add-Result "WindowsSecurityApp" $appResult
    
    $regClassResult = Restore-DefenderRegistryClasses
    Add-Result "DefenderRegistryClasses" $regClassResult
    
    $healthSvcResult = Start-SecurityHealthService
    Add-Result "StartSecurityHealthService" $healthSvcResult
    
    $verifyResult = Invoke-SecurityCenterRefresh
    Add-Result "SecurityCenterRefresh" $verifyResult
    
    Show-PhaseResults @("SmartScreen", "ScheduledTasks", "ShowSettingsPage", "RestoreDefenderUpdates", "RestoreProcessLaunch", "SecurityCenterSettings", "SecurityHealthStartup", "WscsvcService", "WindowsSecurityApp", "DefenderRegistryClasses", "StartSecurityHealthService", "SecurityCenterRefresh")
}

function Enable-SmartScreen {
    try {
        $explorerPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer'
        Remove-ItemProperty -Path $explorerPath -Name 'SmartScreenEnabled' -ErrorAction SilentlyContinue
        
        $systemPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'
        if (Test-Path $systemPath) {
            Remove-ItemProperty -Path $systemPath -Name 'EnableSmartScreen' -ErrorAction SilentlyContinue
        }
        Write-Host "  $($script:StatusSymbols.Success) SmartScreen" -ForegroundColor Green
        return $true
    } catch {
        Write-Host "  $($script:StatusSymbols.Error) SmartScreen" -ForegroundColor Red
        return $false
    }
}

function Enable-DefenderScheduledTasks {
    $tasks = @(
        "Microsoft\Windows\Windows Defender\Windows Defender Cache Maintenance",
        "Microsoft\Windows\Windows Defender\Windows Defender Cleanup", 
        "Microsoft\Windows\Windows Defender\Windows Defender Scheduled Scan",
        "Microsoft\Windows\Windows Defender\Windows Defender Verification"
    )
    
    $allSuccess = $true
    foreach ($taskPath in $tasks) {
        $taskName = $taskPath.Split('\')[-1]
        try {
            $task = Get-ScheduledTask -TaskPath "\$($taskPath -replace $taskName, '')" -TaskName $taskName -ErrorAction SilentlyContinue
            if ($task -and $task.State -eq 'Disabled') {
                Enable-ScheduledTask -TaskName $taskName -TaskPath "\$($taskPath -replace $taskName, '')" | Out-Null
            }
        } catch { $allSuccess = $false }
    }
    if ($allSuccess) {
        Write-Host "  $($script:StatusSymbols.Success) ScheduledTasks" -ForegroundColor Green
    } else {
        Write-Host "  $($script:StatusSymbols.Warning) ScheduledTasks - 部分失败" -ForegroundColor Yellow
    }
    return $allSuccess
}

function Show-WindowsSecuritySettings {
    try {
        $explorerPolicyPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
        if (Test-Path $explorerPolicyPath) {
            Remove-ItemProperty -Path $explorerPolicyPath -Name 'SettingsPageVisibility' -ErrorAction SilentlyContinue
        }
        Write-Host "  $($script:StatusSymbols.Success) ShowSettingsPage" -ForegroundColor Green
        return $true
    } catch {
        Write-Host "  $($script:StatusSymbols.Error) ShowSettingsPage" -ForegroundColor Red
        return $false
    }
}

function Restore-DefenderUpdates {
    try {
        $mrtPath = 'HKLM:\SOFTWARE\Policies\Microsoft\MRT' 
        if (Test-Path $mrtPath) {
            Remove-Item -Path $mrtPath -Recurse -Force
        }
        Write-Host "  $($script:StatusSymbols.Success) RestoreDefenderUpdates" -ForegroundColor Green
        return $true
    } catch {
        Write-Host "  $($script:StatusSymbols.Error) RestoreDefenderUpdates" -ForegroundColor Red
        return $false
    }
}

function Restore-DefenderProcessLaunch {
    $processesToUnblock = @(
        "MsMpEng.exe", "MpCmdRun.exe", "NisSrv.exe", "SecurityHealthService.exe",
        "SecurityHealthSystray.exe", "smartscreen.exe", "MpDefenderCoreService.exe"
    )
    
    $allSuccess = $true
    $ifeoPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    
    foreach ($proc in $processesToUnblock) {
        try {
            $procPath = Join-Path $ifeoPath $proc
            if (Test-Path $procPath) {
                Remove-ItemProperty -Path $procPath -Name 'Debugger' -ErrorAction SilentlyContinue
                $remainingProps = Get-ItemProperty -Path $procPath -ErrorAction SilentlyContinue
                $propCount = ($remainingProps.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }).Count
                if ($propCount -eq 0) {
                    Remove-Item -Path $procPath -Force -ErrorAction SilentlyContinue
                }
            }
        }
        catch { $allSuccess = $false }
    }
    
    if ($allSuccess) {
        Write-Host "  $($script:StatusSymbols.Success) RestoreProcessLaunch" -ForegroundColor Green
    } else {
        Write-Host "  $($script:StatusSymbols.Warning) RestoreProcessLaunch - 部分失败" -ForegroundColor Yellow
    }
    return $allSuccess
}

function Restore-SecurityCenterSettings {
    try {
        $scPath = 'HKLM:\SOFTWARE\Microsoft\Security Center'
        if (Test-Path $scPath) {
            Remove-ItemProperty -Path $scPath -Name 'FirstRunDisabled' -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $scPath -Name 'AntiVirusOverride' -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $scPath -Name 'FirewallOverride' -ErrorAction SilentlyContinue
        }
        
        $scSvcPath = 'HKLM:\SOFTWARE\Microsoft\Security Center\Svc'
        if (Test-Path $scSvcPath) {
            Remove-ItemProperty -Path $scSvcPath -Name 'AntiVirusOverride' -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $scSvcPath -Name 'FirewallOverride' -ErrorAction SilentlyContinue
        }
        
        Write-Host "  $($script:StatusSymbols.Success) SecurityCenterSettings" -ForegroundColor Green
        return $true
    }
    catch {
        Write-Host "  $($script:StatusSymbols.Error) SecurityCenterSettings" -ForegroundColor Red
        return $false
    }
}

function Restore-DefenderRegistryClasses {
    try {
        if ($script:Windows11_25H2) {
            try {
                $tiCommand = @"
Reg.exe add 'HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\DefenderAuditLogger' /v 'Start' /t REG_DWORD /d '1' /f 2>`$null
Reg.exe add 'HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\DefenderApiLogger' /v 'Start' /t REG_DWORD /d '1' /f 2>`$null
"@
                Invoke-TrustedInstaller -Command $tiCommand | Out-Null
            }
            catch { }
        }
        Write-Host "  $($script:StatusSymbols.Success) DefenderRegistryClasses" -ForegroundColor Green
        return $true
    }
    catch {
        Write-Host "  $($script:StatusSymbols.Warning) DefenderRegistryClasses" -ForegroundColor Yellow
        return $false
    }
}

function Restore-SecurityHealthStartup {
    try {
        $runPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
        $securityHealthPath = "$env:ProgramFiles\Windows Defender\MSASCuiL.exe"
        $securityHealthPathAlt = "$env:windir\System32\SecurityHealthSystray.exe"
        
        $exePath = $null
        if (Test-Path $securityHealthPathAlt) {
            $exePath = $securityHealthPathAlt
        } elseif (Test-Path $securityHealthPath) {
            $exePath = $securityHealthPath
        }
        
        if ($exePath) {
            Set-ItemProperty -Path $runPath -Name 'SecurityHealth' -Value "`"$exePath`"" -Type String -Force
            Write-Host "  $($script:StatusSymbols.Success) SecurityHealthStartup" -ForegroundColor Green
            return $true
        } else {
            Write-Host "  $($script:StatusSymbols.Warning) SecurityHealthStartup - 找不到执行文件" -ForegroundColor Yellow
            return $false
        }
    }
    catch {
        Write-Host "  $($script:StatusSymbols.Error) SecurityHealthStartup" -ForegroundColor Red
        return $false
    }
}

function Restore-WindowsSecurityApp {
    try {
        $appxPackage = Get-AppxPackage -Name 'Microsoft.SecHealthUI' -ErrorAction SilentlyContinue
        
        if ($appxPackage) {
            try {
                Add-AppxPackage -DisableDevelopmentMode -Register "$($appxPackage.InstallLocation)\AppXManifest.xml" -ErrorAction SilentlyContinue
            } catch { }
        } else {
            try {
                $allUsersPackage = Get-AppxPackage -AllUsers -Name 'Microsoft.SecHealthUI' -ErrorAction SilentlyContinue
                if ($allUsersPackage) {
                    Add-AppxPackage -DisableDevelopmentMode -Register "$($allUsersPackage.InstallLocation)\AppXManifest.xml" -ErrorAction SilentlyContinue
                }
            } catch { }
        }
        
        Write-Host "  $($script:StatusSymbols.Success) WindowsSecurityApp" -ForegroundColor Green
        return $true
    }
    catch {
        Write-Host "  $($script:StatusSymbols.Warning) WindowsSecurityApp" -ForegroundColor Yellow
        return $false
    }
}

function Start-SecurityHealthService {
    try {
        $servicePath = "HKLM:\SYSTEM\CurrentControlSet\Services\SecurityHealthService"
        if (Test-Path $servicePath) {
            $imagePath = (Get-ItemProperty -Path $servicePath -Name 'ImagePath' -ErrorAction SilentlyContinue).ImagePath
            $correctPath = "C:\WINDOWS\System32\SecurityHealthService.exe"
            
            if ([string]::IsNullOrEmpty($imagePath) -or $imagePath -ne $correctPath) {
                sc.exe config SecurityHealthService binPath= "$correctPath" 2>&1 | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    try {
                        Set-ItemProperty -Path $servicePath -Name 'ImagePath' -Value $correctPath -Type ExpandString -Force -ErrorAction Stop
                    } catch {
                        if ($script:PsExecPath) {
                            & $script:PsExecPath -accepteula -s -nobanner reg add "HKLM\SYSTEM\CurrentControlSet\Services\SecurityHealthService" /v ImagePath /t REG_EXPAND_SZ /d "$correctPath" /f 2>&1 | Out-Null
                        }
                    }
                }
            }
        }
        
        $service = Get-Service -Name 'SecurityHealthService' -ErrorAction SilentlyContinue
        if ($service) {
            if ($service.Status -ne 'Running') {
                Start-Service -Name 'SecurityHealthService' -ErrorAction SilentlyContinue
                Start-Sleep -Seconds 2
                $service = Get-Service -Name 'SecurityHealthService' -ErrorAction SilentlyContinue
            }
            if ($service.Status -eq 'Running') {
                Write-Host "  $($script:StatusSymbols.Success) SecurityHealthService" -ForegroundColor Green
                return $true
            }
        }
        Write-Host "  $($script:StatusSymbols.Warning) SecurityHealthService - 启动失败" -ForegroundColor Yellow
        return $false
    }
    catch {
        Write-Host "  $($script:StatusSymbols.Error) SecurityHealthService" -ForegroundColor Red
        return $false
    }
}

function Invoke-SecurityCenterRefresh {
    try {
        # Force WMI provider refresh
        $null = Get-CimInstance -Namespace "root/SecurityCenter2" -ClassName "AntiVirusProduct" -ErrorAction SilentlyContinue
        
        # Restart Security Center service
        $wscsvc = Get-Service -Name 'wscsvc' -ErrorAction SilentlyContinue
        if ($wscsvc -and $wscsvc.Status -eq 'Running') {
            Restart-Service -Name 'wscsvc' -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 2
        }
        
        # Start WinDefend if needed
        $winDefend = Get-Service -Name 'WinDefend' -ErrorAction SilentlyContinue
        if ($winDefend -and $winDefend.Status -ne 'Running') {
            Start-Service -Name 'WinDefend' -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 2
        }
        
        # Check status
        $mpStatus = Get-MpComputerStatus -ErrorAction SilentlyContinue
        if ($mpStatus) {
            $rtStatus = if ($mpStatus.RealTimeProtectionEnabled) { "实时保护:开" } else { "实时保护:关" }
            $avStatus = if ($mpStatus.AntivirusEnabled) { "防病毒:开" } else { "防病毒:关" }
            Write-Host "  $($script:StatusSymbols.Success) SecurityCenterRefresh ($rtStatus, $avStatus)" -ForegroundColor Green
        } else {
            Write-Host "  $($script:StatusSymbols.Success) SecurityCenterRefresh" -ForegroundColor Green
        }
        
        # Start SecurityHealthSystray if needed
        $systray = Get-Process -Name 'SecurityHealthSystray' -ErrorAction SilentlyContinue
        if (!$systray) {
            $systrayPath = "$env:windir\System32\SecurityHealthSystray.exe"
            if (Test-Path $systrayPath) {
                Start-Process -FilePath $systrayPath -ErrorAction SilentlyContinue
            }
        }
        
        return $true
    }
    catch {
        Write-Host "  $($script:StatusSymbols.Warning) SecurityCenterRefresh" -ForegroundColor Yellow
        return $false
    }
}

function Restore-WscsvcService {
    try {
        if ($script:Windows11_25H2) {
            try {
                $tiCommand = "Reg.exe add 'HKLM\SYSTEM\CurrentControlSet\Services\wscsvc' /v 'Start' /t REG_DWORD /d '2' /f"
                Invoke-TrustedInstaller -Command $tiCommand | Out-Null
                Start-Sleep -Seconds 1
            }
            catch { }
        }
        
        $servicePath = 'HKLM:\SYSTEM\CurrentControlSet\Services\wscsvc'
        if (Test-Path $servicePath) {
            Set-ItemProperty -Path $servicePath -Name 'Start' -Value 2 -Type DWORD -Force -ErrorAction SilentlyContinue
            
            $service = Get-Service -Name 'wscsvc' -ErrorAction SilentlyContinue
            if ($service) {
                Set-Service -Name 'wscsvc' -StartupType Automatic -ErrorAction SilentlyContinue
                if ($service.Status -ne 'Running') {
                    Start-Service -Name 'wscsvc' -ErrorAction SilentlyContinue
                    Start-Sleep -Seconds 2
                    $service = Get-Service -Name 'wscsvc' -ErrorAction SilentlyContinue
                }
                if ($service.Status -eq 'Running') {
                    Write-Host "  $($script:StatusSymbols.Success) WscsvcService" -ForegroundColor Green
                    return $true
                }
            }
        }
        Write-Host "  $($script:StatusSymbols.Warning) WscsvcService - 启动失败" -ForegroundColor Yellow
        return $false
    }
    catch {
        Write-Host "  $($script:StatusSymbols.Error) WscsvcService" -ForegroundColor Red
        return $false
    }
}

# ==============================================================================
# Results Display and Main Logic
# ==============================================================================

function Show-PhaseResults {
    param($Keys)
    Write-Host ""
}

function Show-FinalSummary {
    $endTime = Get-Date
    $duration = $endTime - $script:StartTime
    
    Write-Host ""
    Write-Host "============================================" -ForegroundColor Cyan
    Write-Host "              执行摘要" -ForegroundColor Cyan  
    Write-Host "============================================" -ForegroundColor Cyan
    
    $totalItems = $script:Results.Count
    if ($totalItems -eq 0) {
        Write-Host "未执行任何操作" -ForegroundColor Yellow
        return
    }
    
    $successItems = ($script:Results.Values | Where-Object { $_.Success }).Count
    $failedItems = $totalItems - $successItems
    
    Write-Host "成功: $successItems / $totalItems ($([math]::Round(($successItems/$totalItems)*100))%)" -ForegroundColor $(if ($failedItems -eq 0) { 'Green' } else { 'Yellow' })
    Write-Host "耗时: $($duration.TotalSeconds.ToString('F1'))秒" -ForegroundColor Gray
    
    if ($failedItems -gt 0) {
        Write-Host ""
        Write-Host "失败项:" -ForegroundColor Red
        foreach ($item in $script:Results.GetEnumerator()) {
            if (-not $item.Value.Success) {
                Write-Host "  $($script:StatusSymbols.Error) $($item.Key)" -ForegroundColor Red
            }
        }
        
        $onlyTamperFailed = ($failedItems -eq 1) -and ($script:Results["TamperProtection"].Success -eq $false)
        if ($onlyTamperFailed) {
            Write-Host ""
            Write-Host "TamperProtection 需手动开启:" -ForegroundColor Yellow
            Write-Host "  设置 -> 隐私和安全性 -> Windows安全中心 -> 病毒和威胁防护 -> 管理设置 -> 开启篡改保护" -ForegroundColor Gray
        }
    } else {
        Write-Host ""
        Write-Host "$($script:StatusSymbols.Success) Windows Defender 已成功恢复!" -ForegroundColor Green
    }
    
    Write-Host ""
    Write-Host "如安全中心仍显示空白，请尝试:" -ForegroundColor Yellow
    Write-Host "  Get-AppxPackage -AllUsers *SecHealthUI* | Reset-AppxPackage" -ForegroundColor Gray
    Write-Host ""
    
    $response = Read-Host "打开安全中心? (Y/N)"
    if ($response -match '^[Yy]') {
        try {
            Start-Process "windowsdefender://threatsettings" -ErrorAction SilentlyContinue
        } catch {
            Start-Process "ms-settings:windowsdefender" -ErrorAction SilentlyContinue
        }
    }
}

function Show-Usage {
    Write-Host "Usage:" -ForegroundColor Cyan
    Write-Host "  .\$($MyInvocation.MyCommand.Name) -Phase1    # Execute Phase 1: Enable Basic Functions"
    Write-Host "  .\$($MyInvocation.MyCommand.Name) -Phase2    # Execute Phase 2: Enable Services and Registry"
    Write-Host "  .\$($MyInvocation.MyCommand.Name) -Phase3    # Execute Phase 3: Enable Advanced Settings"
    Write-Host "  .\$($MyInvocation.MyCommand.Name) -All       # Execute All Phases at Once"
    Write-Host ""
    Write-Host "Phase Descriptions:" -ForegroundColor Cyan
    Write-Host "  Phase1: Enable real-time protection, clear Smart App Control settings, tamper protection" -ForegroundColor Gray
    Write-Host "  Phase2: Enable group policies, services, SpyNet, notifications" -ForegroundColor Gray
    Write-Host "  Phase3: Enable SmartScreen, scheduled tasks, show settings page, enable updates" -ForegroundColor Gray
    Write-Host ""
}

# ==============================================================================
# Main Execution Entry Point
# ==============================================================================

Initialize-Script

if ($Phase1) { 
    Invoke-RestorePhase1 
}
elseif ($Phase2) { 
    Invoke-RestorePhase2 
}
elseif ($Phase3) { 
    Invoke-RestorePhase3 
} else {
    Invoke-RestorePhase1 
    Invoke-RestorePhase2  
    Invoke-RestorePhase3 
}

Show-FinalSummary
