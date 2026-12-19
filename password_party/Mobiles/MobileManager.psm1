# Module layout: configuration defaults, types, shared utilities, credentials,
# GPO permissions, environment checks, definitions, provisioning, collectors, reporting, commands.

# --- Configuration Loader ---
$module = $MyInvocation.MyCommand.ScriptBlock.Module
if (-not $module) { $module = $MyInvocation.MyCommand.Module
}

# Support both PrivateData.PSData.DefaultConfig and direct PrivateData.DefaultConfig
$rawCfg = $module.PrivateData
if ($rawCfg.PSData.DefaultConfig) {
    $manifestCfg = $rawCfg.PSData.DefaultConfig
} elseif ($rawCfg.DefaultConfig) {
    $manifestCfg = $rawCfg.DefaultConfig
} else {
    $manifestCfg = @{}
}

$adminRoot = if ($manifestCfg.adminRoot) { $manifestCfg.adminRoot } else { $PSScriptRoot }
$nfsRoot   = if ($manifestCfg.nfsHomeRoot) {
    $manifestCfg.nfsHomeRoot
} else {
    "C:\Temp\Mobiles"
} # Or appropriate fallback path
$mobileRoot = Join-Path $nfsRoot ".mobiles"
$sshName = if ($manifestCfg.sshKeyName) { $manifestCfg.sshKeyName } else { "deployer" }
$script:Config = [PSCustomObject]@{
    nfsHomeRoot        = $nfsRoot
    AdminRoot          = $adminRoot
    MobileRoot         = $mobileRoot
    GpoID              = $manifestCfg.GpoID
    SshKeyName         = $sshName
    CertName           = $manifestCfg.CertName
    fallbackPass       = $manifestCfg.fallbackPass
    curLuks            = $manifestCfg.curLuks
    encryptionPin      = $manifestCfg.encryptionPin
    mobileOU           = $manifestCfg.MobileOU
    DeploymentTasks    = $manifestCfg.DeploymentTasks
    SmbUserName        = $manifestCfg.SmbUserName
    Preflight          = $manifestCfg.Preflight
    NfsHome            = (Join-Path $nfsRoot $env:USERNAME)
    MobileEntries      = (Join-Path $mobileRoot 'entries')
    mobileDefaultUsers = (Join-Path $mobileRoot '.default')
    MobileDump         = (Join-Path $mobileRoot '.dump')
    MobileDeployments  = (Join-Path $mobileRoot '.deployments')
    SSHKeyPath         = Join-Path (Join-Path (Join-Path $nfsRoot $env:USERNAME) ".ssh") $sshName
}

#region Types and account role metadata

enum GroupType {
    Local
    ISSO
    Admin
    Priv
    DTRW
    DTRO
}

enum LinuxAccountType {
    Wheel
    General
}

enum TaskTriggerType {
    Time         = 1
    Daily        = 2
    Weekly       = 3
    Registration = 7
    Boot         = 8
    Logon        = 9
}

$script:GroupMetadata = @{
    [GroupType]::ISSO = @{
        Patterns         = @('i*', 'isso')
        Description      = 'Mobile - ISSO'
        Suffix           = 'isso'
        LinuxAccountType = [LinuxAccountType]::Wheel
        Exclusive        = $true
        Selectable       = $false
        Priority         = 100
        WindowsGroups    = @("Administrators", "ISSO")

    }

    [GroupType]::Admin = @{
        Patterns         = @('t*', 'adm*', 'admin')
        Description      = 'Mobile - System Admin'
        Suffix           = [GroupType]::Admin.ToString().ToLower()
        LinuxAccountType = [LinuxAccountType]::Wheel
        Exclusive        = $true
        Selectable       = $false
        Priority         = 90
        WindowsGroups    = @("Administrators")
    }

    [GroupType]::Priv = @{
        Patterns         = @('p*', 'priv')
        Description      = 'Mobile - Privileged User'
        Suffix           = [GroupType]::Priv.ToString().ToLower()
        LinuxAccountType = [LinuxAccountType]::Wheel
        Exclusive        = $false
        Selectable       = $true
        Priority         = 50
        WindowsGroups    = @("Administrators")
    }

    [GroupType]::DTRW = @{
        Patterns         = @('d*rw', 'dtrw')
        Description      = 'Mobile - Data Transfer Read Write'
        Suffix           = [GroupType]::DTRW.ToString().ToLower()
        LinuxAccountType = $null
        Exclusive        = $false
        Selectable       = $true
        Priority         = 40
        WindowsGroups    = @("DTRW")
    }

    [GroupType]::DTRO = @{
        Patterns         = @('d*ro', 'dtro')
        Description      = 'Mobile - Data Transfer Read Only'
        Suffix           = [GroupType]::DTRO.ToString().ToLower()
        LinuxAccountType = $null
        Exclusive        = $false
        Selectable       = $true
        Priority         = 40
        WindowsGroups    = @("DTRO")
    }

    [GroupType]::Local = @{
        Patterns         = @()
        Description      = 'Mobile - General User'
        Suffix           = [GroupType]::Local.ToString().ToLower()
        LinuxAccountType = [LinuxAccountType]::General
        Exclusive        = $false
        Selectable       = $false
        Priority         = 0
    }
}

#endregion

#region Shared utilities

$Sha512CryptSource = @"
using System;
using System.Text;
using System.Security.Cryptography;

public class Sha512Crypt
{
    private const string B64Alphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    public static string Crypt(string password, string salt = null, int rounds = 5000)
    {
        if (salt == null)
        {
            byte[] saltBytes = new byte[12];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(saltBytes);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 12; i++) sb.Append(B64Alphabet[saltBytes[i] % 64]);
            salt = sb.ToString();
        }
        else if (salt.Length > 16)
        {
            salt = salt.Substring(0, 16);
        }

        byte[] keyBytes = Encoding.UTF8.GetBytes(password);
        byte[] saltBytesArray = Encoding.UTF8.GetBytes(salt);

        using (SHA512 sha = SHA512.Create())
        {
            // Digest B
            sha.TransformBlock(keyBytes, 0, keyBytes.Length, null, 0);
            sha.TransformBlock(saltBytesArray, 0, saltBytesArray.Length, null, 0);
            sha.TransformFinalBlock(keyBytes, 0, keyBytes.Length);
            byte[] altResult = sha.Hash;

            // Digest A
            sha.Initialize();
            sha.TransformBlock(keyBytes, 0, keyBytes.Length, null, 0);
            sha.TransformBlock(saltBytesArray, 0, saltBytesArray.Length, null, 0);

            for (int i = keyBytes.Length; i > 64; i -= 64)
                sha.TransformBlock(altResult, 0, 64, null, 0);
            if (keyBytes.Length % 64 > 0)
                sha.TransformBlock(altResult, 0, keyBytes.Length % 64, null, 0);

            for (int i = keyBytes.Length; i > 0; i >>= 1)
            {
                if ((i & 1) != 0)
                    sha.TransformBlock(altResult, 0, 64, null, 0);
                else
                    sha.TransformBlock(keyBytes, 0, keyBytes.Length, null, 0);
            }
            sha.TransformFinalBlock(new byte[0], 0, 0);
            byte[] pResult = sha.Hash;

            // P-Sequence
            sha.Initialize();
            for (int i = 0; i < keyBytes.Length; i++)
                sha.TransformBlock(keyBytes, 0, keyBytes.Length, null, 0);
            sha.TransformFinalBlock(new byte[0], 0, 0);
            byte[] pBytes = new byte[keyBytes.Length];
            for (int i = 0; i < keyBytes.Length; i++)
                pBytes[i] = sha.Hash[i % 64];

            // S-Sequence
            sha.Initialize();
            for (int i = 0; i < 16 + pResult[0]; i++)
                sha.TransformBlock(saltBytesArray, 0, saltBytesArray.Length, null, 0);
            sha.TransformFinalBlock(new byte[0], 0, 0);
            byte[] sBytes = new byte[saltBytesArray.Length];
            for (int i = 0; i < saltBytesArray.Length; i++)
                sBytes[i] = sha.Hash[i % 64];

            // 5000+ Rounds
            for (int i = 0; i < rounds; i++)
            {
                sha.Initialize();
                if ((i & 1) != 0)
                    sha.TransformBlock(pBytes, 0, pBytes.Length, null, 0);
                else
                    sha.TransformBlock(pResult, 0, 64, null, 0);

                if (i % 3 != 0)
                    sha.TransformBlock(sBytes, 0, sBytes.Length, null, 0);

                if (i % 7 != 0)
                    sha.TransformBlock(pBytes, 0, pBytes.Length, null, 0);

                if ((i & 1) != 0)
                    sha.TransformBlock(pResult, 0, 64, null, 0);
                else
                    sha.TransformBlock(pBytes, 0, pBytes.Length, null, 0);

                sha.TransformFinalBlock(new byte[0], 0, 0);
                pResult = sha.Hash;
            }

            // Custom Base64 Encoding
            StringBuilder res = new StringBuilder();
            if (rounds != 5000) res.AppendFormat("`$6`$rounds={0}`${1}`$", rounds, salt);
            else res.AppendFormat("`$6`${0}`$", salt);

            int[][] order = new int[][] {
                new int[] {0, 21, 42}, new int[] {22, 43, 1}, new int[] {44, 2, 23},
                new int[] {3, 24, 45}, new int[] {25, 46, 4}, new int[] {47, 5, 26},
                new int[] {6, 27, 48}, new int[] {28, 49, 7}, new int[] {50, 8, 29},
                new int[] {9, 30, 51}, new int[] {31, 52, 10}, new int[] {53, 11, 32},
                new int[] {12, 33, 54}, new int[] {34, 55, 13}, new int[] {56, 14, 35},
                new int[] {15, 36, 57}, new int[] {37, 58, 16}, new int[] {59, 17, 38},
                new int[] {18, 39, 60}, new int[] {40, 61, 19}, new int[] {62, 20, 41}
            };

            foreach (var trio in order)
            {
                int val = (pResult[trio[0]] << 16) | (pResult[trio[1]] << 8) | pResult[trio[2]];
                for (int j = 0; j < 4; j++) { res.Append(B64Alphabet[val & 0x3F]); val >>= 6; }
            }

            int lastVal = pResult[63];
            for (int j = 0; j < 2; j++) { res.Append(B64Alphabet[lastVal & 0x3F]); lastVal >>= 6; }

            return res.ToString();
        }
    }
}
"@

if (-not ([System.Management.Automation.PSTypeName]'Sha512Crypt').Type) {
    Add-Type -TypeDefinition $Sha512CryptSource
}

function ConvertTo-Base64([string]$text) { return [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($text)) }

function ConvertTo-BashArgument([string]$v) { "'" + $v.Replace("'","'\''") + "'" }

function Invoke-Linux {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [array]$Computers,

        [Parameter(Mandatory=$true)]
        [string]$Script,

        [Parameter(Mandatory=$true)]
        [string]$KeyPath
    )

    # Clean the script once, up front — no point repeating this per-job
    $cleanScript = ($Script -replace "`r","").TrimEnd() + "`n"

    $jobs = foreach ($target in $Computers) {
        Start-Job -ScriptBlock {
            param($target, $payload, $key)

            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = "ssh"
            $psi.Arguments = "-i `"$key`" -o UpdateHostKeys=no -o BatchMode=yes -o StrictHostKeyChecking=no -q $target `"bash -s --`""
            $psi.RedirectStandardInput = $true
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $psi.UseShellExecute = $false

            $proc = [System.Diagnostics.Process]::Start($psi)
            $proc.StandardInput.Write($payload)
            $proc.StandardInput.Close()

            $stdout = $proc.StandardOutput.ReadToEnd()
            $stderr = $proc.StandardError.ReadToEnd()
            $proc.WaitForExit()

            return [PSCustomObject]@{
                Target   = $target
                ExitCode = $proc.ExitCode
                StdOut   = $stdout
                StdErr   = $stderr
            }
        } -ArgumentList $target, $cleanScript, $KeyPath
    }

    $res = $jobs | Wait-Job | Receive-Job
    $jobs | Remove-Job
    return $res
}

function New-TaskXML {
    [CmdletBinding()]
    param(
        [string]$Description = "Automated Task",
        [string]$Author = "SYSTEM",
        [string]$Execute = 'powershell.exe',
        [string]$ToEncode,
        [string]$Arguments = "",
        [hashtable[]]$TriggerConfigs = @(@{ Type = 7 }), # Registration
        [string]$UserId = "NT AUTHORITY\SYSTEM",
        [int]$LogonType = 5, # TASK_LOGON_SERVICE
        [int]$RunLevel = 1,  # TASK_RUNLEVEL_HIGHEST
        [bool]$Hidden = $true,
        [string]$ExecutionTimeLimit = "PT72H"
    )

    # 1. Resolve Command & Arguments
    if (-not [string]::IsNullOrWhiteSpace($ToEncode)) {
        $Arguments = @('-WindowStyle', 'Hidden', '-NonInteractive', '-NoProfile', '-EncodedCommand', (ConvertTo-Base64 $ToEncode), $Arguments) -join ' '
    }

    # 2. Initialize COM Task
    $ts = New-Object -ComObject "Schedule.Service"
    $ts.Connect()
    $taskDef = $ts.NewTask(0)

    # 3. Registration Info & Principal
    $taskDef.RegistrationInfo.Description = $Description
    $taskDef.RegistrationInfo.Author      = $Author

    $taskDef.Principal.UserId    = $UserId
    $taskDef.Principal.LogonType = $LogonType
    $taskDef.Principal.RunLevel  = $RunLevel

    # 4. Settings Configuration
    $settings = @{
        Enabled                    = $true
        Hidden                     = $Hidden
        StartWhenAvailable         = $true
        AllowDemandStart           = $true
        WakeToRun                  = $true
        DisallowStartIfOnBatteries = $false
        StopIfGoingOnBatteries     = $false
        ExecutionTimeLimit         = $ExecutionTimeLimit
    }
    foreach ($k in $settings.Keys) { $taskDef.Settings.$k = $settings[$k] }

    # 5. Triggers Configuration
    $nowIso = (Get-Date).ToString("s")

    foreach ($cfg in $TriggerConfigs) {
        $tType = if ($null -ne $cfg.Type) { [int]$cfg.Type } else { 7 } # Registration
        $trigger = $taskDef.Triggers.Create([int]$tType)
        $trigger.Enabled = if ($cfg.ContainsKey('Enabled')) { $cfg.Enabled } else { $true }

        # Dynamically bind any matching COM properties supplied in the hashtable (e.g., Delay, UserId, DaysInterval)
        foreach ($key in $cfg.Keys) {
            if ($key -notin 'Type', 'Enabled' -and $trigger.PSObject.Properties[$key]) {
                $trigger.$key = $cfg[$key]
            }
        }

        # Handle type-specific defaults only when omitted
        switch ($tType) {
            2 { # Daily
                if (-not $cfg.DaysInterval)  { $trigger.DaysInterval = 1 }
                if (-not $cfg.StartBoundary) { $trigger.StartBoundary = $nowIso }
            }
            3 { # Weekly
                if (-not $cfg.WeeksInterval) { $trigger.WeeksInterval = 1 }
                if (-not $cfg.DaysOfWeek)    { $trigger.DaysOfWeek = 2 } # Monday default (bitmask)
                if (-not $cfg.StartBoundary) { $trigger.StartBoundary = $nowIso }
            }
            1 { # Time
                if (-not $cfg.StartBoundary) {
                    $trigger.StartBoundary = (Get-Date).AddMinutes(5).ToString("s")
                }
            }
        }
    }

    # 6. Action Configuration (0 = ExecAction)
    $action = $taskDef.Actions.Create(0)
    $action.Path = $Execute
    $action.Arguments = $Arguments.Trim()

    return $taskDef.XmlText
}

function Show-TerminalSinglePicker {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Title,
        [Parameter(Mandatory = $true)][array]$Options,
        [Parameter(Mandatory = $true)][string]$DisplayProperty
    )

    if (-not $Options.Count) { return }
    if ([Console]::IsInputRedirected) { throw 'Selection requires an interactive terminal. Supply valid explicit selections when running unattended.' }

    $esc = [char]27
    $currentIndex = 0
    $total = $Options.Count

    Write-Host "`n=== $Title ===" -ForegroundColor Cyan
    Write-Host "[Up/Down] Navigate | [Enter] Select Match" -ForegroundColor DarkGray

    # Pre-allocate buffer lines
    1..$total | ForEach-Object { [Console]::WriteLine("") }

    [Console]::CursorVisible = $false

    try {
        while ($true) {
            [Console]::Write("$esc[${total}A")

            for ($i = 0; $i -lt $total; $i++) {
                $pointer = if ($i -eq $currentIndex) { " > "
                } else { "   "
                }
                $label   = $Options[$i].$DisplayProperty

                [Console]::Write("$esc[2K`r")

                if ($i -eq $currentIndex) {
                    Write-Host "$pointer$label" -ForegroundColor Black -BackgroundColor White
                } else {
                    Write-Host "$pointer$label" -ForegroundColor Gray
                }
            }

            $key = [Console]::ReadKey($true)

            switch ($key.Key) {
                'UpArrow' { $currentIndex = ($currentIndex - 1 + $total) % $total }
                'DownArrow' { $currentIndex = ($currentIndex + 1) % $total }
                'Escape' { return }
                'Enter' {
                    # Wipe interactive menu
                    [Console]::Write("$esc[${total}A")
                    for ($i = 0; $i -lt $total; $i++) {
                        [Console]::Write("$esc[2K`r`n")
                    }
                    [Console]::Write("$esc[${total}A$esc[2K`r")

                    $choice = $Options[$currentIndex]
                    Write-Host "Resolved Match: $($choice.$DisplayProperty)" -ForegroundColor Green
                    return $choice
                }
            }
        }
    } finally {
        [Console]::CursorVisible = $true
    }
}

function Show-TerminalMultiPicker {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Title,
        [Parameter(Mandatory = $true)][string[]]$Options,
        [string[]]$SelectedOptions = @()
    )

    if (-not $Options.Count) { return }
    if ([Console]::IsInputRedirected) { throw 'Selection requires an interactive terminal. Supply valid explicit selections when running unattended.' }

    $esc = [char]27
    $selectedIndices = [System.Collections.Generic.HashSet[int]]::new()
    for ($i = 0; $i -lt $Options.Count; $i++) { if ($Options[$i] -in $SelectedOptions) { [void]$selectedIndices.Add($i) } }
    $currentIndex = 0
    $total = $Options.Count

    Write-Host "`n=== $Title ===" -ForegroundColor Cyan
    Write-Host "[Up/Down] Navigate | [Space] Toggle | [A] All | [C] Clear | [Enter] Confirm | [Esc] Cancel" -ForegroundColor DarkGray

    # Pre-allocate buffer lines
    1..$total | ForEach-Object { [Console]::WriteLine("") }

    [Console]::CursorVisible = $false

    try {
        while ($true) {
            [Console]::Write("$esc[${total}A")

            for ($i = 0; $i -lt $total; $i++) {
                $isChecked = if ($selectedIndices.Contains($i)) { "[*]"
                } else { "[ ]"
                }
                $pointer   = if ($i -eq $currentIndex) { " > "
                } else { "   "
                }

                [Console]::Write("$esc[2K`r")

                if ($i -eq $currentIndex) {
                    Write-Host "$pointer$isChecked $($Options[$i])" -ForegroundColor Black -BackgroundColor White
                } elseif ($selectedIndices.Contains($i)) {
                    Write-Host "$pointer$isChecked $($Options[$i])" -ForegroundColor Green
                } else {
                    Write-Host "$pointer$isChecked $($Options[$i])" -ForegroundColor Gray
                }
            }

            $key = [Console]::ReadKey($true)

            switch ($key.Key) {
                'UpArrow' { $currentIndex = ($currentIndex - 1 + $total) % $total }
                'DownArrow' { $currentIndex = ($currentIndex + 1) % $total }
                'Spacebar' {
                    if ($selectedIndices.Contains($currentIndex)) {
                        [void]$selectedIndices.Remove($currentIndex)
                    } else {
                        [void]$selectedIndices.Add($currentIndex)
                    }
                }
                'A' { 0..($total - 1) | ForEach-Object { [void]$selectedIndices.Add($_) } }
                'C' { $selectedIndices.Clear() }
                'Escape' { return @() }
                'Enter' {
                    # Wipe interactive menu
                    [Console]::Write("$esc[${total}A")
                    for ($i = 0; $i -lt $total; $i++) {
                        [Console]::Write("$esc[2K`r`n")
                    }
                    [Console]::Write("$esc[${total}A$esc[2K`r")

                    $picked = @($selectedIndices | Sort-Object | ForEach-Object { $Options[$_] })
                    $summary = if ($picked.Count -gt 0) { $picked -join ';'
                    } else { "(none)"
                    }
                    Write-Host "Selected: $summary" -ForegroundColor Green
                    return $picked
                }
            }
        }
    } finally {
        [Console]::CursorVisible = $true
    }
}

#endregion

#region Account and Active Directory utilities

function Resolve-GroupType {
    param(
        [Parameter(Mandatory)]
        [string]$Group
    )

    foreach ($groupType in $script:GroupMetadata.Keys) {
        foreach ($pattern in $script:GroupMetadata[$groupType].Patterns) {
            if ($Group -like $pattern) {
                return $groupType
            }
        }
    }

    return $null
}

function Set-Groups([array]$Groups) {
    if (-not $groups) { return @([GroupType]::Local)
    }

    $resolved = foreach ($g in $groups) {
        $type = Resolve-GroupType $g
        if ($null -ne $type) {
            $type
        }
    }
    $resolved = ($resolved | Sort-Object -Unique)

    $exclusive = $resolved |
        Where-Object {
            $script:GroupMetadata[$_].Exclusive
        } |
        Sort-Object {
            $script:GroupMetadata[$_].Priority
        } -Descending |
        Select-Object -First 1

    if ($null -ne $exclusive) {
        return @($exclusive)
    }
    return @(
        [GroupType]::Local
        $resolved
    ) | Select-Object -unique
}

function Get-UserFullName([string]$UserName, [string]$FullName) {
    if ([string]::IsNullOrWhiteSpace($FullName) -and -not [string]::IsNullOrWhiteSpace($UserName)) {
        $searcher = [System.DirectoryServices.DirectorySearcher]::new()
        $searcher.Filter = "(&(objectCategory=person)(objectClass=user)(sAMAccountName=$([System.Security.SecurityElement]::Escape($UserName))))"
        $searcher.PropertiesToLoad.AddRange(@('displayName', 'givenName', 'sn'))

        $result = $searcher.FindOne()
        if ($result) {
            $props = $result.Properties
            if ($props.Contains('displayName') -and -not [string]::IsNullOrWhiteSpace($props['displayName'][0])) {
                return $props['displayName'][0]
            }

            $first = if ($props.Contains('givenName')) {
                $props['givenName'][0]
            } else { '' }

            $last  = if ($props.Contains('sn')) {
                $props['sn'][0]
            } else { '' }

            $combined = "$first $last".Trim()

            if (-not [string]::IsNullOrWhiteSpace($combined)) { return $combined }
        }
    }

    return $FullName
}

function Find-ADComputerMatch {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$SearchTerm
    )

    $searcher = [System.DirectoryServices.DirectorySearcher]::new()
    $cleanTerm = [System.Security.SecurityElement]::Escape($SearchTerm.Trim())
    $searcher.Filter = "(&(objectCategory=computer)(|(name=$cleanTerm)(sAMAccountName=$cleanTerm*)(name=*$cleanTerm*)))"
    $searcher.PropertiesToLoad.AddRange(@('name', 'dNSHostName', 'operatingSystem'))

    $results = @($searcher.FindAll())
    $pMatches = foreach ($res in $results) {
        $props = $res.Properties
        [PSCustomObject]@{
            Name            = if ($props.Contains('name')) { $props['name'][0] } else { '' }
            DnsHostName     = if ($props.Contains('dnshostname')) { $props['dnshostname'][0] } else { '' }
            OperatingSystem = if ($props.Contains('operatingsystem')) { $props['operatingsystem'][0] } else { '' }
            DisplayText     = "$($props['name'][0]) ($($props['operatingsystem'][0]))"
        }
    }

    return $pMatches
}

function Find-ADUserMatch {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$SearchTerm
    )

    $searcher = [System.DirectoryServices.DirectorySearcher]::new()
    $cleanTerm = [System.Security.SecurityElement]::Escape($SearchTerm.Trim())
    $searcher.Filter = "(&(objectCategory=person)(objectClass=user)(|(sAMAccountName=$cleanTerm)(sAMAccountName=*$cleanTerm*)(displayName=*$cleanTerm*)(mail=*$cleanTerm*)))"
    $searcher.PropertiesToLoad.AddRange(@('sAMAccountName', 'displayName', 'givenName', 'sn', 'mail'))

    $results = @($searcher.FindAll())
    $pMatches = foreach ($res in $results) {
        $props = $res.Properties
        $first = if ($props.Contains('givenName')) { $props['givenName'][0] } else { '' }
        $last  = if ($props.Contains('sn')) { $props['sn'][0] } else { '' }
        $combined = "$first $last".Trim()

        $resolvedName = if ($props.Contains('displayName') -and -not [string]::IsNullOrWhiteSpace($props['displayName'][0])) {
            $props['displayName'][0]
        } elseif (-not [string]::IsNullOrWhiteSpace($combined)) {
            $combined
        } else { '' }

        $sam = if ($props.Contains('samaccountname')) { $props['samaccountname'][0]
        } else { '' }

        [PSCustomObject]@{
            UserName    = $sam
            FullName    = $resolvedName
            Email       = if ($props.Contains('mail')) { $props['mail'][0] } else { '' }
            DisplayText = "$sam - $resolvedName"
        }
    }

    return $pMatches
}

#endregion

#region Runtime configuration

# Supported names are mapped to existing implementations, never invoked as arbitrary commands.
$script:DeploymentTaskCatalog = @{
    Windows = @{
        Provisioning = @('Users', 'PasswordExpiry', 'Groups', 'BitLocker')
        Scheduled = @('LogArchiver', 'PostDeploy')
        PostDeployment = @('UserRights')
    }
    Linux = @{ Provisioning = @('CreateDirectory', 'Luks', 'AddUsers') }
}

function Test-DeploymentTaskPlan {
    [CmdletBinding()]
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Plan)
    foreach ($platform in $Plan.Keys) {
        if (-not $script:DeploymentTaskCatalog.ContainsKey($platform)) { throw "Unknown deployment platform '$platform'." }
    }
    foreach ($platform in $script:DeploymentTaskCatalog.Keys) {
        if (-not $Plan.Contains($platform) -or $Plan[$platform] -isnot [System.Collections.IDictionary]) {
            throw "DeploymentTasks.$platform must be a task-phase dictionary."
        }
        foreach ($phase in $Plan[$platform].Keys) {
            if (-not $script:DeploymentTaskCatalog[$platform].ContainsKey($phase)) { throw "Unknown deployment phase '$platform.$phase'." }
        }
        foreach ($phase in $script:DeploymentTaskCatalog[$platform].Keys) {
            if (-not $Plan[$platform].Contains($phase) -or $null -eq $Plan[$platform][$phase]) {
                throw "DeploymentTasks.$platform.$phase must be a list (use @() to disable all tasks)."
            }
            $seen = @{}
            foreach ($task in @($Plan[$platform][$phase])) {
                if ($task -isnot [string] -or $task -notin $script:DeploymentTaskCatalog[$platform][$phase]) {
                    throw "Unknown deployment task '$task' in $platform.$phase."
                }
                if ($seen.ContainsKey($task)) { throw "Duplicate deployment task '$task' in $platform.$phase." }
                $seen[$task] = $true
            }
        }
    }
}

function Get-DeploymentTaskSelection {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Platform, [Parameter(Mandatory)][string]$Phase)
    Test-DeploymentTaskPlan -Plan $script:Config.DeploymentTasks
    if (-not $script:DeploymentTaskCatalog.ContainsKey($Platform) -or
        -not $script:DeploymentTaskCatalog[$Platform].ContainsKey($Phase)) {
        throw "Unknown deployment phase '$Platform.$Phase'."
    }
    # Keep dependency order stable while allowing any supported task to be omitted.
    $script:DeploymentTaskCatalog[$Platform][$Phase] |
        Where-Object { $_ -in @($script:Config.DeploymentTasks[$Platform][$Phase]) }
}

function Set-MobileConfig {
    <#
.SYNOPSIS
Apply configuration overrides and recompute derived paths.
.DESCRIPTION
Direct module calls use module defaults until you apply overrides. Mobiles.ps1 and
Initialize-Mobiles.ps1 load cfg.psd1 automatically, then apply their ConfigOverride.
Use this command to apply a site file when calling functions directly. DeploymentTasks
overrides replace the whole task plan; provide every platform/phase dictionary.
.PARAMETER Overrides
Hashtable of supported configuration keys. Unknown keys and invalid task plans are rejected.
.EXAMPLE
Set-MobileConfig -Overrides (Import-PowerShellDataFile .\cfg.psd1)
Apply the site file for direct module use.
.EXAMPLE
Set-MobileConfig -Overrides @{ nfsHomeRoot = 'C:\MobileAdmin' }
Recompute descendant paths unless explicitly overridden.
#>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Overrides)

    $merged = @{}
    foreach ($property in $script:Config.PSObject.Properties) {
        $merged[$property.Name] = $property.Value
    }
    foreach ($key in $Overrides.Keys) {
        if (-not $merged.ContainsKey($key)) { throw "Unknown mobile configuration key '$key'." }
        if ($key -eq 'DeploymentTasks') {
            Test-DeploymentTaskPlan -Plan $Overrides[$key]
        } elseif ([string]::IsNullOrWhiteSpace([string]$Overrides[$key])) {
            throw "Mobile configuration '$key' cannot be empty."
        }
        $merged[$key] = $Overrides[$key]
    }

    # Recompute descendants only when their parent changed; explicit paths win.
    if ($Overrides.ContainsKey('nfsHomeRoot')) {
        if (-not $Overrides.ContainsKey('NfsHome')) {
            $merged.NfsHome = Join-Path $merged.nfsHomeRoot $env:USERNAME
        }
        if (-not $Overrides.ContainsKey('MobileRoot')) {
            $merged.MobileRoot = Join-Path $merged.nfsHomeRoot '.mobiles'
        }
    }
    if ($Overrides.ContainsKey('nfsHomeRoot') -or $Overrides.ContainsKey('MobileRoot')) {
        foreach ($child in @{ MobileEntries = 'entries'; mobileDefaultUsers = '.default'; MobileDump = '.dump'; MobileDeployments = '.deployments' }.GetEnumerator()) {
            if (-not $Overrides.ContainsKey($child.Key)) {
                $merged[$child.Key] = Join-Path $merged.MobileRoot $child.Value
            }
        }
    }
    if ($Overrides.ContainsKey('nfsHomeRoot') -or $Overrides.ContainsKey('NfsHome') -or $Overrides.ContainsKey('SshKeyName')) {
        if (-not $Overrides.ContainsKey('SSHKeyPath')) {
            $merged.SSHKeyPath = Join-Path (Join-Path $merged.NfsHome '.ssh') $merged.SshKeyName
        }
    }
    $parsedGuid = [guid]::Empty
    if (-not [guid]::TryParse([string]$merged.GpoID, [ref]$parsedGuid)) {
        throw 'GpoID must be a valid GUID.'
    }
    $script:Config = [PSCustomObject]$merged
}

#endregion

#region Credential collection and keytabs

function Get-UserCreds {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$MobileName,
        [Parameter(Mandatory = $true)][array]$AllUsers,
        [Parameter(Mandatory = $true)][string]$mobileDumpPath
    )
    foreach ($bName in ($allUsers.BaseName | Sort-Object -Unique)) {
        $PwFile = Join-Path  $mobileDumpPath $bName
        if ( ! (Test-Path $PwFile )) {  continue }

        $content = Unprotect-CmsMessage -Path  $PwFile
        foreach ($line in ( $content -split '\r?\n')) {
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            $timestamp, $username, $pw = $line -split ':',3
            $uObject = $allUsers | Where-Object Name -eq $username | Select-Object -First 1
            if ($null -eq $uObject) { Write-Warning "[!] No matching user for $username with user: $bName" ; continue }
            $uObject.Password = ConvertTo-SecureString -AsPlainText -Force $pw
            $uObject.LinuxPassword = [Sha512Crypt]::Crypt($pw)
            $uObject.MustChangePassword = $false
        }
    }


    $pw = $null
    [System.GC]::Collect()
    return $AllUsers
}

function Get-MobileDomainController {
    [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain().FindDomainController(
        [System.DirectoryServices.ActiveDirectory.LocatorOptions]::WriteableRequired).Name
}

function Get-MobileKeytabAccount([string]$DomainController, [string]$Principal) {
    # LDAP only: no ActiveDirectory module, and no change to the account/password.
    $domain = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain().Name
    $root = [System.DirectoryServices.DirectoryEntry]::new("LDAP://$DomainController/RootDSE")
    $entry = $null; $searcher = $null; $searchRoot = $null; $found = $null; $identity = $null
    try {
        if ($Principal) {
            $searchRoot = [System.DirectoryServices.DirectoryEntry]::new("LDAP://$DomainController/$($root.psbase.Properties['defaultNamingContext'][0])")
            $searcher = [System.DirectoryServices.DirectorySearcher]::new($searchRoot)
            # Principal validation in the resolver excludes LDAP filter metacharacters.
            $name, $realm = $Principal -split '@', 2
            $accountFilter = if ($realm -ieq $domain) { "(|(userPrincipalName=$Principal)(sAMAccountName=$name))" }
            else { "(userPrincipalName=$Principal)" }
            $searcher.Filter = "(&(objectCategory=person)(objectClass=user)$accountFilter)"
            $searcher.PropertiesToLoad.AddRange(@('sAMAccountName', 'objectClass', 'msDS-KeyVersionNumber'))
            $found = $searcher.FindAll()
            if ($found.Count -ne 1) { throw "Expected one domain account for '$Principal' on $DomainController; found $($found.Count)." }
            $entry = $found[0].GetDirectoryEntry()
            [void]$entry.psbase.RefreshCache(@('sAMAccountName','objectClass','msDS-KeyVersionNumber'))
        } else {
            $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
            $sid = $identity.User
            $bytes = [byte[]]::new($sid.BinaryLength)
            $sid.GetBinaryForm($bytes, 0)
            # ADSI SID binding requires hex bytes, without LDAP-filter backslashes.
            $sidHex = [BitConverter]::ToString($bytes).Replace('-', '')
            $entry = [System.DirectoryServices.DirectoryEntry]::new("LDAP://$DomainController/<SID=$sidHex>")
            [void]$entry.psbase.RefreshCache(@('sAMAccountName','objectClass','msDS-KeyVersionNumber'))
        }
        $name = [string]$entry.psbase.Properties['sAMAccountName'][0]
        $classes = @($entry.psbase.Properties['objectClass'])
        if (-not $name -or $name.EndsWith('$') -or 'user' -notin $classes -or 'computer' -in $classes) {
            throw 'Keytab generation requires one domain user account, not a computer or service principal.'
        }
        $version = [uint32]0
        if (-not [uint32]::TryParse([string]$entry.psbase.Properties['msDS-KeyVersionNumber'][0], [ref]$version) -or $version -eq 0) {
            throw 'AD did not return a current key version for the domain user.'
        }
        # Use the actual AD domain as the Kerberos realm, including accounts with alternate UPN suffixes.
        [pscustomobject]@{ Principal="$name@$($domain.ToUpperInvariant())"; Kvno=$version }
    } finally {
        if ($entry) { $entry.psbase.Dispose() }
        if ($identity) { $identity.Dispose() }
        if ($null -ne $found) { $found.Dispose() }
        if ($searcher) { $searcher.Dispose() }
        if ($searchRoot) { $searchRoot.psbase.Dispose() }
        $root.psbase.Dispose()
    }
}

function Resolve-LinuxDisjoinKeytab([string]$Keytab, [string]$Principal) {
    if ($Principal -and $Principal -notmatch '^[A-Za-z0-9._/-]+@[A-Za-z0-9.-]+$') {
        throw 'Supply a Kerberos principal in user@REALM form.'
    }
    if ($Keytab -and $Keytab -notmatch '^[A-Za-z0-9+/]+={0,2}$') { throw 'Invalid base64 keytab.' }
    # A prepared keytab with an explicit principal needs no AD discovery or password.
    if ($Keytab -and $Principal) { return [pscustomobject]@{ Keytab=$Keytab; Principal=$Principal } }
    $domainController = Get-MobileDomainController
    $account = Get-MobileKeytabAccount -DomainController $domainController -Principal $Principal
    $Principal = $account.Principal
    if ($Principal -notmatch '^[A-Za-z0-9._/-]+@[A-Za-z0-9.-]+$') { throw 'AD returned an unsupported Kerberos principal.' }
    if (-not $Keytab) {
        $secretPass = Read-Host -AsSecureString -Prompt "Domain password for $Principal"
        try {
            if (-not $secretPass -or $secretPass.Length -eq 0) { throw 'Domain password cannot be empty.' }
            $Keytab = New-KeytabBase64 -DomainController $domainController `
                -Principal $Principal -SecurePassword $secretPass
            if ($Keytab -notmatch '^[A-Za-z0-9+/]+={0,2}$') { throw 'Keytab generation did not return valid base64.' }
        } finally {
            if ($secretPass) { $secretPass.Dispose() }
            $secretPass = $null
        }
    }
    [pscustomobject]@{ Keytab=$Keytab; Principal=$Principal }
}

function New-KeytabBase64 {
    <#
.SYNOPSIS
Generate a domain-user keytab without deploying or leaving the domain.
.DESCRIPTION
Reads account identity and KVNO from AD, obtains AES salt/iterations from the KDC,
and returns only base64 keytab content. No account password is changed. LDAP and
TCP 88 access to the DC are required; ktpass, WinRM and AD/GPO modules are not used.
Capture the result in a variable: it is a credential and must not be logged.
Generation does not verify the password. Test the resulting file with Centrify kinit
and the same principal before relying on it. See KEYTAB.md for the authentication-only
workflow, isolated ticket cache, and cleanup. No mobile definition/setup is required.
.PARAMETER DomainController
Optional DC hostname. Discovered in the current domain when omitted.
.PARAMETER SecurePassword
Password for the selected account. Prompted securely when omitted. Caller-owned
SecureStrings remain valid; only a password collected by this function is disposed.
.PARAMETER Principal
Optional user@REALM. Defaults to the current domain user; AD supplies the canonical
sAMAccountName@DNS-DOMAIN principal. Verbose output shows the selected identity/DC/KVNO.
.PARAMETER Crypto
AES256-SHA1 by default; AES128-SHA1 is also supported if advertised by the KDC.
.EXAMPLE
$keytab = New-KeytabBase64 -Verbose
Discover the current account/DC, prompt for its password and capture the credential.
.EXAMPLE
$keytab = New-KeytabBase64 -Principal 'deployer@EXAMPLE.COM'
Generate for another domain user without deploying a mobile.
.EXAMPLE
[IO.File]::WriteAllBytes((Join-Path $env:LOCALAPPDATA 'leave-test.keytab'), [Convert]::FromBase64String($keytab))
Write captured content to a protected user-profile location for an authentication-only test.
#>
    [CmdletBinding()]
    param(
        [string]$DomainController,
        [System.Security.SecureString]$SecurePassword,
        [ValidatePattern('^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+$')][string]$Principal,
        [ValidateSet('AES256-SHA1', 'AES128-SHA1')][string]$Crypto = 'AES256-SHA1'
    )
    if (-not $DomainController) { $DomainController = Get-MobileDomainController }
    $account = Get-MobileKeytabAccount -DomainController $DomainController -Principal $Principal
    Write-Verbose "Keytab account: $($account.Principal); DC: $DomainController; KVNO: $($account.Kvno); Crypto: $Crypto"
    $ownsPassword = $null -eq $SecurePassword
    try {
        if ($ownsPassword) { $SecurePassword = Read-Host -AsSecureString -Prompt "Domain password for $($account.Principal)" }
        if (-not $SecurePassword -or $SecurePassword.Length -eq 0) { throw 'Domain password cannot be empty.' }
        if (-not ('MobileKerberos.Keytab' -as [type])) {
            Add-Type -Path (Join-Path $PSScriptRoot 'Support/KerberosKeytab.cs'),
            (Join-Path $PSScriptRoot 'Support/KerberosKdc.cs') -ErrorAction Stop
        }
        $enctype = if ($Crypto -eq 'AES256-SHA1') { 18 } else { 17 }
        $keyInfo = Get-MobileKerberosKeyInfo -DomainController $DomainController -Principal $account.Principal -Enctype $enctype
        [MobileKerberos.Keytab]::CreateBase64($SecurePassword, $account.Principal, $account.Kvno,
            $enctype, $keyInfo.Salt, $keyInfo.Iterations)
    } finally {
        if ($ownsPassword -and $SecurePassword) { $SecurePassword.Dispose() }
    }
}

function Get-MobileKerberosKeyInfo([string]$DomainController, [string]$Principal, [int]$Enctype) {
    # The AS-REQ contains account/realm/enctype only: no password, key or encrypted timestamp.
    [MobileKerberos.Kdc]::Query($DomainController, $Principal, $Enctype)
}

#endregion

#region Group Policy

function Get-MobileGpoPermissionContext([string]$GpoID) {
    $id = ([guid]$GpoID).ToString('B').ToUpperInvariant()
    $server = Get-MobileDomainController
    $root = [System.DirectoryServices.DirectoryEntry]::new("LDAP://$server/RootDSE")
    $entry = $null
    try {
        $namingContext = [string]$root.psbase.Properties['defaultNamingContext'][0]
        $entry = [System.DirectoryServices.DirectoryEntry]::new("LDAP://$server/CN=$id,CN=Policies,CN=System,$namingContext")
        # Request/write only the DACL. Do not require owner/SACL privileges.
        $entry.psbase.Options.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl
        $entry.psbase.RefreshCache(@('nTSecurityDescriptor')) # Force a real bind; Path alone proves nothing.
        [pscustomobject]@{
            Entry=$entry; Id=$id; Server=$server
            Domain=[System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain().Name
        }
    } catch {
        if ($entry) { $entry.psbase.Dispose() }
        throw
    } finally { $root.psbase.Dispose() }
}

function Resolve-MobileGpoUserSid([string]$Domain, [string]$UserName) {
    ([System.Security.Principal.NTAccount]::new($Domain, $UserName)).Translate([System.Security.Principal.SecurityIdentifier])
}

function New-MobileGpoAccessRule($Sid, [switch]$Apply) {
    if ($Apply) {
        [System.DirectoryServices.ActiveDirectoryAccessRule]::new($Sid,
            [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
            [System.Security.AccessControl.AccessControlType]::Allow,
            [guid]'edacfc86-b327-11d2-9701-00c04fd91ab0')
    } else {
        [System.DirectoryServices.ActiveDirectoryAccessRule]::new($Sid,
            [System.DirectoryServices.ActiveDirectoryRights]::GenericRead,
            [System.Security.AccessControl.AccessControlType]::Allow)
    }
}

function Get-MobileGpoUserPermission([array]$Rules, [string]$Sid) {
    $readMask = [int][System.DirectoryServices.ActiveDirectoryRights]::GenericRead
    $applyMask = [int][System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight
    $read = 0; $denyRead = 0; $apply = $false; $denyApply = $false
    foreach ($rule in $Rules) {
        if ($rule.IdentityReference.Value -ne $Sid -or
            ([int]$rule.PropagationFlags -band 2)) { continue } # InheritOnly does not apply to the GPO itself.
        $rights = [int]$rule.ActiveDirectoryRights
        $isRead = if ($rule.ObjectType -eq [guid]::Empty) { $rights -band $readMask } else { 0 }
        $isApply = ($rights -band $applyMask) -ne 0 -and $rule.ObjectType -in @(
            [guid]::Empty, [guid]'edacfc86-b327-11d2-9701-00c04fd91ab0')
        if ($rule.AccessControlType -eq 'Allow') { $read = $read -bor $isRead; $apply = $apply -or $isApply }
        else { $denyRead = $denyRead -bor $isRead; $denyApply = $denyApply -or $isApply }
    }
    [pscustomobject]@{
        Read=(($read -band $readMask) -eq $readMask -and $denyRead -eq 0)
        Apply=($apply -and -not $denyApply)
        HasAllow=($read -ne 0 -or $apply)
        Denied=($denyRead -ne 0 -or $denyApply)
    }
}

function Set-MobileGpoPermission {
    <#
.SYNOPSIS
Grant or remove user read/apply access to the configured GPO.
.DESCRIPTION
Changes AD permissions, not GPO script content. -Add uses expanded user base names;
-Remove uses users explicitly listed in the mobile. -Remove -Force is broader: it
removes non-protected read/apply entries regardless of mobile membership, retaining
the implementation's protected administrative/system entries. It does not republish
policy files or force endpoint Group Policy refresh. Uses System.DirectoryServices
without AD/GroupPolicy modules. Shows each SID and the saved Read/Apply permissions;
unresolved users, failed writes, and failed verification terminate the operation.
Verification checks direct SID rules, including inherited/deny ACEs, not group-token
effective access, GPO links, WMI filters or SYSVOL permissions.
.PARAMETER MobileName
Definition supplying the target users.
.PARAMETER GpoID
GPO identifier; normally set through configuration.
.PARAMETER Add
Grant read/apply access. Mutually exclusive with Remove.
.PARAMETER Remove
Remove read/apply access for definition users.
.PARAMETER Force
Only with Remove: broadly remove non-protected read/apply entries. Review existing GPO security first.
.EXAMPLE
Set-MobileGpoPermission -MobileName Tmobile -Add
Grant access.
.EXAMPLE
Set-MobileGpoPermission -MobileName Tmobile -Remove
Remove this definition's user access without the broader Force operation.
#>
    [CmdletBinding(DefaultParameterSetName = 'Add')]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$MobileName,

        [Parameter()]
        [string]$GpoID = $script:Config.GpoID,

        [Parameter(Mandatory = $true, ParameterSetName = 'Add')]
        [switch]$Add,

        [Parameter(Mandatory = $true, ParameterSetName = 'Remove')]
        [switch]$Remove,

        [Parameter(ParameterSetName = 'Remove')]
        [switch]$Force
    )

    $context = Get-MobileGpoPermissionContext $GpoID
    $gpoEntry = $context.Entry
    try {
        $secDesc = $gpoEntry.psbase.ObjectSecurity
        $applyGpoGuid = [guid]'edacfc86-b327-11d2-9701-00c04fd91ab0'
        $readRightsMask = [int][System.DirectoryServices.ActiveDirectoryRights]::GenericRead
        $applyRightsMask = [int][System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight

        $rules = @($secDesc.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))
        if ($Force) {
            # Force also verifies every affected SID, including users outside this mobile.
            $targets = @($rules | Where-Object {
                    $_.AccessControlType -eq 'Allow' -and
                    $_.IdentityReference.Value -notmatch '^S-1-5-(18|19|20|32-544)$|-(512|516|519)$'
                } | ForEach-Object { $_.IdentityReference } | Sort-Object Value -Unique | ForEach-Object {
                    [pscustomobject]@{ User=$_.Value; Sid=$_ }
                })
        } else {
            $mobileData = Get-MobileData -MobileName $MobileName
            $names = if ($Add) { $mobileData.AllUsers.BaseName } else { $mobileData.MobileUsers.UserName }
            # Resolve every target before changing anything. Lookup failures must not look like success.
            $targets = @(foreach ($name in ($names | Sort-Object -Unique)) {
                    if ([string]::IsNullOrWhiteSpace($name)) { throw 'GPO target username cannot be blank.' }
                    try { $sid = Resolve-MobileGpoUserSid -Domain $context.Domain -UserName $name }
                    catch { throw "Could not resolve domain user '$name': $($_.Exception.Message)" }
                    [pscustomobject]@{ User=$name; Sid=$sid }
                })
            if (-not $targets.Count) { throw 'The mobile contains no domain users to update.' }
        }

        if ($Remove) {
            foreach ($rule in $rules) {
                if ($rule.AccessControlType -ne 'Allow') { continue }
                $sid = $rule.IdentityReference.Value
                if ($Force) {
                    # Retain the existing protected administrative/system identities.
                    if ($sid -match '^S-1-5-(18|19|20|32-544)$|-(512|516|519)$') { continue }
                } elseif ($sid -notin @($targets.Sid.Value)) { continue }
                $read = $rule.ObjectType -eq [guid]::Empty -and ([int]$rule.ActiveDirectoryRights -band $readRightsMask) -ne 0
                $apply = ([int]$rule.ActiveDirectoryRights -band $applyRightsMask) -ne 0 -and
                $rule.ObjectType -in @([guid]::Empty, $applyGpoGuid)
                if ($read -or $apply) { $secDesc.RemoveAccessRuleSpecific($rule) | Out-Null }
            }
        } else {
            foreach ($target in $targets) {
                $secDesc.AddAccessRule((New-MobileGpoAccessRule -Sid $target.Sid))
                $secDesc.AddAccessRule((New-MobileGpoAccessRule -Sid $target.Sid -Apply))
            }
        }

        $gpoEntry.psbase.ObjectSecurity = $secDesc
        $gpoEntry.psbase.CommitChanges()
        # Full refresh also invalidates .NET's managed ObjectSecurity cache.
        # Stay on this writable DC to avoid replication-dependent verification.
        $gpoEntry.psbase.RefreshCache()
        $rules = @($gpoEntry.psbase.ObjectSecurity.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
        $results = @(foreach ($target in $targets) {
                $state = Get-MobileGpoUserPermission -Rules $rules -Sid $target.Sid.Value
                [pscustomobject]@{
                    User=$target.User; SID=$target.Sid.Value; Read=$state.Read; Apply=$state.Apply; Denied=$state.Denied
                    Success=if ($Add) { $state.Read -and $state.Apply } else { -not $state.HasAllow }
                }
            })
        $results | Format-Table -AutoSize | Out-Host
        $failed = @($results | Where-Object { -not $_.Success })
        if ($failed.Count) {
            throw "GPO permission verification failed on $($context.Server) for: $($failed.User -join ', '). Check the GPO ACL, including inherited/deny permissions."
        }
        Write-Host "[+] GPO $($context.Id) permissions verified on $($context.Server) ($($PSCmdlet.ParameterSetName))." -ForegroundColor Green
    } finally { $gpoEntry.psbase.Dispose() }

}

#endregion

#region Environment prerequisites

# Registration checks existing assets; provisioning is an explicit administrator operation.
function Assert-MobileEnvironment([switch]$Linux) {
    $missing = [System.Collections.Generic.List[string]]::new()
    foreach ($name in @('NfsHome', 'AdminRoot', 'MobileDump', 'MobileEntries')) {
        $path = [string]$script:Config.$name
        if ([string]::IsNullOrWhiteSpace($path) -or -not (Test-Path -LiteralPath $path -PathType Container)) {
            $missing.Add("$name directory: $path")
        }
    }
    if ($Linux -and ([string]::IsNullOrWhiteSpace($script:Config.SSHKeyPath) -or
            -not (Test-Path -LiteralPath $script:Config.SSHKeyPath -PathType Leaf))) {
        $missing.Add("SSH private key: $($script:Config.SSHKeyPath)")
    }
    $certName = if ($script:Config.CertName) { $script:Config.CertName } else { 'MobileDeployer' }
    try {
        $cert = Get-ChildItem -Path Cert:\CurrentUser\My -ErrorAction Stop |
            Where-Object { $_.Subject -like "*$certName*" -and $_.HasPrivateKey } | Select-Object -First 1
        if (-not $cert) { $missing.Add("Deployer certificate with private key: $certName") }
    } catch { $missing.Add("Cannot read deployer certificate store: $($_.Exception.Message)") }
    if ($missing.Count) {
        throw ("Mobile setup is incomplete. Ask an administrator to run Initialize-Mobiles.ps1. Missing prerequisites: " + ($missing -join '; '))
    }
}

#endregion

#region Mobile definitions

function Get-MobileData {
    <#
.SYNOPSIS
Read mobile definitions and expand configured account roles.
.DESCRIPTION
Omit MobileName to enumerate available definitions/defaults. A named mobile returns
Windows/Linux host lists, users and expanded local account roles. It does not contact
hosts or create accounts. Returned account data can contain credential material;
avoid exporting the complete object to a public log.
.PARAMETER MobileName
Definition name, or omit to enumerate mobiles.
.PARAMETER defaultUserpath
Shared default-user CSV file or directory.
.PARAMETER mobileEntriesPath
Directory containing mobile definitions.
.PARAMETER fallbackPass
Fallback account password used while expanding definitions; normally set through configuration.
.EXAMPLE
Get-MobileData -MobileName Tmobile | Select-Object Windows, Linux, MobileUsers
Inspect hosts and definition users without displaying expanded credential fields.
#>
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)]
        [string]$MobileName,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$defaultUserpath = $Script:Config.mobileDefaultUsers,
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$mobileEntriesPath = $Script:Config.MobileEntries,
        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$fallbackPass = $Script:Config.fallbackPass

    )




    $userPathExists = if (-not [string]::IsNullOrWhiteSpace($defaultUserpath)) {
        Test-Path $defaultUserpath
    } else {
        $false
    }
    $mobileEntriesExist = if (-not [string]::IsNullOrWhiteSpace($mobileEntriesPath)) {
        Test-Path $mobileEntriesPath
    } else {
        $false
    }

    Write-Debug "@
    =====
    Function = Get-MobileData
    [MobileName] = $mobileName
    [defaultUserPath] = $defaultUserpath  ; Path Exists = $($userPathExists)
    [MobileEntriesPath] = $mobileEntriesPath ; Path Exists = $ $mobileEntriesExist)
    =====
 @"

    if (-not $userPathExists -or -not $mobileEntriesExist) {
        Write-Error "[!] Ensure proper directory setup"
        Write-Warning "--- ${defaultUserPath}:${userPathExists}"
        Write-Warning "--- ${mobileEntriesPath}:${mobileEntriesExist}"
        throw "Mobile definition directories are unavailable."
    }

    $result = [PsCustomObject]@{
        AllMobiles   = @()
        MobileUsers  = @()
        DefaultUsers = @()
        AllUsers     = @()
        Linux        = @()
        Windows      = @()
    }

    if (Test-Path $mobileEntriesPath) {
        $result.AllMobiles = Get-ChildItem -Path $mobileEntriesPath  |
            Select-Object -ExpandProperty BaseName -Unique
    }

    if ([string]::IsNullOrWhiteSpace($MobileName)) {
        return [PSCustomObject]$result
    }
    if ($MobileName -notmatch '^[a-zA-Z0-9][a-zA-Z0-9_.-]*$' -or $MobileName.EndsWith('.')) {
        throw 'Mobile name must be a simple filename using letters, digits, dots, underscores, or hyphens.'
    }
    ## Default users
    $result.DefaultUsers = @(Get-MobileDefaultUsers $defaultUserpath)
    Write-Debug " default user parsing: $($result.DefaultUsers)"


    ## Actual Mobile Data
    $path = Join-Path $mobileEntriesPath $MobileName

    $currentSection = $null
    $sections = @{}

    foreach ($line in Get-Content $path) {
        $trimmed = $line.Trim()

        if (
            [string]::IsNullOrWhiteSpace($trimmed) -or
            $trimmed.StartsWith('#') -or
            $trimmed.StartsWith(';')
        ) {
            continue
        }

        if ($trimmed -match '^\[(?<Header>.+)\]$') {
            $currentSection = $Matches.Header

            if (-not $sections.ContainsKey($currentSection)) {
                $sections[$currentSection] =
                [System.Collections.Generic.List[string]]::new()
            }

            continue
        }

        if ($null -ne $currentSection) {
            $sections[$currentSection].Add($trimmed)
        }
    }

    if ($sections.ContainsKey('users')) {
        $result.MobileUsers = @( $sections['users'] |
                ConvertFrom-Csv | ForEach-Object {
                    [PSCustomObject]@{
                        Username = $_.username
                        Groups   = if ($_.groups) { $_.groups -split ';' } else { @() }
                        Name = if ($_.fullname) { $_.fullname } else { $_.name }
                    }
                }
        )
    }

    if ($sections.ContainsKey('Windows')) { $result.Windows = @($sections['Windows']) }

    if ($sections.ContainsKey('Linux')) { $result.Linux = @($sections['Linux']) }
    $tmp = @($result.DefaultUsers) + @($result.MobileUsers)

    $allUsers = [System.Collections.Generic.List[object]]::new()

    foreach ($u in $tmp) {
        if ([string]::IsNullOrWhiteSpace($u.Username)) { throw 'Mobile user rows require a username.' }
        $grps = Set-Groups $u.Groups
        Write-Debug "$($u.Username) -- $($grps)"
        foreach ($grp in $grps) {
            $meta = $Script:GroupMetadata[$grp]
            $accountName = if ($meta.Suffix) { "$($u.Username).$($meta.Suffix)" } else { $u.Username }

            $uData = [PSCustomObject]@{
                BaseName = $u.UserName
                Name     = $accountName
                GroupType = $grp
                FullName = Get-UserFullName $u.Username $u.Name
                Password = (ConvertTo-SecureString -AsPlainText -Force $fallbackPass)
                Description = "$($meta.Description)"
                LinuxName = "$($u.UserName).local"
                LinuxPassword = [sha512Crypt]::Crypt($fallbackPass)
                LinuxAccountType = $meta.LinuxAccountType
                MustChangePassword = $true
                WindowsGroups = $meta.WindowsGroups
            }

            $allUsers.Add($uData)
        }
    }
    $allUsers = $allUsers | Sort-Object Name -Unique

    $result.AllUsers = $allUsers

    [PSCustomObject]$result
}

function Write-MobileFile {
    <#
.SYNOPSIS
Write or replace a mobile definition from an object.
.DESCRIPTION
Saves Windows/Linux host sections and CSV user rows under the given MobileName.
An existing definition with that name is overwritten. This is a definition operation,
not host provisioning. The destination directory must already exist.
.PARAMETER newMobile
Object with MobileName, WindowsComputers, LinuxComputers and Users. Each user has username, groups (semicolon-separated role tags) and fullname.
.PARAMETER mobilesPath
Destination directory; defaults to configured MobileEntries.
.EXAMPLE
$mobile = [pscustomobject]@{ MobileName='Tmobile'; WindowsComputers=@('WIN01'); LinuxComputers=@('LNX01'); Users=@([pscustomobject]@{ username='alice'; groups='priv'; fullname='Alice Example' }) }
Write-MobileFile -newMobile $mobile
Write a definition programmatically. Review the name before replacing an existing file.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$newMobile,
        [Parameter(Mandatory = $false)]
        [ValidateNotNullOrEmpty()]
        [string]$mobilesPath   = $script:Config.MobileEntries
    )

    if ($newMobile.MobileName -notmatch '^[a-zA-Z0-9][a-zA-Z0-9_.-]*$' -or
        $newMobile.MobileName.EndsWith('.')) {
        throw 'Mobile name must be a simple filename using letters, digits, dots, underscores, or hyphens.'
    }
    $outPath = Join-Path $mobilesPath $newMobile.MobileName
    Write-Host "[+] Mobile getting written to $outpath"
    $lines = [System.Collections.Generic.List[string]]::new()

    # [windows]
    $lines.Add('[windows]')
    foreach ($c in $newMobile.WindowsComputers) {
        if (-not [string]::IsNullOrWhiteSpace($c)) { $lines.Add($c) }
    }

    # [linux]
    $lines.Add('[linux]')
    foreach ($c in $newMobile.LinuxComputers) {
        if (-not [string]::IsNullOrWhiteSpace($c)) { $lines.Add($c) }
    }

    # [users]
    $lines.Add('[users]')
    if (@($newMobile.Users).Count -gt 0) {
        foreach ($row in ($newMobile.Users | Select-Object username, groups, fullname | ConvertTo-Csv -NoTypeInformation)) {
            $lines.Add($row)
        }
    } else { $lines.Add('username,groups,fullname') }

    # Write out without BOM issues or extra blank lines
    [System.IO.File]::WriteAllLines($outPath, $lines)
}

function Remove-MobileDeployment {
    <#
.SYNOPSIS
Delete a saved mobile definition after finalizing the deployment.
.DESCRIPTION
Removes only the named file from configured MobileEntries. It does not contact hosts,
run check-in, remove GPO access, or delete credentials, archives or audit logs.
Complete any Unregister-Deployment and Set-MobileGpoPermission -Remove work before
removing the definition, since those commands need its user/host lists.
.PARAMETER MobileName
Existing mobile definition name. Wildcards and directory paths are not accepted.
.PARAMETER mobileEntriesPath
Definition directory; defaults to configured MobileEntries.
.EXAMPLE
Remove-MobileDeployment -MobileName Tmobile -WhatIf
Preview the exact definition file that would be deleted.
.EXAMPLE
Remove-MobileDeployment -MobileName Tmobile
Delete the saved definition; other deployment data and endpoint state are retained.
#>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, Position = 0)][string]$MobileName,
        [ValidateNotNullOrEmpty()][string]$mobileEntriesPath = $script:Config.MobileEntries
    )
    if ($MobileName -notmatch '^[a-zA-Z0-9][a-zA-Z0-9_.-]*$' -or $MobileName.EndsWith('.')) {
        throw 'Mobile name must be a simple filename using letters, digits, dots, underscores, or hyphens.'
    }
    $path = Join-Path $mobileEntriesPath $MobileName
    $file = Get-Item -LiteralPath $path -Force -ErrorAction Stop
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Mobile definition '$path' must be a regular file, not a directory or link."
    }
    if ($PSCmdlet.ShouldProcess($file.FullName, 'Remove mobile definition')) {
        Remove-Item -LiteralPath $file.FullName -ErrorAction Stop
        Write-Host "[+] Removed mobile definition: $($file.FullName)"
    }
}

function Resolve-MobileUserInput([string]$SearchTerm) {
    $matches = @(Find-ADUserMatch -SearchTerm $SearchTerm)
    $user = $matches | Where-Object UserName -eq $SearchTerm | Select-Object -First 1
    if (-not $user -and $matches.Count -gt 1) {
        $user = Show-TerminalSinglePicker -Title "Select user for '$SearchTerm'" -Options $matches -DisplayProperty DisplayText
    } elseif (-not $user -and $matches.Count -eq 1) {
        if ((Read-Host "Did you mean '$($matches[0].FullName)' ($($matches[0].UserName))? (y/n)") -match '^(y|yes)$') { $user = $matches[0] }
    }
    if ($user) { return [pscustomobject]@{ UserName=$user.UserName; FullName=$user.FullName } }
    if ($matches.Count) { return } # Declined/escaped a match: do not silently add the search term.
    if ((Read-Host "User '$SearchTerm' was not found in AD. Add as a non-domain user? (y/n)") -notmatch '^(y|yes)$') { return }
    [pscustomobject]@{ UserName=$SearchTerm; FullName=(Read-Host "Full name for '$SearchTerm' (optional)").Trim() }
}

function Get-MobileDefaultUsers([string]$Path) {
    foreach ($file in (Get-ChildItem -LiteralPath $Path -File -Force -ErrorAction Stop | Sort-Object Name)) {
        # Read each CSV separately so a second file's header never becomes a user row.
        foreach ($row in (Import-Csv -LiteralPath $file.FullName -Encoding UTF8 -ErrorAction Stop)) {
            if ([string]::IsNullOrWhiteSpace($row.username)) { throw "Default user row in '$($file.FullName)' has no username." }
            [pscustomobject]@{
                UserName=$row.username; Groups=@($row.groups -split ';' | Where-Object { $_ })
                Name=if ($row.fullname) { $row.fullname } else { $row.name }
                SourcePath=$file.FullName
            }
        }
    }
}

function Write-MobileDefaultUsers([string]$Path, [array]$Users) {
    $rows = @($Users | ForEach-Object {
        [pscustomobject]@{ username=$_.UserName; groups=($_.Groups -join ';'); fullname=$_.Name }
    })
    $directory = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $directory)) { New-Item -ItemType Directory -Path $directory -Force -ErrorAction Stop | Out-Null }
    if ($rows.Count) { $rows | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8 -ErrorAction Stop }
    else { '"username","groups","fullname"' | Set-Content -LiteralPath $Path -Encoding UTF8 -ErrorAction Stop }
}

function Add-MobileAdmins {
    <#
.SYNOPSIS
Interactively add or update the shared default-admin list.
.DESCRIPTION
Select a user and one exclusive role, Admin or ISSO. These defaults are included by
every mobile when it is read; this command does not edit mobile definitions or
provision accounts on hosts. Existing users are updated in their source CSV; new
users are appended to admins.csv when the configured defaults path is a directory.
A configured single CSV file is also supported. Other users/files are retained.
The existing role metadata produces .admin and .isso Windows names; this command
does not rename previously deployed accounts. Linux names follow the existing .local mapping.
.PARAMETER DefaultUsersPath
Shared CSV file or directory, defaulting to mobileDefaultUsers in configuration.
.EXAMPLE
Add-MobileAdmins
Review the shared defaults, then add/update users with the AD lookup and role picker.
#>
    [CmdletBinding()]
    param([ValidateNotNullOrEmpty()][string]$DefaultUsersPath = $script:Config.mobileDefaultUsers)

    $DefaultUsersPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DefaultUsersPath)
    $roles = @('Admin','ISSO') | ForEach-Object {
        $role = [GroupType]$_
        [pscustomobject]@{ Role=$_; DisplayText="$_ (.$($script:GroupMetadata[$role].Suffix))" }
    }
    $defaults = if (Test-Path -LiteralPath $DefaultUsersPath) { @(Get-MobileDefaultUsers $DefaultUsersPath) } else { @() }
    Write-Host "`nShared default admins: $DefaultUsersPath" -ForegroundColor Cyan
    foreach ($entry in $defaults) { Write-Host "  $($entry.UserName) [$($entry.Groups -join ';')] $($entry.Name)" }
    while ($true) {
        $search = (Read-Host 'Admin username/search term (Enter to finish)').Trim()
        if (-not $search) { break }
        $user = Resolve-MobileUserInput $search
        if (-not $user) { continue }
        $role = Show-TerminalSinglePicker -Title "Default role for '$($user.UserName)'" -Options $roles -DisplayProperty DisplayText
        if (-not $role) { continue }
        if ($role.Role -notin @('Admin','ISSO')) { throw 'Default admin role must be Admin or ISSO.' }

        $existing = @($defaults | Where-Object UserName -eq $user.UserName)
        if ($existing.Count -gt 1) { throw "Default user '$($user.UserName)' appears more than once; resolve those duplicates before editing." }
        $path = if ($existing) { $existing[0].SourcePath }
        elseif (Test-Path -LiteralPath $DefaultUsersPath -PathType Leaf) { $DefaultUsersPath }
        else { Join-Path $DefaultUsersPath 'admins.csv' }
        $rows = @($defaults | Where-Object { $_.SourcePath -eq $path -and $_.UserName -ne $user.UserName })
        $rows += [pscustomobject]@{ UserName=$user.UserName; Groups=@($role.Role); Name=$user.FullName }
        Write-MobileDefaultUsers -Path $path -Users $rows
        Write-Host "[+] Saved default $($role.Role): $($user.UserName) -> $path" -ForegroundColor Green
        $defaults = @(Get-MobileDefaultUsers $DefaultUsersPath)
    }
}

function Remove-MobileAdmins {
<#
.SYNOPSIS
Interactively remove users from the shared default-admin list.
.DESCRIPTION
Select one or more existing Admin/ISSO users with the terminal checklist and press
Enter to remove them. Escape or an empty selection changes nothing. All matching
admin entries are removed across the configured CSV files, including duplicates.
Other users and non-admin rows are retained; empty files keep their CSV header.
This changes the defaults used by subsequent mobile reads/deployments. It does not
change mobile definitions, GPO permissions or accounts already deployed to hosts.
No AD lookup is required.
.PARAMETER DefaultUsersPath
Shared CSV file or directory, defaulting to mobileDefaultUsers in configuration.
.EXAMPLE
Remove-MobileAdmins
Choose shared default admins to remove. Space toggles selection; Enter confirms.
#>
    [CmdletBinding()]
    param([ValidateNotNullOrEmpty()][string]$DefaultUsersPath = $script:Config.mobileDefaultUsers)

    $DefaultUsersPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DefaultUsersPath)
    if (-not (Test-Path -LiteralPath $DefaultUsersPath)) {
        Write-Host '[+] No shared default admins to remove.'
        return
    }
    $defaults = @(Get-MobileDefaultUsers $DefaultUsersPath)
    $admins = @($defaults | Where-Object {
        @($_.Groups | Where-Object { (Resolve-GroupType $_) -in @([GroupType]::Admin, [GroupType]::ISSO) }).Count -gt 0
    })
    if (-not $admins.Count) { Write-Host '[+] No shared default admins to remove.'; return }
    $names = @($admins.UserName | Sort-Object -Unique)
    $selected = @(Show-TerminalMultiPicker -Title 'Select shared default admins to remove' -Options $names)
    if (-not $selected.Count) { return }
    if (@($selected | Where-Object { $_ -notin $names }).Count) { throw 'Select an existing shared default admin.' }
    $removed = @($admins | Where-Object { $_.UserName -in $selected })
    foreach ($path in ($removed.SourcePath | Sort-Object -Unique)) {
        $remaining = @($defaults | Where-Object { $_.SourcePath -eq $path -and $_ -notin $removed })
        Write-MobileDefaultUsers -Path $path -Users $remaining
        Write-Host "[+] Removed shared defaults: $(($removed | Where-Object SourcePath -eq $path).UserName -join ', ') -> $path" -ForegroundColor Green
    }
}

function New-MobileDeployment {
    <#
.SYNOPSIS
Interactively create a mobile definition.
.DESCRIPTION
Prompts for a mobile name, AD computer matches, users and selectable roles, then writes a definition. It does not provision hosts. Requires the directory lookup/picker dependencies used by the site.
.PARAMETER mobilePath
Destination definition directory; defaults to configured MobileEntries.
.EXAMPLE
New-MobileDeployment
Build and save a definition using the interactive selectors.
#>
    [CmdletBinding()]
    param(
        [string]$mobilePath = $Script:Config.MobileEntries

    )
    $mobileName = Read-Host -Prompt "Enter a Mobile Name"
    if ([string]::IsNullOrWhiteSpace($mobileName)) {
        Write-Warning "Mobile Name cannot be empty."
        return
    }

    # Available group tags for terminal multi-select

    $availableGroups = $script:GroupMetadata.Keys | Where-Object {$Script:GroupMetadata[$_].Selectable} | ForEach-Object { $_.ToString() }

    # Computer Entry & Disambiguation
    $ResolveComputerInput = {
        param([string]$PlatformLabel)

        $collected = [System.Collections.Generic.List[string]]::new()
        Write-Host "`n=== Enter $PlatformLabel Computers ===" -ForegroundColor Cyan

        do {
            $raw = (Read-Host -Prompt "Enter $PlatformLabel host name (Enter to finish)").Trim()
            if ([string]::IsNullOrWhiteSpace($raw)) { break
            }

            $pMatches = @(Find-ADComputerMatch -SearchTerm $raw)

            # 1. Exact match
            $exact = $pMatches | Where-Object { $_.Name -ieq $raw }
            if ($exact) {
                Write-Host "Found AD Computer: $($exact.Name)" -ForegroundColor Green
                $collected.Add($exact.Name)
                continue
            }

            # 2. Ambiguous match -> Terminal single-select picker
            if ($pMatches.Count -gt 1) {
                $picked = Show-TerminalSinglePicker `
                    -Title "Multiple $PlatformLabel AD Matches for '$raw'" `
                    -Options $pMatches `
                    -DisplayProperty "DisplayText"

                if ($picked) {
                    $collected.Add($picked.Name)
                    continue
                }
            } elseif ($pMatches.Count -eq 1) {
                $confirmMatch = Read-Host -Prompt "Did you mean '$($matches[0].Name)'? (y/n)"
                if ($confirmMatch -match '^(y|yes)$') {
                    $collected.Add($pMatches[0].Name)
                    continue
                }
            }

            # 3. Not found in AD -> Manual confirmation
            Write-Warning "Host '$raw' was not found in Active Directory."
            $confirm = Read-Host -Prompt "Add '$raw' as unjoined $PlatformLabel host? (y/n)"
            if ($confirm -match '^(y|yes)$') {
                $collected.Add($raw.ToUpper())
            } else {
                Write-Host "Skipping '$raw'." -ForegroundColor Yellow
            }

        } while ($true)

        return $collected.ToArray()
    }

    # Collect Computers
    $windowsComputers = & $ResolveComputerInput -PlatformLabel "Windows"
    $linuxComputers   = & $ResolveComputerInput -PlatformLabel "Linux"

    # Collect Users
    $users = [System.Collections.Generic.List[PSCustomObject]]::new()
    Write-Host "`n=== Enter Users ===" -ForegroundColor Cyan

    do {
        $rawUser = (Read-Host -Prompt "Enter username/search term (Enter to finish)").Trim()
        if ([string]::IsNullOrWhiteSpace($rawUser)) { break
        }

        $user = Resolve-MobileUserInput $rawUser
        if (-not $user) { continue }
        $resolvedUsername = $user.UserName
        $resolvedFullName = $user.FullName

        # Terminal Multi-Select Checklist for Groups
        $pickedGroups = Show-TerminalMultiPicker `
            -Title "Select Group Tags for '$resolvedUsername' ($resolvedFullName) (local is always made)" `
            -Options $availableGroups


        $groupString = $pickedGroups -join ';'

        $users.Add([PSCustomObject]@{
                username = $resolvedUsername
                groups   = $groupString
                fullname = $resolvedFullName
            })

    } while ($true)

    $mobile = [PSCustomObject]@{
        MobileName = $mobileName
        WindowsComputers = $windowsComputers
        LinuxComputers = $linuxComputers
        Users = $users.ToArray()

    }
    # Output Structured Deployment Object
    Write-MobileFile  -NewMobile  $mobile -mobilesPath $mobilePath
}

#endregion

#region Procedure hooks and audit logs

function Get-MobileProcedureHooks {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('Check-in', 'Check-out')][string]$Procedure,
        [string]$ScriptsRoot = (Join-Path $PSScriptRoot 'Scripts')
    )
    $path = Join-Path $ScriptsRoot $Procedure
    if (-not (Test-Path -LiteralPath $path)) { return }
    foreach ($file in (Get-ChildItem -LiteralPath $path -File -ErrorAction Stop | Sort-Object Name)) {
        if ($file.Extension -notin @('.ps1', '.sh')) { continue }
        $content = [string](Get-Content -LiteralPath $file.FullName -Raw -Encoding UTF8 -ErrorAction Stop)
        $content = $content.TrimStart([char]0xFEFF)
        if ($file.Extension -eq '.sh') { $content = $content.Replace("`r`n", "`n") }
        if ($file.Extension -eq '.ps1') {
            $tokens = $null; $errors = $null
            [System.Management.Automation.Language.Parser]::ParseInput($content, [ref]$tokens, [ref]$errors) | Out-Null
            if ($errors.Count) { throw "Hook '$($file.Name)' is invalid PowerShell: $($errors.Message -join '; ')" }
        }
        $bytes = [Text.Encoding]::UTF8.GetBytes($content)
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $hash = ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant() }
        finally { $sha.Dispose() }
        [PSCustomObject]@{
            Name = $file.Name
            Platform = if ($file.Extension -eq '.ps1') { 'Windows' } else { 'Linux' }
            Sha256 = $hash
            ContentBase64 = [Convert]::ToBase64String($bytes)
        }
    }
}

function ConvertTo-MobileLogLines($Value, [string]$Prefix = '') {
    if ($null -eq $Value) { return "$($Prefix): (none)" }
    if ($Value -is [string] -or $Value -is [ValueType]) {
        $text = if ($Value -is [datetime]) { $Value.ToString('o') } else { [string]$Value }
        $parts = @($text -split '\r?\n')
        if ($parts.Count -eq 1) { return "$($Prefix): $text" }
        "$($Prefix):"
        foreach ($line in $parts) { "    $line" }
        return
    }
    if ($Value -is [System.Collections.IDictionary]) {
        if ($Value.Count -eq 0) { return "$($Prefix): (none)" }
        foreach ($key in ($Value.Keys | Sort-Object)) {
            $name = if ($Prefix) { "$Prefix.$key" } else { [string]$key }
            ConvertTo-MobileLogLines -Value $Value[$key] -Prefix $name
        }
        return
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $items = @($Value)
        if ($items.Count -eq 0) { return "$($Prefix): (none)" }
        if (@($items | Where-Object { $_ -isnot [string] -and $_ -isnot [ValueType] }).Count -eq 0) {
            return "$($Prefix): $($items -join ', ')"
        }
        for ($i = 0; $i -lt $items.Count; $i++) {
            ConvertTo-MobileLogLines -Value $items[$i] -Prefix "$Prefix[$i]"
        }
        return
    }
    $properties = @($Value.PSObject.Properties | Where-Object MemberType -in @('Property', 'NoteProperty', 'AliasProperty', 'ScriptProperty'))
    if ($properties.Count -eq 0) { return "$($Prefix): $Value" }
    foreach ($property in $properties) {
        $name = if ($Prefix) { "$Prefix.$($property.Name)" } else { $property.Name }
        ConvertTo-MobileLogLines -Value $property.Value -Prefix $name
    }
}

function Format-MobileRunEvent {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Record)
    "[$($Record.TimestampUtc)] $($Record.Procedure) | $($Record.MobileName) | $($Record.Event)"
    $data = $Record.Data
    switch ($Record.Event) {
        'RunStarted' {
            "  Run ID: $($Record.RunId)"
            "  Operator: $($data.Operator)"
        }
        'Targets' {
            foreach ($platform in @('Windows', 'Linux')) {
                $targets = @($data.$platform | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
                "  $platform targets: $(if ($targets.Count) { $targets -join ', ' } else { '(none)' })"
            }
        }
        'HookInventory' {
            if (-not $data) { '  Hooks: (none)' }
            foreach ($hook in $data) { "  $($hook.Platform) hook: $($hook.Name) | SHA-256: $($hook.Sha256)" }
        }
        'HostResult' {
            "  Host: $($data.HostName) | Platform: $($data.Platform) | Result: $(if ($data.Readiness) { $data.Readiness.ToUpperInvariant() } elseif ($data.Success) { 'SUCCESS' } else { 'FAILED' })"
            if (-not $data.Actions) { '  Actions: no results returned' }
            foreach ($action in $data.Actions) {
                "  [$($action.Status)] $($action.Category) / $($action.Name)"
                if ($null -ne $action.Details) {
                    ConvertTo-MobileLogLines -Value $action.Details -Prefix '    Details'
                }
            }
            foreach ($failure in $data.Failures) { "  ERROR: $failure" }
        }
        'RunCompleted' {
            "  Overall result: $(if ($data.Status) { $data.Status.ToUpperInvariant() } elseif ($data.Success) { 'SUCCESS' } else { 'FAILED' })"
        }
        'RunError' { "  ERROR: $($data.Message)" }
        default {
            if ($null -ne $data) { ConvertTo-MobileLogLines -Value $data -Prefix '  Data' }
        }
    }
    ''
}

function Show-MobileRunLog {
    <#
.SYNOPSIS
Display a readable deployment or scan audit log.
.DESCRIPTION
Reads .log files directly or expands .jsonl events, including nested actions and errors. This only reads saved results; it does not contact hosts or rerun tasks.
.PARAMETER Path
Path to an existing .log or .jsonl run file.
.EXAMPLE
Show-MobileRunLog -Path 'C:\Temp\.mobiles\.deployments\example.jsonl'
Render structured audit events as readable text.
#>
    [CmdletBinding()]
    param([Parameter(Mandatory, Position = 0)][string]$Path)
    if ([IO.Path]::GetExtension($Path) -eq '.log') {
        Get-Content -LiteralPath $Path -ErrorAction Stop
        return
    }
    $lineNumber = 0
    Get-Content -LiteralPath $Path -ErrorAction Stop | ForEach-Object {
        $lineNumber++
        if (-not [string]::IsNullOrWhiteSpace($_)) {
            try { $record = $_ | ConvertFrom-Json -ErrorAction Stop }
            catch { throw "Invalid JSON on line $lineNumber in '$Path': $($_.Exception.Message)" }
            Format-MobileRunEvent -Record $record
        }
    }
}

function Write-MobileRunEvent {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Run, [Parameter(Mandatory)][string]$Event, $Data)
    $record = [PSCustomObject]@{
        TimestampUtc = [datetime]::UtcNow.ToString('o')
        RunId = $Run.Id
        MobileName = $Run.MobileName
        Procedure = $Run.Procedure
        Event = $Event
        Data = $Data
    }
    $record | ConvertTo-Json -Depth 20 -Compress | Add-Content -LiteralPath $Run.Path -Encoding UTF8 -ErrorAction Stop
    Format-MobileRunEvent -Record $record | Add-Content -LiteralPath $Run.ReadablePath -Encoding UTF8 -ErrorAction Stop
}

function New-MobileRunLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9_.-]*$')][string]$MobileName,
        [Parameter(Mandatory)][ValidateSet('Check-in', 'Check-out', 'Scan')][string]$Procedure,
        [string]$LogRoot = $script:Config.MobileDeployments
    )
    New-Item -ItemType Directory -Path $LogRoot -Force -ErrorAction Stop | Out-Null
    $id = [guid]::NewGuid().ToString('N')
    $run = [PSCustomObject]@{
        Id = $id; MobileName = $MobileName; Procedure = $Procedure
        Path = Join-Path $LogRoot ("{0}-{1}-{2}-{3}.jsonl" -f [datetime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ'), $MobileName, $Procedure, $id)
    }
    $run | Add-Member -NotePropertyName ReadablePath -NotePropertyValue ([IO.Path]::ChangeExtension($run.Path, '.log'))
    # Fail before provisioning if either audit destination cannot be written.
    Write-MobileRunEvent -Run $run -Event 'RunStarted' -Data @{ Operator = "$env:USERDOMAIN\$env:USERNAME" }
    return $run
}

function Get-WindowsProcedureHookRunner {
    return {
        param([array]$Hooks, [string]$MobileName, [string]$Procedure, [string]$RunId)
        $actions = [System.Collections.Generic.List[object]]::new()
        $failures = [System.Collections.Generic.List[string]]::new()
        $ErrorActionPreference = 'Stop'
        $PSNativeCommandUseErrorActionPreference = $false
        foreach ($hook in $Hooks) {
            $started = [datetime]::UtcNow.ToString('o')
            $directory = Join-Path ([IO.Path]::GetTempPath()) ('mobile-hook-' + [guid]::NewGuid().ToString('N'))
            $exitCode = $null; $output = ''
            try {
                New-Item -ItemType Directory -Path $directory | Out-Null
                # One temporary script, one child process. An explicit exit stays inside that process.
                $scriptPath = Join-Path $directory 'hook.ps1'
                $context = @(
                    "`$env:MOBILE_NAME = '$( $MobileName.Replace("'", "''") )'"
                    "`$env:MOBILE_PROCEDURE = '$( $Procedure.Replace("'", "''") )'"
                    "`$env:MOBILE_RUN_ID = '$( $RunId.Replace("'", "''") )'"
                ) -join "`n"
                $runner = {
                    param($ContentBase64)
                    $ErrorActionPreference = 'Stop'
                    try {
                        $content = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($ContentBase64))
                        & ([scriptblock]::Create($content))
                        if ($null -ne $LASTEXITCODE) { exit $LASTEXITCODE }
                    } catch { Write-Output ($_ | Out-String); exit 1 }
                }
                $script = $context + "`n& {" + $runner.ToString() + "} '" + $hook.ContentBase64 + "'"
                [IO.File]::WriteAllText($scriptPath, $script, [Text.UTF8Encoding]::new($true))
                $engine = (Get-Process -Id $PID).Path
                Push-Location $directory
                try {
                    # Native stderr is part of the output; the process exit code decides success.
                    $ErrorActionPreference = 'Continue'
                    $output = (& $engine -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $scriptPath 2>&1 | Out-String)
                    $exitCode = $LASTEXITCODE
                } finally { $ErrorActionPreference = 'Stop'; Pop-Location }
                if ($exitCode -ne 0) { throw "Hook exited with code $exitCode." }
            } catch {
                $failures.Add("Hook '$($hook.Name)': $($_.Exception.Message)")
                $output += "`n$($_.Exception.Message)"
            } finally {
                Remove-Item -LiteralPath $directory -Recurse -Force -ErrorAction SilentlyContinue
            }
            $actions.Add([PSCustomObject]@{
                    Category = 'Hook'; Name = $hook.Name
                    Status = if ($exitCode -eq 0) { 'Success' } else { 'Failed' }
                    Details = [PSCustomObject]@{
                        Sha256 = $hook.Sha256; StartedUtc = $started; CompletedUtc = [datetime]::UtcNow.ToString('o')
                        ExitCode = $exitCode; Output = $output.Substring(0, [Math]::Min(65536, $output.Length))
                    }
                })
        }
        [PSCustomObject]@{ Actions = $actions.ToArray(); Failures = $failures.ToArray() }
    }
}

function Get-LinuxProcedureHookScript(
    [array]$Hooks,
    [string]$MobileName,
    [string]$Procedure,
    [string]$RunId
) {
    if (-not $Hooks) { return '' }
    $header = @'
# Capture output separately from the host's JSON result; exit only the child Bash process.
run_mobile_hook() {
    local hook_name="$1" hook_hash="$2" hook_content="$3"
    local hook_status='Success' hook_exit hook_started hook_output
    hook_started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    hook_output="$(printf '%s' "$hook_content" | base64 -d | dzdo env \
        MOBILE_NAME="$mobile_hook_name" MOBILE_PROCEDURE="$mobile_hook_procedure" MOBILE_RUN_ID="$mobile_hook_run" \
        bash -s 2>&1)"
    hook_exit=$?
    if [[ "$hook_exit" -ne 0 ]]; then
        hook_status='Failed'
        record_failure "Hook '$hook_name': exit $hook_exit"
    fi
    local path="Actions.$action_count"
    record_action Hook "$hook_name" "$hook_status"
    csv_value "$path.Details.Sha256" string "$hook_hash"
    csv_value "$path.Details.StartedUtc" string "$hook_started"
    csv_value "$path.Details.CompletedUtc" string "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    csv_value "$path.Details.ExitCode" number "$hook_exit"
    csv_value "$path.Details.Output" string "${hook_output:0:65536}"

}

'@
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add('mobile_hook_name=' + (ConvertTo-BashArgument $MobileName))
    $lines.Add('mobile_hook_procedure=' + (ConvertTo-BashArgument $Procedure))
    $lines.Add('mobile_hook_run=' + (ConvertTo-BashArgument $RunId))
    $lines.Add($header)
    foreach ($hook in $Hooks) {
        $lines.Add(('run_mobile_hook {0} {1} {2}' -f (ConvertTo-BashArgument $hook.Name),
                (ConvertTo-BashArgument $hook.Sha256), (ConvertTo-BashArgument $hook.ContentBase64)))
    }
    return ($lines -join "`n").Replace("`r`n", "`n")
}

#endregion

#region Windows provisioning and cleanup

# Literal PowerShell payloads use scriptblocks for editor highlighting and parse checks.
# Convert them to text only when assembling scripts or passing them to remote/task APIs.

function Get-WindowsTask-LogArchiver {
    return {
        $system = Get-CimInstance -ClassName Win32_ComputerSystem
        if (-not ($system.PartOfDomain)) { return }
        $issoGroupParams = @{
            Name = "ISSO"
            Description = "[Mobile] - ISSO GROUP"
        }
        if (-not (Get-LocalGroup "ISSO" -ErrorAction SilentlyContinue)) { New-LocalGroup @issoGroupParams } else { Set-LocalGroup @issoGroupParams }
        $archivePath = "C:\Support\Logs"
        Start-Transcript -Path "C:\Support\Errata.log"
        if (-not (Test-Path -Path $archivePath)) { New-Item -ItemType Directory -Path $archivePath -Force }
        & icacls.exe $archivePath /inheritance:r /T /Q | Out-Null
        & icacls.exe $archivePath /grant Administrators:F ISSO:F System:F /T /Q | Out-Null

        $timeStamp = Get-Date -Format 'yyyy-MM-dd-HHmmss'
        $logNames = @(
            "Application"
            "System"
            "Security"
        )
        foreach ($ln in $logNames) {
            $bkUp = Join-Path $archivePath "${ln}_${timeStamp}.evtx"
            if (Test-Path $bkUp) { throw "Target $bkup exists!" }
            wevtutil cl $ln "/bu:${bkUp}"
            if ($LASTEXITCODE -ne 0) {
                Write-Error "wevtutil failed with code: $LASTEXITCODE -- Log: $ln was left untouched "
            }
        }
        Stop-Transcript

    }
}


function Edit-UserRight($cfgText, $RightName, $Sid, $Action) {
    $secSid = "*$Sid"
    $pattern = "(?m)^(\s*$([regex]::Escape($RightName))\s*=\s*)([^\r\n]*)"
    $match = [regex]::Match($cfgText, $pattern)
    $sids = @($match.Groups[2].Value.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($Action -eq 'Add' -and $secSid -notin $sids) { $sids += $secSid }
    if ($Action -eq 'Remove') { $sids = @($sids | Where-Object { $_ -ne $secSid }) }
    $line = "$RightName = " + ($sids -join ',')
    if ($match.Success) { return [regex]::Replace($cfgText, $pattern, { $line }) }
    if ($Action -eq 'Add') { return $cfgText.Replace('[Privilege Rights]', "[Privilege Rights]`r`n$line") }
    return $cfgText
}

# SMB is enabled only by a nonblank -SmbHost. Credentials stay out of task XML and audit data.
function Get-MobileSmbCredential([string]$MobileName) {
    $name = [string]$script:Config.SmbUserName
    if ($name -notmatch '^[a-zA-Z][a-zA-Z0-9_-]{0,19}$') { throw 'SmbUserName must be a simple local account name (1-20 characters).' }
    if ($MobileName -notmatch '^[a-zA-Z0-9_-]+$') { throw 'Unsafe mobile name for SMB credentials.' }
    $path = Join-Path $script:Config.MobileDump "$MobileName.smb.cms"
    if (Test-Path -LiteralPath $path) {
        $password = Unprotect-CmsMessage -Path $path -ErrorAction Stop
    } else {
        $bytes = New-Object byte[] 32
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
        $password = 'Aa1!' + [Convert]::ToBase64String($bytes)
        $cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object {
            $_.Subject -like "*$($script:Config.CertName)*" -and $_.HasPrivateKey
        } | Select-Object -First 1
        if (-not $cert) { throw 'Deployer certificate is missing.' }
        Protect-CmsMessage -To $cert -Content $password -OutFile $path -ErrorAction Stop
    }
    return [pscredential]::new($name, (ConvertTo-SecureString $password -AsPlainText -Force))
}

function Get-MobileSmbWindowsNetwork([string[]]$Computers) {
    # Contact registered computer names over WinRM; the returned IPs are only for SMB mounts.
    foreach ($computer in $Computers) {
        $network = Invoke-Command -ComputerName $computer -ErrorAction Stop -ScriptBlock {
            $ErrorActionPreference = 'Stop'
            $addresses = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '10.*' -and -not $_.SkipAsSource })
            if ($addresses.Count -ne 1) { throw 'SMB requires exactly one primary 10.x IPv4 address.' }
            $address = $addresses[0]
            $config = Get-NetIPConfiguration -InterfaceIndex $address.InterfaceIndex
            [pscustomobject]@{
                IP = $address.IPAddress; PrefixLength = $address.PrefixLength; InterfaceIndex = $address.InterfaceIndex
                Gateway = @($config.IPv4DefaultGateway.NextHop)[0]
                Dns = @((Get-DnsClientServerAddress -InterfaceIndex $address.InterfaceIndex -AddressFamily IPv4).ServerAddresses)
                Shares = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { $_.DeviceID.TrimEnd(':') })
            }
        }
        if (-not $network -or -not $network.IP -or -not $network.Shares) { throw "No SMB network/drive inventory returned by '$computer'." }
        $network | Add-Member -NotePropertyName HostName -NotePropertyValue $computer -Force
        $network
    }
}

function New-LinuxFsTabEntry($SMBHost, $IP, $Shares) {
    if ($SMBHost -notmatch '^[a-zA-Z0-9_.-]+$' -or $IP -notmatch '^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$') { throw 'Invalid SMB host or IPv4 address.' }
    foreach ($share in $Shares) {
        if ($share -notmatch '^[A-Z]$') { throw 'SMB drive shares must be single drive letters.' }
        $mount = "/share/$SMBHost/$share"
        $entry = "//$IP/$share $mount cifs defaults,_netdev,nofail,sec=ntlmssp,credentials=/etc/security/mobiles-smb.conf 0 0"
        # Replace only this managed mount; preserve all unrelated fstab entries.
        $pattern = [regex]::Escape($mount)
        "sed -i '\|[[:space:]]$pattern[[:space:]]|d' /etc/fstab"
        'printf ''%s\n'' ' + (ConvertTo-BashArgument $entry) + ' >> /etc/fstab'
        'mkdir -p ' + (ConvertTo-BashArgument $mount)
    }
}

function New-LinuxTask-Smb($Source, [pscredential]$Credential) {
    $credentials = "username=$($Credential.UserName)`npassword=$($Credential.GetNetworkCredential().Password)`n"
    $entries = (New-LinuxFsTabEntry -SMBHost $Source.HostName -IP $Source.IP -Shares $Source.Shares) -join "`n"
    $boot = New-LinuxTask-SmbBoot
    $script = @'
# Save the live network as a persistent profile; do not interrupt the current SSH connection.
smb_details="$(dzdo bash <<'MOBILE_SMB_SETUP'
set -e
command -v mount.cifs >/dev/null
mapfile -t addresses < <(ip -o -4 address show scope global | awk '$4 ~ /^10[.]/ {print $2 " " $4}')
[[ ${#addresses[@]} -eq 1 ]] || { echo 'SMB requires exactly one primary 10.x IPv4 address.' >&2; exit 1; }
read -r device address <<< "${addresses[0]}"
connection="$(nmcli -g GENERAL.CON-UUID device show "$device")"
[[ -n "$connection" && "$connection" != '--' ]]
gateway="$(nmcli -g IP4.GATEWAY device show "$device")"
if [[ "$gateway" == '--' ]]; then gateway=''; fi
dns="$(nmcli -g IP4.DNS device show "$device" | paste -sd, -)"
echo "Network: $device $address; connection=$connection; gateway=$gateway; DNS=$dns"
nmcli connection modify uuid "$connection" ipv4.method manual ipv4.addresses "$address" ipv4.gateway "$gateway" ipv4.dns "$dns"
umask 077
install -m 600 /dev/null /etc/security/mobiles-smb.conf
printf '%s' __CREDENTIALS__ > /etc/security/mobiles-smb.conf
__ENTRIES__
__BOOT__
MOBILE_SMB_SETUP
)"
if [[ $? -eq 0 ]]; then
    smb_path="Actions.$action_count"
    record_action 'SMB' 'Offline configuration (reboot required)' 'Prepared'
    csv_value "$smb_path.Details" string "$smb_details"
else
    record_action 'SMB' 'Offline configuration' 'Failed'
    record_failure 'SMB preparation failed; review the host network, cifs-utils and boot configuration.'
fi
'@
    return $script.Replace('__CREDENTIALS__', (ConvertTo-BashArgument $credentials)).Replace('__ENTRIES__', $entries).Replace('__BOOT__', $boot).Replace("`r`n", "`n")
}

function New-LinuxTask-SmbBoot {
    return @'
# Keep the normal boot entry intact. No global crypto-policy or initramfs changes.
if [[ $(cat /proc/sys/crypto/fips_enabled) == 1 ]]; then
    title='Mobile SMB (fips=0)'
    if ! grubby --info="TITLE=$title" | grep -q '^index='; then
        original="$(grubby --default-title)"
        info="$(grubby --info=DEFAULT)"
        kernel="$(printf '%s\n' "$info" | sed -n 's/^kernel="\(.*\)"$/\1/p')"
        initrd="$(printf '%s\n' "$info" | sed -n 's/^initrd="\(.*\)"$/\1/p')"
        [[ -n "$original" && -n "$kernel" && -n "$initrd" ]]
        if [[ ! -f /etc/security/mobiles-smb-boot-original ]]; then printf '%s\n' "$original" > /etc/security/mobiles-smb-boot-original; fi
        echo "Original boot: $original"
        id="$(printf '%s\n' "$info" | sed -n 's/^id="\(.*\)"$/\1/p')"
        if [[ -n "$id" && -f "/boot/loader/entries/$id.conf" ]]; then
            # RHEL 8 BLS: a unique filename avoids overwriting the original kernel's entry.
            args="$(printf '%s\n' "$info" | sed -n 's/^args="\(.*\)"$/\1/p')"
            [[ -n "$args" && "$args" != *'$kernelopts'* ]]
            entry="/boot/loader/entries/$id-mobiles-smb.conf"
            cp "/boot/loader/entries/$id.conf" "$entry"
            sed -i -e "s/^title .*/title $title/" -e '/^options /d' "$entry"
            args="$(printf '%s\n' "$args" | sed -E 's/(^| )fips=[^ ]+//g')"
            printf 'options %s fips=0\n' "$args" >> "$entry"
        else
            # RHEL 7 GRUB: copy the default into a separately titled entry.
            grubby --add-kernel="$kernel" --initrd="$initrd" --copy-default --title="$title" --args='fips=0'
        fi
    fi
    index="$(grubby --info="TITLE=$title" | sed -n 's/^index=//p')"
    [[ "$index" =~ ^[0-9]+$ ]]
    grubby --set-default-index="$index"
    echo 'Boot: Mobile SMB (fips=0); reboot required, kernel override only.'
fi
'@
}

function New-LinuxTask-RestoreSmbBoot {
    return @'
# Restore by title rather than a saved numeric index, which kernel updates can move.
if [[ -f /etc/security/mobiles-smb-boot-original ]]; then
    if dzdo bash <<'MOBILE_SMB_RESTORE'
set -e
original="$(cat /etc/security/mobiles-smb-boot-original)"
mobile_index="$(grubby --info='TITLE=Mobile SMB (fips=0)' | sed -n 's/^index=//p')"
index="$(grubby --info="TITLE=$original" | sed -n 's/^index=//p')"
if [[ $(grubby --default-title) == 'Mobile SMB (fips=0)' ]]; then
    [[ "$index" =~ ^[0-9]+$ ]]
    grubby --set-default-index="$index"
fi
if [[ "$mobile_index" =~ ^[0-9]+$ ]]; then grubby --remove-kernel="$mobile_index"; fi
rm /etc/security/mobiles-smb-boot-original
MOBILE_SMB_RESTORE
    then record_action 'SMB' 'Normal boot default (reboot required)' 'Restored'
    else record_failure 'Could not restore the normal boot default'; fi
fi
'@
}

function New-WindowsPostTask-Smb {
    return {
        # Shares are created on every Windows member; Linux mounts only the selected host.
        try {
            $ErrorActionPreference = 'Stop'
            $account = "$env:COMPUTERNAME\$smbUserName"
            foreach ($drive in $smbNetwork.Shares) {
                $path = "${drive}:\"
                $share = Get-SmbShare -Name $drive -ErrorAction SilentlyContinue
                if ($share -and $share.Path -ne $path) { throw "Share '$drive' already points to another path." }
                if (-not $share) { New-SmbShare -Name $drive -Path $path -FullAccess $account | Out-Null }
                Grant-SmbShareAccess -Name $drive -AccountName $account -AccessRight Full -Force | Out-Null
                icacls $path /grant "${account}:(OI)(CI)M" | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "NTFS access failed for '$path'." }
            }
            if (-not (Get-NetFirewallRule -Name 'Mobiles-SMB-In' -ErrorAction SilentlyContinue)) {
                New-NetFirewallRule -Name 'Mobiles-SMB-In' -DisplayName 'Mobile SMB' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 445 -RemoteAddress '10.0.0.0/8' -Profile Any | Out-Null
            }
            record_action 'SMB' 'Drive shares' 'Success'
        } catch { record_failure "SMB shares: $($_.Exception.Message)"; record_action 'SMB' 'Drive shares' 'Failed' }

        try {
            # Use the pre-deployment snapshot, even if DHCP is unavailable at this boot.
            $mask = ((0..3 | ForEach-Object {
                        $bits = [Math]::Min(8, [Math]::Max(0, $smbNetwork.PrefixLength - 8 * $_))
                        [string](256 - [Math]::Pow(2, 8 - $bits))
                    }) -join '.')
            $gateway = if ($smbNetwork.Gateway) { $smbNetwork.Gateway } else { 'none' }
            netsh interface ipv4 set address "name=$($smbNetwork.InterfaceIndex)" source=static "address=$($smbNetwork.IP)" "mask=$mask" "gateway=$gateway" store=persistent | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Static IPv4 configuration failed.' }
            if ($smbNetwork.Dns.Count) { Set-DnsClientServerAddress -InterfaceIndex $smbNetwork.InterfaceIndex -ServerAddresses $smbNetwork.Dns -ErrorAction Stop }
            record_action 'Network' 'Static IPv4' 'Success' $smbNetwork.IP
        } catch { record_failure "Static IPv4: $($_.Exception.Message)"; record_action 'Network' 'Static IPv4' 'Failed' }
    }.ToString()
}

function New-WindowsPostTask-UserRights {
    return {
        # Task: User Rights



        try {
            $tmpSec = Join-Path -Path $env:TEMP -ChildPath 'sec_export.inf'
            $tmpDB  = Join-Path -Path $env:TEMP -ChildPath 'sec_temp.sdb'

            secedit /export /cfg $tmpSec /areas USER_RIGHTS /quiet
            if ($LASTEXITCODE -ne 0) { throw "Security policy export failed: $LASTEXITCODE" }

            $objUser = [System.Security.Principal.NTAccount]'Authenticated Users'
            $objSid  = $objUser.Translate( [System.Security.Principal.SecurityIdentifier]).Value

            $smbUserObj = if ([string]::IsNullOrWhiteSpace($smbUserName)) { $null } else {
                [System.Security.Principal.NTAccount]"$env:COMPUTERNAME\$smbUserName"
            }

            $SmbUserSid = $null
            if ( $smbUserObj ) {
                $smbUserSid = $smbUserObj.Translate([System.Security.Principal.SecurityIdentifier]).Value
            }


            $rights = @(
                'SeInteractiveLogonRight',
                'SeRemoteInteractiveLogonRight',
                'SeNetworkLogonRight'
            )
            $denyRights = @(
                'SeDenyInteractiveLogonRight',
                'SeDenyRemoteInteractiveLogonRight',
                'SeDenyBatchLogonRight'
            )

            $cfg = Get-Content -Path $tmpSec -Raw -Encoding Unicode

            # Ensure the [Privilege Rights] header exists
            if ($cfg -notmatch '(?m)^\[Privilege Rights\]') { $cfg += "`r`n[Privilege Rights]`r`n" }

            # 1. Apply grant rights
            foreach ($r in $rights) {
                $cfg = Edit-UserRight -cfgText $cfg -RightName $r -Sid $objSid -Action 'Add'
            }
            if ($smbUserSid) {
                $cfg = Edit-UserRight -cfgText $cfg -RightName 'SeNetworkLogonRight' -Sid $smbUserSid -Action 'Add'
                foreach ($r in $denyRights) {
                    $cfg = Edit-UserRight -cfgText $cfg -RightName $r -Sid $smbUserSid -Action 'Add'
                }
            }

            # Write configuration
            $cfg | Set-Content -Path $tmpSec -Encoding Unicode

            # Apply configuration
            secedit /configure `
                /db $tmpDB `
                /cfg $tmpSec `
                /areas USER_RIGHTS `
                /quiet

            if ($LASTEXITCODE -eq 0) {
                record_action 'UserRights' 'LocalSecurityPolicy' 'Success'
            } else {
                record_action 'UserRights' 'LocalSecurityPolicy' 'Failed'
                record_failure "User rights configuration failed: exit code $LASTEXITCODE"
            }
        } catch {
            record_action 'UserRights' 'LocalSecurityPolicy' 'Failed'
            record_failure "User rights configuration failed: $($_.Exception.Message)"
        } finally {
            Remove-Item -Path $tmpSec, $tmpDB -Force -ErrorAction SilentlyContinue
        }
    }.ToString()
}

function Get-PostDeployScript([switch]$UserRights, $SmbNetwork, [string]$SmbUserName) {
    $selected = @(Get-DeploymentTaskSelection -Platform Windows -Phase PostDeployment)
    if (-not $PSBoundParameters.ContainsKey('UserRights')) { $UserRights = 'UserRights' -in $selected }
    $tasks = [System.Collections.Generic.List[string]]::new()

    $tasks.Add(({
                # ==================
                # Automated Post-Deployment
                # ==================

                $actions = [System.Collections.Generic.List[object]]::new()
                $failures = [System.Collections.Generic.List[string]]::new()

                function record_action {
                    param(
                        [string]$Category,
                        [string]$Name,
                        [string]$Status,
                        $Details = $null
                    )

                    $actions.Add([PSCustomObject]@{
                            Category = $Category
                            Name     = $Name
                            Status   = $Status
                            Details  = $Details
                        })
                }

                function record_failure {
                    param([string]$Message)

                    $failures.Add($Message)
                }
            }).ToString())

    $tasks.Add("`$smbUserName = '" + $SmbUserName.Replace("'", "''") + "'")
    if ($SmbNetwork) {
        $tasks.Add("`$smbNetwork = '" + ($SmbNetwork | ConvertTo-Json -Compress -Depth 4).Replace("'", "''") + "' | ConvertFrom-Json")
        $tasks.Add((New-WindowsPostTask-Smb))
    }
    if ($UserRights -or $SmbNetwork) {
        $tasks.Add('function Edit-UserRight {' + ${function:Edit-UserRight}.ToString() + '}')
        $tasks.Add((New-WindowsPostTask-UserRights))
    }

    $tasks.Add(({
                "[ Post Deployment Ran - $(Get-Date) ]" |
                    Out-File C:\Post-Deploy.info

                [PSCustomObject]@{
                    Platform = 'Windows'
                    Success  = ($failures.Count -eq 0)
                    Actions  = $actions.ToArray()
                    Failures = $failures.ToArray()
                } | Export-CLIXML C:\Post-Deployment.xml
            }).ToString())

    return ($tasks -join "`n`n")
}

function Get-TaskData([string]$tasksPath, [bool]$hasLinux, $SmbNetwork, [string]$SmbUserName) {
    $selected = @(Get-DeploymentTaskSelection -Platform Windows -Phase Scheduled)
    $postTasks = @(Get-DeploymentTaskSelection -Platform Windows -Phase PostDeployment)
    $taskData = @()
    foreach ($task in $selected) {
        switch ($task) {
            'LogArchiver' {
                $trigger = @{
                    Type = [TaskTriggerType]::Weekly
                    DaysOfWeek = 1
                    StartBoundary = (Get-Date '00:00:00').AddDays(1).ToString('s')
                }
                $xml = New-TaskXML -Description 'Mobile Auto Log Archiver' -Author '[Mobile Administration]' `
                    -Execute 'powershell.exe' -ToEncode (Get-WindowsTask-LogArchiver).ToString() -TriggerConfigs @($trigger)
                $taskData += [PSCustomObject]@{ TaskName = 'Mobile-LogArchiver'; TaskXml = $xml }
            }
            'PostDeploy' {
                # Do not register an otherwise empty post-deployment task.
                if ('UserRights' -notin $postTasks -and -not $SmbNetwork) { continue }
                $scriptText = Get-PostDeployScript -SmbNetwork $SmbNetwork -SmbUserName $SmbUserName
                $trigger = @{ Type = [TaskTriggerType]::Boot; Delay = 'PT1M' }
                $xml = New-TaskXML -Description 'Runs after deployment' -Author '[Mobile Administration]' `
                    -Execute 'powershell.exe' -ToEncode $scriptText -TriggerConfigs @($trigger)
                $taskData += [PSCustomObject]@{ TaskName = 'Mobile-DisjoinTask'; TaskXml = $xml }
            }
        }
    }
    return $taskData
}

$script:WindowsDeployBlock = {
    param([PsCustomObject]$payload)

    $actions  = [System.Collections.Generic.List[object]]::new()
    $failures = [System.Collections.Generic.List[string]]::new()

    function Add-Action {
        param(
            [string]$Category,
            [string]$Name,
            [string]$Status,
            [object]$Details = $null
        )

        $actions.Add([PSCustomObject]@{
                Category = $Category
                Name     = $Name
                Status   = $Status
                Details  = $Details
            })
    }

    function Invoke-Step {
        param(
            [Parameter(Mandatory)]
            [string]$Context,

            [Parameter(Mandatory)]
            [scriptblock]$Action,

            [type[]]$IgnoreExceptions = @()
        )

        try {
            & $Action | Out-Null
            return $true
        } catch {
            foreach ($ignored in $IgnoreExceptions) {
                if ($_.Exception -is $ignored) {
                    return $true
                }
            }

            $failures.Add("${Context}: $($_.Exception.Message)")
            return $false
        }
    }

    if (('Users' -in $payload.ProvisioningTasks -or $payload.DisJoin) -and
        (-not $payload.AllUsers -or $payload.AllUsers.Count -eq 0)) {
        $failures.Add('No users provided in payload')
    }

    #
    # Users
    #
    foreach ($u in $payload.AllUsers) {

        if ('Users' -in $payload.ProvisioningTasks) {
            $uParams = @{
                Name        = $u.Name
                FullName    = $u.FullName
                Password    = $u.Password
                Description = $u.Description
                ErrorAction = 'Stop'
            }
            $existing = Get-LocalUser -Name $u.Name -ErrorAction SilentlyContinue

            if ($existing) {
                Add-Action  -Category 'User'  -Name $u.Name  -Status 'Existed'

                if ( Invoke-Step  -Context "User '$($u.Name)'"  -Action { Set-LocalUser @uParams }) { Add-Action  -Category 'User'  -Name $u.Name  -Status 'Idempotentized'  }
                else {
                    Add-Action  -Category 'User'  -Name $u.Name  -Status 'Failed'
                }
            } else {

                if ( Invoke-Step  -Context "User '$($u.Name)'"  -Action { New-LocalUser @uParams }) {
                    Add-Action  -Category 'User'  -Name $u.Name  -Status 'Created'
                } else {
                    Add-Action  -Category 'User'  -Name $u.Name  -Status 'Failed'
                }
            }
        }

        #
        # Password expiration
        #
        if ('PasswordExpiry' -in $payload.ProvisioningTasks -and $u.MustChangePassword) {

            $success = Invoke-Step  -Context "Password expiry '$($u.Name)'"  -Action { $adsiUser = [ADSI]"WinNT://./$($u.Name),user"; $adsiUser.PasswordExpired = 1; $adsiUser.SetInfo() }

            Add-Action  -Category 'PasswordExpiry'  -Name $u.Name  -Status $(if ($success) { 'Changed' } else { 'Failed' })
        }

        #
        # Groups
        #
        if ('Groups' -in $payload.ProvisioningTasks) {
            foreach ($g in $u.WindowsGroups) {
                $actionName = "$($u.Name):$g"
                $groupStatus = 'Failed'

                $success = Invoke-Step -Context "Group '$g' for '$($u.Name)'" -Action {
                    if (-not (Get-LocalGroup -Name $g -ErrorAction SilentlyContinue)) {
                        New-LocalGroup -Name $g -ErrorAction Stop | Out-Null
                    }

                    $localUser = Get-LocalUser -Name $u.Name -ErrorAction Stop
                    $members = @(Get-LocalGroupMember -Group $g -ErrorAction Stop)

                    if ($localUser.SID.Value -notin @($members | ForEach-Object { $_.SID.Value })) {
                        Add-LocalGroupMember -Group $g -Member "$($env:COMPUTERNAME)\$($u.Name)" -ErrorAction Stop
                    }
                }

                Add-Action -Category 'Privilege' -Name $actionName -Status $(if ($success) { 'OK' } else { 'Failed' })
            }
        }
    }

    if ($payload.SmbCredential) {
        $success = Invoke-Step -Context 'SMB local account' -Action {
            $name = $payload.SmbCredential.UserName
            $parameters = @{ Name = $name; Password = $payload.SmbCredential.Password; PasswordNeverExpires = $true; ErrorAction = 'Stop' }
            if (Get-LocalUser -Name $name -ErrorAction SilentlyContinue) { Set-LocalUser @parameters }
            else { New-LocalUser @parameters -Description 'Mobile SMB access' | Out-Null }
            Enable-LocalUser -Name $name -ErrorAction Stop
        }
        Add-Action -Category 'SMB' -Name $payload.SmbCredential.UserName -Status $(if ($success) { 'Ready' } else { 'Failed' })
    }

    #
    # Scheduled tasks
    #
    foreach ($t in $payload.TaskData) {

        $success = Invoke-Step  -Context "Scheduled task '$($t.TaskName)'"  -Action { Register-ScheduledTask  -TaskName $t.TaskName  -Xml $t.TaskXML  -User System  -Force  -ErrorAction Stop }
        $cat = switch ($t.TaskName) {
            "Mobile-LogArchiver" {"Task: LogArchive"}
            "Mobile-DisjoinTask" {"Task: Disjoin"}
        }


        Add-Action  -Category $cat  -Name $t.TaskName  -Status $(if ($success) { 'OK' } else { 'Failed' })
    }

    #
    # BitLocker
    #
    if ('BitLocker' -in $payload.ProvisioningTasks) {
        $drives = @( Get-BitLockerVolume | Where-Object VolumeType -eq 'OperatingSystem')

        $tpm = Get-Tpm

        foreach ($drive in $drives) {

            $bitLockerParams = @{
                MountPoint  = $drive.MountPoint
                ErrorAction = 'Stop'
            }

            if ($tpm.TpmPresent -and $tpm.TpmEnabled) {
                $bitLockerParams.TpmAndPinProtector = $true
                $bitLockerParams.Pin = ConvertTo-SecureString  -String $payload.Bitlocker  -AsPlainText  -Force
            } else {
                $bitLockerParams.PasswordProtector = $true
                $bitLockerParams.Password = ConvertTo-SecureString  -String $payload.Bitlocker  -AsPlainText  -Force
            }

            $success = Invoke-Step  -Context "BitLocker '$($drive.MountPoint)'"  -Action { Enable-BitLocker @bitLockerParams }

            Add-Action  -Category 'DiskEncryption'  -Name $drive.MountPoint  -Status $(if ($success) { 'Changed' } else { 'Failed' }) -Details @{
                BeforeVolumeStatus = [string]$drive.VolumeStatus
                BeforeProtectionStatus = [string]$drive.ProtectionStatus
                BeforeEncryptionPercentage = $drive.EncryptionPercentage
                TpmPresent = $tpm.TpmPresent
                TpmEnabled = $tpm.TpmEnabled
                ProtectorRequested = if ($bitLockerParams.TpmAndPinProtector) { 'TpmPin' } else { 'Password' }
            }
        }
    }

    if ($payload.Hooks) {
        $hookResult = & ([scriptblock]::Create($payload.HookRunner)) -Hooks $payload.Hooks `
            -MobileName $payload.MobileName -Procedure $payload.Procedure -RunId $payload.RunId
        foreach ($action in $hookResult.Actions) { $actions.Add($action) }
        foreach ($failure in $hookResult.Failures) { $failures.Add($failure) }
    }

    #
    # Domain
    #
    if ($payload.DisJoin) {
        foreach ($u in $payload.AllUsers) {
            $ready = Invoke-Step -Context "Local access '$($u.Name)'" -Action {
                $localUser = Get-LocalUser -Name $u.Name -ErrorAction Stop
                if (-not $localUser -or -not $localUser.Enabled) {
                    throw 'Expected local account is missing or disabled.'
                }
                foreach ($g in $u.WindowsGroups) {
                    $members = @(Get-LocalGroupMember -Group $g -ErrorAction Stop)
                    if ($localUser.SID.Value -notin @($members | ForEach-Object { $_.SID.Value })) {
                        throw "Expected membership in '$g' is missing."
                    }
                }
            }
            Add-Action -Category 'LocalAccess' -Name $u.Name -Status $(if ($ready) { 'OK' } else { 'Failed' })
        }
        if ($failures.Count -gt 0) {
            Add-Action -Category 'Domain' -Name 'Disjoin' -Status 'Skipped' -Details 'Deployment prerequisites failed; machine remains on the domain.'
        } else {
            $success = Invoke-Step -Context 'Domain Disjoin' -Action {
                Remove-Computer -WorkGroupName $payload.MobileName -Force -Restart:$false -ErrorAction Stop
            }
            Add-Action -Category 'Domain' -Name 'Disjoin' -Status $(if ($success) { 'Changed' } else { 'Failed' })
        }
    }

    [PSCustomObject]@{
        Platform = 'Windows'
        Success  = ($failures.Count -eq 0)
        Actions  = $actions.ToArray()
        Failures = $failures.ToArray()
    }
}

$script:WindowsUnregisterBlock = {
    param([PSCustomObject]$payload)

    $archive   = [bool]$payload.Archive
    $allUsers  = @($payload.AllUsers)

    $timeStamp   = (Get-Date).ToString('yyyyMMdd')
    $monthYear   = (Get-Date).ToString('MM-yyyy')
    $archivePath = "C:\Mobiles\Archive\$monthYear"

    $actions  = [System.Collections.Generic.List[object]]::new()
    $failures = [System.Collections.Generic.List[string]]::new()

    function Invoke-Step {
        [CmdletBinding()]
        param(
            [Parameter(Mandatory)][string]$Category,
            [Parameter(Mandatory)][string]$Name,
            [Parameter(Mandatory)][scriptblock]$ScriptBlock
        )

        try {
            $details = & $ScriptBlock

            $actions.Add([PSCustomObject]@{
                    Category = $Category
                    Name     = $Name
                    Status   = 'Success'
                    Details  = $details
                })

            return $true
        } catch {
            $actions.Add([PSCustomObject]@{
                    Category = $Category
                    Name     = $Name
                    Status   = 'Failed'
                    Details  = $null
                })

            $failures.Add("${Category} '$Name': $($_.Exception.Message)")
            return $false
        }
    }

    if ($payload.Hooks) {
        $hookResult = & ([scriptblock]::Create($payload.HookRunner)) -Hooks $payload.Hooks `
            -MobileName $payload.MobileName -Procedure $payload.Procedure -RunId $payload.RunId
        foreach ($action in $hookResult.Actions) { $actions.Add($action) }
        foreach ($failure in $hookResult.Failures) { $failures.Add($failure) }
    }

    if ($failures.Count -gt 0) {
        $actions.Add([PSCustomObject]@{ Category = 'Cleanup'; Name = 'Built-in cleanup'; Status = 'Skipped'; Details = 'Check-in hooks failed.' })
        return [PSCustomObject]@{ Platform = 'Windows'; Success = $false; Actions = $actions.ToArray(); Failures = $failures.ToArray() }
    }

    # Ensure archive directory exists if archiving is enabled
    $archiveReady = $true
    if ($archive) {
        $archiveReady = Invoke-Step -Category 'ArchiveDirectory' -Name $archivePath -ScriptBlock {
            if (-not (Test-Path -LiteralPath $archivePath)) {
                New-Item -ItemType Directory -Force -Path $archivePath -ErrorAction Stop | Out-Null
            }
            $archivePath
        }
    }

    foreach ($u in $allUsers) {
        $name        = $u.Name
        $profilePath = "C:\Users\$name"
        $localUser   = Get-LocalUser -Name $name -ErrorAction SilentlyContinue
        $sid         = if ($localUser) { $localUser.SID.Value } else { $null }

        # -------------------------------------------------------------
        # 1. LOG OFF USER SESSIONS FIRST (Free locked files & registry)
        # -------------------------------------------------------------
        Invoke-Step -Category 'UserLogoff' -Name $name -ScriptBlock {
            $sessions = query session 2>&1
            foreach ($line in $sessions) {
                # Format: SESSIONNAME USERNAME ID STATE ...
                if ($line -match "\b$([regex]::Escape($name))\b") {
                    $parts = ($line.Trim() -replace '\s+', ' ').Split(' ')
                    # If SESSIONNAME is blank (e.g. disconnected), username is index 0, ID is index 1
                    # If SESSIONNAME exists, username is index 1, ID is index 2
                    $targetId = if ($parts[0] -ieq $name) { $parts[1] } else { $parts[2] }

                    if ($targetId -match '^\d+$') {
                        Write-Host " --- Logging off user: $name (Session ID: $targetId)"
                        logoff $targetId
                    }
                }
            }
            # Wait briefly for Explorer and NTUSER.DAT handles to unload
            Start-Sleep -Seconds 2
        } | Out-Null

        # Skip archiving/removal if archive path failed to create
        if ($archive -and -not $archiveReady) {
            continue
        }

        # -------------------------------------------------------------
        # 2. ARCHIVE USER PROFILE
        # -------------------------------------------------------------
        if ($archive -and (Test-Path -LiteralPath $profilePath)) {
            $archiveFile = Join-Path $archivePath "$name-$timeStamp.zip"

            $archiveOk = Invoke-Step -Category 'ProfileArchive' -Name $name -ScriptBlock {
                Compress-Archive -Path "$profilePath\*" -DestinationPath $archiveFile -CompressionLevel Optimal -Force -ErrorAction Stop
                $archiveFile
            }

            if (-not $archiveOk) { continue }
        }

        # -------------------------------------------------------------
        # 3. REMOVE PROFILE (WMI first to clean registry, then disk)
        # -------------------------------------------------------------
        if (Test-Path -LiteralPath $profilePath) {
            $profileOk = Invoke-Step -Category 'ProfileRemoval' -Name $name -ScriptBlock {
                $profileObject = Get-CimInstance -ClassName Win32_UserProfile -ErrorAction Stop |
                    Where-Object { ($sid -and $_.SID -eq $sid) -or $_.LocalPath -ieq $profilePath }

                if ($profileObject) {
                    $profileObject | Remove-CimInstance -ErrorAction Stop
                }
                if (Test-Path -LiteralPath $profilePath) {
                    Remove-Item -LiteralPath $profilePath -Recurse -Force -ErrorAction Stop
                }
            }

            if (-not $profileOk) { continue }
        }

        # -------------------------------------------------------------
        # 4. REMOVE LOCAL USER ACCOUNT
        # -------------------------------------------------------------
        if ($localUser) {
            Invoke-Step -Category 'UserRemoval' -Name $name -ScriptBlock {
                Remove-LocalUser -Name $name -ErrorAction Stop
            } | Out-Null
        } else {
            $actions.Add([PSCustomObject]@{
                    Category = 'UserRemoval'
                    Name     = $name
                    Status   = 'Success'
                    Details  = 'Already absent'
                })
        }
    }

    # -----------------------------------------------------------------
    # 5. BITLOCKER / TPM PROTECTOR CHECK
    # -----------------------------------------------------------------
    Invoke-Step -Category 'DiskEncryption' -Name 'C:' -ScriptBlock {
        $tpm = Get-Tpm -ErrorAction Stop

        if (-not ($tpm.TpmPresent -and $tpm.TpmEnabled)) {
            throw 'TPM is unavailable or disabled'
        }

        $volume = Get-BitLockerVolume -MountPoint 'C:' -ErrorAction Stop
        $hasTpm = @($volume.KeyProtector | Where-Object KeyProtectorType -eq 'Tpm').Count -gt 0

        if (-not $hasTpm) {
            Add-BitLockerKeyProtector -MountPoint 'C:' -TpmProtector -ErrorAction Stop | Out-Null
        }
    } | Out-Null

    [PSCustomObject]@{
        Platform = 'Windows'
        Success  = ($failures.Count -eq 0)
        Actions  = $actions.ToArray()
        Failures = $failures.ToArray()
    }
}

#endregion

#region Linux provisioning and cleanup

function New-LinuxTask-CreateDirectory([string]$Path = '/mobiles/home') {
    return @"
# Task: Create Directory: ($Path)
if dzdo mkdir -p '$Path' &> /dev/null; then
    record_action 'Directory' '$Path' 'Success'
else
    record_failure 'Directory: $Path failed to create'
fi
"@
}

function New-LinuxTask-Luks {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string]$CurrentPass,
        [Parameter(Mandatory)] [string]$NewPin
    )

    return @"
# Task: LUKS Enrollment
mapfile -t luks_devices < <(
    lsblk -prno NAME,FSTYPE 2>/dev/null | awk '`$2 == "crypto_LUKS" {print `$1}'
)

if [[ "`${#luks_devices[@]}" -eq 0 ]]; then
    record_action 'DiskEncryption' "ALL" 'Failed'
    record_failure 'No encrypted partitions'
else
    for dev in "`${luks_devices[@]}"; do
        if printf "%s\n%s\n" '$CurrentPass' '$NewPin' | dzdo cryptsetup luksAddKey --force --batch-mode "`$dev" &>/dev/null; then
            record_action 'DiskEncryption' "`$dev" 'Success'
        else
            record_action 'DiskEncryption' "`$dev" 'Failed'
            record_failure "Disk encryption `$dev: failed to add LUKS key"
        fi
    done

fi


"@
}

function New-LinuxTask-AddUsers {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [array]$Users,
        [string]$HomeBase = '/mobiles/home'
    )

    $userBlocks = [System.Collections.Generic.List[string]]::new()

    foreach ($u in $Users) {
        $isWheel = $u.LinuxAccountType -eq [LinuxAccountType]::Wheel
        $name = $u.LinuxName
        $pwd  = $u.LinuxPassword
        $desc = $u.Description

        $block = @"
# Provisioning: $name
if id '$name' &>/dev/null; then
    if dzdo usermod -p '$pwd' '$name' &>/dev/null; then
        record_action 'User' '$name' 'Existed'
    else
        record_action 'User' '$name' 'Failed'
        record_failure 'User "$name": failed to update account'
    fi
else
    if dzdo useradd -m -b '$HomeBase' -c '$desc' -p '$pwd' '$name' &>/dev/null; then
        record_action 'User' '$name' 'Success'
    else
        record_action 'User' '$name' 'Failed'
        record_failure 'User "$name": failed to create account'
    fi
fi
"@
        if ($isWheel) {
            $block += @"

if id '$name' &>/dev/null; then
    if dzdo usermod -aG wheel '$name' &>/dev/null; then
        record_action 'Privilege' '${name}:wheel' 'Success'
    else
        record_action 'Privilege' '${name}:wheel' 'Failed'
        record_failure 'Privilege "${name}:wheel": failed to assign wheel'
    fi
else
    record_action 'Privilege' '${name}:wheel' 'Failed'
    record_failure 'Privilege "${name}:wheel": user does not exist'
fi
"@
        }

        if ($u.MustChangePassword) {
            $block += @"

if id '$name' &>/dev/null; then
    if dzdo chage -d 0 '$name' &>/dev/null; then
        record_action 'PasswordExpiry' '$name' 'Success'
    else
        record_action 'PasswordExpiry' '$name' 'Failed'
        record_failure 'Password expiry "$name": failed'
    fi
else
    record_action 'PasswordExpiry' '$name' 'Failed'
    record_failure 'Password expiry "$name": user does not exist'
fi
"@
        }

        $userBlocks.Add($block)
    }

    return ($userBlocks -join "`n`n")
}

function New-LinuxTask-LeaveDomain {
    param([Parameter(Mandatory)][string]$b64Ktab, [Parameter(Mandatory)][string]$Principal)
    if ($b64Ktab -notmatch '^[A-Za-z0-9+/]+={0,2}$') { throw 'Invalid base64 keytab.' }
    if ($Principal -notmatch '^[A-Za-z0-9._/-]+@[A-Za-z0-9.-]+$') { throw 'Invalid Kerberos principal.' }

    return @"
# Task: Domain Departure (only after provisioning and local account verification)
if (( `${#failures[@]} > 0 )); then
    record_action 'DomainDisjoin' '-' 'Skipped'
else
    work=`$(mktemp -d)
    if [[ -z "`$work" ]]; then
        record_failure 'Could not create temporary keytab directory'
    elif ! printf '%s' '$b64Ktab' | base64 -d > "`$work/leave.keytab"; then
        record_failure 'Could not decode domain departure keytab'
    elif dzdo bash -c '
        kerberos=/usr/share/centrifydc/kerberos/bin
        export KRB5CCNAME="FILE:`$1/ccache"
        cleanup() { "`$kerberos/kdestroy" >/dev/null 2>&1; rm -f -- "`$work/ccache"; }
        work=`$1
        trap cleanup EXIT
        "`$kerberos/kinit" -k -t "`$1/leave.keytab" "`$2" && adleave -I
    ' mobiles-leave "`$work" '$Principal'; then
        record_action 'DomainDisjoin' 'Left' 'Success'
    else
        record_failure 'Could not authenticate or disjoin from domain'
    fi
    if [[ -n "`$work" ]]; then rm -f -- "`$work/leave.keytab"; rmdir -- "`$work"; fi
    if (( `${#failures[@]} > 0 )); then record_action 'DomainDisjoin' '-' 'Failed'; fi
fi
"@
}

# Linux sends quoted CSV fields; the controller owns object/JSON construction.
function Get-LinuxCsvWriter {
    return @'
export LC_ALL=C
csv_value() {
    local value="${3//\"/\"\"}"
    printf '"%s","%s","%s"\n' "$1" "$2" "$value"
}
csv_list() {
    local item index=0
    csv_value "$1" array ''
    while IFS= read -r -d '' item; do
        csv_value "$1.$index" string "$item"
        index=$((index+1))
    done < "$2"
}
printf '"Path","Type","Value"\n'
'@
}

function ConvertFrom-LinuxCsv([string]$Text) {
    # Accept historical JSON responses too; journal files remain JSONL.
    if ($Text.TrimStart().StartsWith('{')) { return ($Text | ConvertFrom-Json -ErrorAction Stop) }
    if ($Text -notmatch '^"Path","Type","Value"\r?\n') { throw 'Missing Linux CSV header.' }
    $tree = @{}
    foreach ($row in @($Text | ConvertFrom-Csv -ErrorAction Stop)) {
        if ($row.Path -notmatch '^[A-Za-z]\w*(\.(\w+))*$') { throw "Invalid Linux CSV field path '$($row.Path)'." }
        $value = switch ($row.Type) {
            'string' { $row.Value; break }
            'number' { [double]::Parse($row.Value, [Globalization.CultureInfo]::InvariantCulture); break }
            'bool' { [bool]::Parse($row.Value); break }
            'null' { $null; break }
            'array' { ,@(); break }
            'json' { $row.Value | ConvertFrom-Json -ErrorAction Stop; break } # Old result files/structured task details.
            default { throw "Unknown Linux CSV value type '$($row.Type)'." }
        }
        $keys = $row.Path.Split('.')
        $parent = $tree
        for ($i=0; $i -lt $keys.Count-1; $i++) {
            if (-not ($parent[$keys[$i]] -is [System.Collections.IDictionary])) { $parent[$keys[$i]] = @{} }
            $parent = $parent[$keys[$i]]
        }
        $parent[$keys[-1]] = $value
    }
    ConvertFrom-LinuxCsvTree $tree
}

function ConvertFrom-LinuxCsvTree($Value) {
    if ($Value -isnot [System.Collections.IDictionary]) { return ,$Value }
    if ($Value.Count -and @($Value.Keys | Where-Object { $_ -notmatch '^\d+$' }).Count -eq 0) {
        return ,@($Value.Keys | Sort-Object { [int]$_ } | ForEach-Object { ConvertFrom-LinuxCsvTree $Value[$_] })
    }
    $object = [ordered]@{}
    foreach ($key in $Value.Keys) { $object[$key] = ConvertFrom-LinuxCsvTree $Value[$key] }
    [pscustomobject]$object
}

function Get-LinuxResultHeader([switch]$TextDetails) {
    $format = if ($TextDetails) { 'string' } else { 'json' }
    return (Get-LinuxCsvWriter) + "`n" + (@'
set -o pipefail
action_details_format=__DETAILS_FORMAT__
action_count=0
failures=()
csv_value Actions array ''
csv_value Failures array ''
record_action() {
    local path="Actions.$action_count" details="${4:-}"
    csv_value "$path.Category" string "$1"
    csv_value "$path.Name" string "$2"
    csv_value "$path.Status" string "$3"
    if [[ -n "$details" ]]; then csv_value "$path.Details" "$action_details_format" "$details"
    else csv_value "$path.Details" null ''; fi
    action_count=$((action_count+1))
}
record_failure() { failures+=("$1"); }
'@).Replace('__DETAILS_FORMAT__', $format)
}

function Get-LinuxResultFooter {
    return @'
csv_value HostName string "$(hostname -s)"
csv_value Platform string Linux
csv_value Success bool "$([[ ${#failures[@]} -eq 0 ]] && echo true || echo false)"
for index in "${!failures[@]}"; do csv_value "Failures.$index" string "${failures[$index]}"; done
'@
}

function Get-LinuxDeploymentUsers([array]$AllUsers) {
    foreach ($group in ($AllUsers | Group-Object BaseName)) {
        $group.Group |
            Where-Object { $null -ne $_.LinuxAccountType } |
            Sort-Object { $script:GroupMetadata[$_.GroupType].Priority } -Descending |
            Select-Object -First 1
    }
}

function Get-LinuxDeployScript {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [array]$AllUsers,

        [Parameter()]
        [switch]$SkipLuks,

        # [Parameter(ParameterSetName='disjoin', Mandatory=$true)]
        [switch]$Disjoin,

        # [Parameter(ParameterSetName='disjoin', Mandatory=$true)]
        [string]$b64kt,
        [string]$DomainPrincipal,

        [array]$Hooks = @(),
        [string]$MobileName,
        [string]$RunId,
        $SmbSource,
        [pscredential]$SmbCredential
    )

    # Resolve users according to metadata priority
    $linuxUsers = @(Get-LinuxDeploymentUsers -AllUsers $AllUsers)

    $header = Get-LinuxResultHeader

    $footer = Get-LinuxResultFooter

    # Assemble optional tasks in dependency order from the manifest selection.
    $selected = @(Get-DeploymentTaskSelection -Platform Linux -Phase Provisioning)
    $tasks = [System.Collections.Generic.List[string]]::new()
    $tasks.Add($header)
    foreach ($task in $selected) {
        switch ($task) {
            'CreateDirectory' { $tasks.Add((New-LinuxTask-CreateDirectory -Path '/mobiles/home')) }
            'Luks' { if (-not $SkipLuks) { $tasks.Add((New-LinuxTask-Luks -CurrentPass $script:Config.curLuks -NewPin $script:Config.encryptionPin)) } }
            'AddUsers' { if ($linuxUsers) { $tasks.Add((New-LinuxTask-AddUsers -Users $linuxUsers -HomeBase '/mobiles/home')) } }
        }
    }


    if ($Hooks) {
        $tasks.Add((Get-LinuxProcedureHookScript -Hooks $Hooks -MobileName $MobileName -Procedure 'Check-out' -RunId $RunId))
    }

    if ($SmbSource) { $tasks.Add((New-LinuxTask-Smb -Source $SmbSource -Credential $SmbCredential)) }

    if ($Disjoin) {
        if (-not $linuxUsers) { throw 'Domain departure requires at least one Linux account.' }
        foreach ($u in $linuxUsers) {
            $name = ConvertTo-BashArgument $u.LinuxName
            $tasks.Add(@"
# Verify the account is local, rather than merely resolvable through the domain.
if awk -F: -v user=$name '`$1 == user { found=1 } END { exit !found }' /etc/passwd; then
    record_action 'LocalAccess' $name 'Success'
else
    record_failure 'Expected local account $($u.LinuxName) is missing'
fi
"@)
            if ($u.LinuxAccountType -eq [LinuxAccountType]::Wheel) {
                $tasks.Add(@"
if ! id -nG $name | tr ' ' '\n' | grep -qx wheel; then
    record_failure 'Expected wheel membership for $($u.LinuxName) is missing'
fi
"@)
            }
        }
        $tasks.Add((New-LinuxTask-LeaveDomain -b64Ktab $b64kt -Principal $DomainPrincipal))
    }

    # Standardized CSV output
    $tasks.Add($footer)

    return ($tasks -join "`n`n")
}

function New-LinuxUnregisterTask-Users {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [array]$Users,

        [bool]$Archive = $true,

        [string]$HomeBase = '/mobiles/home',

        [string]$ArchiveRoot = '/mobiles/archive'
    )

    $blocks = [System.Collections.Generic.List[string]]::new()

    $archiveValue = $Archive.ToString().ToLowerInvariant()

    $blocks.Add(@"
archive=$archiveValue
mobileHome='$HomeBase'
archiveRoot='$ArchiveRoot'

monthYear=`$(date '+%m-%Y')
timeStamp=`$(date '+%Y%m%d')
archivePath="`$archiveRoot/`$monthYear"

if [[ "`$archive" == true ]]; then
    if dzdo mkdir -p "`$archivePath" &>/dev/null; then
        record_action 'ArchiveDirectory' "`$archivePath" 'Success'
    else
        record_action 'ArchiveDirectory' "`$archivePath" 'Failed'
        record_failure "Archive directory '`$archivePath': failed to create"
    fi
fi
"@)

    foreach ($u in $Users) {
        $name = $u.LinuxName

        $blocks.Add(@"
# Task: Remove User: $name

username='$name'
homePath="`$mobileHome/`$username"
canRemove=true

#
# Archive the profile first, if requested.
#
if [[ "`$archive" == true && -d "`$homePath" ]]; then
    archiveFile="`$archivePath/`$username-`$timeStamp.tar.gz"

    if dzdo tar -czf "`$archiveFile" -C "`$(dirname "`$homePath")" "`$(basename "`$homePath")" &>/dev/null; then
        record_action 'ProfileArchive' "`$username" 'Success'
    else
        record_action 'ProfileArchive' "`$username" 'Failed'
        record_failure "Profile archive '`$username': failed"
        canRemove=false
    fi
fi

#
# Remove the account.
#
if id "`$username" &>/dev/null; then
    if [[ "`$canRemove" == true ]]; then
        if dzdo userdel -r "`$username" &>/dev/null; then
            record_action 'UserRemoval' "`$username" 'Success'
        else
            record_action 'UserRemoval' "`$username" 'Failed'
            record_failure "User removal '`$username': failed"
        fi
    fi
else
    record_action 'UserRemoval' "`$username" 'Success'

    #
    # userdel can't clean an orphaned home.
    #
    if [[ -d "`$homePath" && "`$canRemove" == true ]]; then
        if dzdo rm -rf -- "`$homePath" &>/dev/null; then
            record_action 'ProfileRemoval' "`$username" 'Success'
        else
            record_action 'ProfileRemoval' "`$username" 'Failed'
            record_failure "Profile removal '`$username': failed"
        fi
    fi
fi
"@)
    }

    return ($blocks -join "`n`n")
}

function Get-LinuxUnregisterScript {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [array]$AllUsers,

        [bool]$Archive = $true,

        [array]$Hooks = @(),
        [string]$MobileName,
        [string]$RunId
    )

    #
    # Resolve canonical Linux account for each user.
    #
    $linuxUsers = @(Get-LinuxDeploymentUsers -AllUsers $AllUsers)

    $header = Get-LinuxResultHeader -TextDetails

    $tasks = [System.Collections.Generic.List[string]]::new()
    $tasks.Add($header)
    if ($Hooks) {
        $tasks.Add((Get-LinuxProcedureHookScript -Hooks $Hooks -MobileName $MobileName -Procedure 'Check-in' -RunId $RunId))
        $tasks.Add('if (( ${#failures[@]} == 0 )); then')
        $tasks.Add(':')
    }


    $tasks.Add((New-LinuxTask-RestoreSmbBoot))

    if ($linuxUsers) {
        $tasks.Add(
            (New-LinuxUnregisterTask-Users `
                -Users $linuxUsers `
                -Archive $Archive)
        )
    }

    if ($Hooks) {
        $tasks.Add('else')
        $tasks.Add("record_action 'Cleanup' 'Built-in cleanup' 'Skipped'")
        $tasks.Add('fi')
    }

    $footer = Get-LinuxResultFooter

    $tasks.Add($footer)

    return ($tasks -join "`n`n")
}

#endregion

#region Windows information collectors

function Get-WindowsCollector-Registry {
    return ({
            function Read-MobileRegistryKey {
                param([Parameter(Mandatory)][string]$Path)
                try {
                    $values = Get-ItemProperty -LiteralPath $Path -ErrorAction Stop
                    [PSCustomObject]@{ Path = $Path; Status = 'Found'; Values = $values; Error = $null }
                } catch {
                    $missing = $_.CategoryInfo.Category -eq [System.Management.Automation.ErrorCategory]::ObjectNotFound
                    [PSCustomObject]@{
                        Path = $Path
                        Status = if ($missing) { 'Missing' } else { 'Error' }
                        Values = $null
                        Error = if ($missing) { $null } else { $_.Exception.Message }
                    }
                }
            }
        }).ToString()
}

function Get-WindowsCollector-DiskSpace {
    return ({
            function Get-DiskSpace {
                param([int]$MinimumFreeGB = 20, [int]$MinimumFreePercent = 10)

                $volumes = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType = 3' -ErrorAction Stop | ForEach-Object {
                        $freeGB = [math]::Round($_.FreeSpace / 1GB, 2)
                        $totalGB = [math]::Round($_.Size / 1GB, 2)
                        $freePercent = if ($_.Size -gt 0) { [math]::Round(100 * $_.FreeSpace / $_.Size, 1) } else { 0 }

                        [PSCustomObject]@{
                            Drive       = $_.DeviceID
                            TotalGB     = $totalGB
                            FreeGB      = $freeGB
                            FreePercent = $freePercent
                            LowSpace    = ($freeGB -lt $MinimumFreeGB -or $freePercent -lt $MinimumFreePercent)
                        }
                    })

                return [PSCustomObject]@{
                    Volumes = $volumes
                    LowSpace = @($volumes | Where-Object LowSpace).Count -gt 0
                }
            }
        }).ToString()

}

function Get-WindowsCollector-Symantec {
    return ({
            function Get-SymantecInformation {
                # Broadcom article 181033: native path for 14.3 RU5+, WOW6432Node for older x64 agents.
                $registrations = @(foreach ($path in @(
                            'HKLM:\SOFTWARE\Symantec\Symantec Endpoint Protection\CurrentVersion\Public-Opstate'
                            'HKLM:\SOFTWARE\WOW6432Node\Symantec\Symantec Endpoint Protection\CurrentVersion\Public-Opstate'
                        )) { Read-MobileRegistryKey -Path $path })
                $found = @($registrations | Where-Object Status -eq 'Found')
                $errors = @($registrations | Where-Object Status -eq 'Error')
                $definitions = $found | Where-Object {
                    -not [string]::IsNullOrWhiteSpace([string]$_.Values.LatestVirusDefsDate)
                } | Select-Object -First 1

                [PSCustomObject]@{
                    Status = if ($definitions) { 'Collected' } elseif ($errors.Count) { 'CollectionFailed' }
                    elseif ($found.Count) { 'DefinitionsUnavailable' } else { 'NotDetected' }
                    # Preserve the vendor value; do not guess a date format or time zone.
                    DefinitionDate = if ($definitions) { $definitions.Values.LatestVirusDefsDate } else { $null }
                    DefinitionRevision = if ($definitions) { $definitions.Values.LatestVirusDefsRevision } else { $null }
                    SourcePath = if ($definitions) { $definitions.Path } else { $null }
                    Registrations = $registrations
                    Failures = @($errors | ForEach-Object { "$($_.Path): $($_.Error)" })
                }
            }
        }).ToString()
}

function Get-WindowsInformationBlock {
    $parts = [System.Collections.Generic.List[string]]::new()

    # 1. Inject Child Functions
    $parts.Add((Get-WindowsCollector-Registry))
    $parts.Add((Get-WindowsCollector-Symantec))
    $parts.Add((Get-WindowsCollector-DiskSpace))

    # 2. Add System Baseline & Aggregator Script
    $parts.Add(({
                # OS Build to Friendly Name Mapping
                $osInfo = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion'
                $keys = @(
                    "CurrentMajorVersionNumber"
                    "CurrentMinorVersionNumber"
                    "CurrentBuild"
                    "UBR"
                )
                
                $kernelString = ($keys | % { "$($osInfo.$_)"}) -join '.'

                function Get-WinVersion {
                    param([int]$buildNumber)
                    $map = @{
                        2600  = "WINXP";    3790  = "WINXP64"; 6002  = "WINVISTA"; 7601  = "WIN7"
                        9200  = "WIN8";     9600  = "WIN8.1";  10240 = "WIN10-1507"; 10586 = "WIN10-1511"
                        14393 = "WIN10-1607"; 15063 = "WIN10-1703"; 16299 = "WIN10-1709"; 17134 = "WIN10-1803"
                        17763 = "WIN10-1809"; 18362 = "WIN10-1903"; 18363 = "WIN10-1909"; 19041 = "WIN10-2004"
                        19042 = "WIN10-20H2"; 19043 = "WIN10-21H1"; 19044 = "WIN10-21H2"; 19045 = "WIN10-22H2"
                        22000 = "WIN11-21H2"; 22621 = "WIN11-22H2"; 22631 = "WIN11-23H2"; 26100 = "WIN11-24H2"
                        26200 = "WIN11-25H2"; 28000 = "WIN11-26H1"; 26300 = "WIN11-26H2"
                    }
                    if ($map.ContainsKey($buildNumber)) { "$($map[$buildNumber])-$buildNumber" } else { "WIN-UNK-$buildNumber" }
                }

                $osString = Get-WinVersion ([int]$osInfo.CurrentBuildNumber)
                $cores = (Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Measure-Object -Property NumberOfCores -Sum).Sum

                # License Activation Check
                $activation = Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'" -ErrorAction SilentlyContinue |
                    Where-Object PartialProductKey |
                    Select-Object -First 1 -ExpandProperty LicenseStatus

                $licenseStatusMap = @{
                    0 = 'Unlicensed'; 1 = 'Licensed'; 2 = 'OOB Grace'; 3 = 'OOT Grace'
                    4 = 'Non-Genuine Grace'; 5 = 'Notification'; 6 = 'Extended Grace'
                }
                $activationStatus = if ($null -ne $activation) { $licenseStatusMap[[int]$activation] } else { 'Unknown' }

                # Execute Modular Collectors
                $symantecInfo = Get-SymantecInformation
                $diskInfo    = Get-DiskSpace

                $systemDrive = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }
                $systemDisk  = $diskInfo.Volumes | Where-Object Drive -eq $systemDrive | Select-Object -First 1

                [PSCustomObject]@{
                    HostName = $env:COMPUTERNAME
                    Platform = $osString

                    Summary = [PSCustomObject]@{
                        Kernel              = $kernelString
                        Cores               = $cores
                        AVDefs              = $symantecInfo.DefinitionDate
                        AVDefsRevision      = $symantecInfo.DefinitionRevision
                        AVDefsStatus        = $symantecInfo.Status
                        License             = $activationStatus
                        DiskFreeGB          = $systemDisk.FreeGB
                        DiskLow             = $diskInfo.LowSpace
                    }

                    Details = [PSCustomObject]@{
                        Disks    = $diskInfo.Volumes
                        Symantec = $symantecInfo
                    }
                }
            }).ToString())

    return [scriptblock]::Create($parts -join "`n`n")
}

#endregion

#region Linux information collectors

function Get-LinuxCollector-DiskSpace {
    return @'
disk_paths=('/')
if [[ -d /mobiles/home ]]; then disk_paths+=('/mobiles/home'); fi
csv_value Details.Disks array ''
index=0
while IFS='|' read -r device total free mount; do
    path="Details.Disks.$index"
    csv_value "$path.Device" string "$device"
    csv_value "$path.MountPoint" string "$mount"
    total_gb="$(awk -v n="$total" 'BEGIN {printf "%.2f", n/1048576}')"
    free_gb="$(awk -v n="$free" 'BEGIN {printf "%.2f", n/1048576}')"
    free_percent="$(awk -v f="$free" -v t="$total" 'BEGIN {printf "%.1f", (t>0 ? f/t*100 : 0)}')"
    csv_value "$path.TotalGB" number "$total_gb"
    csv_value "$path.FreeGB" number "$free_gb"
    csv_value "$path.FreePercent" number "$free_percent"
    if [[ "$mount" == / ]]; then csv_value Summary.DiskFreeGB number "$free_gb"; fi
    index=$((index+1))
done < <(df -Pk "${disk_paths[@]}" 2>/dev/null | awk 'NR>1 && !seen[$1]++ {printf "%s|%s|%s|%s\n", $1,$2,$4,$6}')
'@
}

function Get-LinuxInformationScript {
    return (Get-LinuxCsvWriter) + "`n" + (Get-LinuxCollector-DiskSpace) + "`n" + @'
csv_value HostName string "$(hostname -s)"
csv_value Platform string "$(. /etc/os-release && echo "${ID^^}-${VERSION_ID}")"
csv_value Summary.Kernel string "$(uname -r)"
csv_value Summary.Cores number "$(nproc)"
csv_value Summary.AVDefs string "$(clamscan -V 2>/dev/null | awk -F'/' '{print $NF}' | xargs -I{} date -d "{}" +'%Y/%m/%d' 2>/dev/null)"
csv_value Summary.License null ''
csv_value Summary.DiskLow bool false
'@
}

#endregion

#region Information collection orchestration and legacy collectors

function Invoke-InformationCollector([array]$winComputers, [array]$linComputers, [string]$sshKeyPath) {
    $winResult = @()
    $linResult = @()

    # --- Windows Node Processing ---
    if (@($winComputers).Count -gt 0) {
        $winFails = [System.Collections.Generic.List[object]]::new()
        $winScriptBlock = Get-WindowsInformationBlock

        $rawWindows = Invoke-Command `
            -ComputerName $winComputers `
            -ScriptBlock $winScriptBlock `
            -ErrorAction SilentlyContinue `
            -ErrorVariable winFails

        $winResult = @(
            foreach ($r in $rawWindows) {
                [PSCustomObject]@{
                    HostName = $r.HostName
                    Platform = $r.Platform
                    PlatformFamily = 'Windows'
                    Success  = $true
                    Summary  = $r.Summary
                    Details  = $r.Details
                    Failures = @()
                }
            }
        )

        foreach ($computer in $winComputers) {
            if ($winResult.HostName -contains $computer) { continue }

            $hostErrors = @($winFails | Where-Object { $_.TargetObject -eq $computer -or $_.OriginInfo.PSComputerName -eq $computer })
            $winResult += [PSCustomObject]@{
                HostName = $computer
                Platform = 'Windows'
                PlatformFamily = 'Windows'
                Success  = $false
                Summary  = $null
                Details  = $null
                Failures = if ($hostErrors) { @($hostErrors.Exception.Message) } else { @('No result returned from remote host.') }
            }
        }
    }

    # --- Linux Node Processing ---
    if (@($linComputers).Count -gt 0) {
        $bashScript = Get-LinuxInformationScript

        $rawLinux = Invoke-Linux `
            -Computers $linComputers `
            -Script $bashScript `
            -KeyPath $sshKeyPath

        $linResult = @(
            foreach ($r in $rawLinux) {
                if ($r.ExitCode -ne 0) {
                    [PSCustomObject]@{
                        HostName = $r.Target
                        Platform = 'Linux'
                        PlatformFamily = 'Linux'
                        Success  = $false
                        Summary  = $null
                        Details  = $null
                        Failures = @(if ($r.StdErr) { $r.StdErr } else { "SSH exited with code $($r.ExitCode)" })
                    }
                    continue
                }

                try {
                    $p = ConvertFrom-LinuxCsv $r.StdOut
                    [PSCustomObject]@{
                        HostName = $p.HostName
                        Platform = $p.Platform
                        PlatformFamily = 'Linux'
                        Success  = $true
                        Summary  = $p.Summary
                        Details  = $p.Details
                        Failures = @()
                    }
                } catch {
                    [PSCustomObject]@{
                        HostName = $r.Target
                        Platform = 'Linux'
                        PlatformFamily = 'Linux'
                        Success  = $false
                        Summary  = $null
                        Details  = $null
                        Failures = @("Invalid Linux response: $($_.Exception.Message)")
                    }
                }
            }
        )
    }

    return @($winResult) + @($linResult)
}

#endregion

#region AV scans and readiness reporting

function Get-MobileDefinitionAssessment([string]$Date, [ValidateRange(0, 3650)][int]$MaximumAgeDays = 30) {
    $parsed = [datetime]::MinValue
    $valid = [datetime]::TryParseExact($Date, [string[]]@('yyyy-MM-dd', 'yyyy/MM/dd', 'yyyyMMdd'),
        [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$parsed)
    if (-not $valid) { return [PSCustomObject]@{ Status = 'Unknown'; Date = $Date; AgeDays = $null } }
    $age = ([datetime]::UtcNow.Date - $parsed.Date).Days
    [PSCustomObject]@{
        Status = if ($age -lt 0) { 'FutureDate' } elseif ($age -gt $MaximumAgeDays) { 'Stale' } else { 'Current' }
        Date = $Date; AgeDays = $age
    }
}

function Get-WindowsScanWorker {
    return {
        param([string]$RunDirectory)
        $ErrorActionPreference = 'Stop'
        $options = Get-Content (Join-Path $RunDirectory 'options.json') -Raw | ConvertFrom-Json
        [datetime]::UtcNow.ToString('o') | Set-Content (Join-Path $RunDirectory 'started-utc') -Encoding UTF8
        'Running' | Set-Content (Join-Path $RunDirectory 'status') -Encoding UTF8
        $process = $null
        $code = 2
        try {
            $arguments = @('/Sync')
            if ($options.SymantecScanName) {
                if ($options.SymantecScanName -match '["\r\n]') { throw 'Invalid Symantec scan name.' }
                $arguments += '/ScanName "' + $options.SymantecScanName + '"'
            } else {
                foreach ($path in $options.WindowsScanPaths) {
                    if ([string]::IsNullOrWhiteSpace($path) -or $path -match '["\r\n]') { throw 'Invalid scan path.' }
                    $arguments += '/ScanDir "' + $path.TrimEnd('\') + '"'
                }
            }
            $process = Start-Process -FilePath $options.SymantecScanExecutable -ArgumentList $arguments -PassThru `
                -RedirectStandardOutput (Join-Path $RunDirectory 'stdout.txt') `
                -RedirectStandardError (Join-Path $RunDirectory 'stderr.txt') -ErrorAction Stop
            if ($process.WaitForExit([int]($options.ScanTimeoutMinutes * 60000))) {
                $process.WaitForExit()
                $code = $process.ExitCode
            } else {
                $process.Kill()
                $process.WaitForExit()
                $code = 124
            }
        } catch { $_.Exception.Message | Set-Content (Join-Path $RunDirectory 'error') -Encoding UTF8 }
        finally {
            if ($process) { $process.Dispose() }
            $code | Set-Content (Join-Path $RunDirectory 'exit-code') -Encoding UTF8
            [datetime]::UtcNow.ToString('o') | Set-Content (Join-Path $RunDirectory 'completed-utc') -Encoding UTF8
            'finished' | Set-Content (Join-Path $RunDirectory 'status') -Encoding UTF8
            $pointer = Join-Path (Split-Path $RunDirectory -Parent) 'completed'
            $RunDirectory | Set-Content "$pointer.tmp" -Encoding UTF8
            Move-Item "$pointer.tmp" $pointer -Force
        }
    }
}

function Read-WindowsScan([string]$Directory) {
    if (-not $Directory) { return }
    if (-not (Test-Path (Join-Path $Directory 'status'))) {
        # Retain reports from the previous JSON-based workers.
        if (Test-Path (Join-Path $Directory 'result.json')) { Get-Content (Join-Path $Directory 'result.json') -Raw | ConvertFrom-Json }
        return
    }
    $scan = [ordered]@{ RunDirectory = $Directory }
    foreach ($field in @{ Status='status'; StartedUtc='started-utc'; CompletedUtc='completed-utc'; ExitCode='exit-code'; Error='error' }.GetEnumerator()) {
        $file = Join-Path $Directory $field.Value
        $scan[$field.Key] = if (Test-Path $file) { ([string](Get-Content $file -Raw)).Trim() } else { $null }
    }
    $scan.ExitCode = if ($scan.ExitCode -match '^-?\d+$') { [int]$scan.ExitCode } else { $null }
    $scan.StdOutPath = Join-Path $Directory 'stdout.txt'
    $scan.StdErrPath = Join-Path $Directory 'stderr.txt'
    if (Test-Path (Join-Path $Directory 'options.json')) {
        $options = Get-Content (Join-Path $Directory 'options.json') -Raw | ConvertFrom-Json
        $scan.ScanPaths = $options.WindowsScanPaths
        $scan.ScanName = $options.SymantecScanName
    }
    [PSCustomObject]$scan
}

function Start-WindowsScanJob {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Options, [Parameter(Mandatory)][scriptblock]$Worker,
        [Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Executable)
    $taskName = 'Mobiles-PreflightAV'
    if ($Root -match '["\r\n]') { throw 'Invalid Windows scan state directory.' }
    # Workers execute as SYSTEM: their directory must not inherit user-write access.
    New-Item -ItemType Directory -Path $root -Force -ErrorAction Stop | Out-Null
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $root -AclObject $acl -ErrorAction Stop
    $runDirectory = Join-Path $root ([guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $runDirectory -ErrorAction Stop | Out-Null
    $workerOptions = [PSCustomObject]@{
        SymantecScanExecutable = $executable; SymantecScanName = $Options.SymantecScanName
        WindowsScanPaths = $Options.WindowsScanPaths; ScanTimeoutMinutes = $Options.ScanTimeoutMinutes
    }
    $workerOptions | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $runDirectory 'options.json') -Encoding UTF8
    $saved = [PSCustomObject]@{ Status='Starting'; StartedUtc=[datetime]::UtcNow.ToString('o'); CompletedUtc=$null }
    $saved.StartedUtc | Set-Content (Join-Path $runDirectory 'started-utc') -Encoding UTF8
    'Starting' | Set-Content (Join-Path $runDirectory 'status') -Encoding UTF8
    $runDirectory | Set-Content (Join-Path $root 'latest.tmp') -Encoding UTF8
    Move-Item (Join-Path $root 'latest.tmp') (Join-Path $root 'latest') -Force
    try {
        $invocation = "& {`n$($Worker.ToString())`n} -RunDirectory '$($runDirectory.Replace("'", "''"))'"
        $timeLimit = [Xml.XmlConvert]::ToString([TimeSpan]::FromMinutes($Options.ScanTimeoutMinutes + 5))
        $taskXml = New-TaskXML -Description 'Mobile AV scan' -ToEncode $invocation `
            -TriggerConfigs @() -ExecutionTimeLimit $timeLimit
        Register-ScheduledTask -TaskName $taskName -Xml $taskXml -User SYSTEM -Force -ErrorAction Stop | Out-Null
        Start-ScheduledTask -TaskName $taskName -ErrorAction Stop
        $status = 'Starting'
    } catch {
        $saved.Status = 'Failed'
        $saved | Add-Member -NotePropertyName Error -NotePropertyValue $_.Exception.Message
        'Failed' | Set-Content (Join-Path $runDirectory 'status') -Encoding UTF8
        $_.Exception.Message | Set-Content (Join-Path $runDirectory 'error') -Encoding UTF8
        throw
    }
    [PSCustomObject]@{ RunDirectory = $runDirectory; State = $saved }
}


function Get-WindowsScanState {
    param($Options, [scriptblock]$Worker)
    $root = if ($Options.WindowsScanStateDirectory) { $Options.WindowsScanStateDirectory } else { Join-Path $env:ProgramData 'Mobiles\Preflight' }
    $mutex = [Threading.Mutex]::new($false, 'Global\Mobiles-PreflightAV')
    $locked = $false
    try {
        try { $locked = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked = $true }
        if (-not $locked) { return [PSCustomObject]@{ Status='Starting'; StateDirectory=$root } }
        $directory = $null; $previous = $null
        if (Test-Path (Join-Path $root 'latest')) { $directory = (Get-Content (Join-Path $root 'latest') -Raw).Trim() }
        elseif (Test-Path (Join-Path $root 'latest.json')) { $directory = (Get-Content (Join-Path $root 'latest.json') -Raw | ConvertFrom-Json).RunDirectory }
        $current = Read-WindowsScan $directory
        if (Test-Path (Join-Path $root 'completed')) { $previous = Read-WindowsScan ((Get-Content (Join-Path $root 'completed') -Raw).Trim()) }
        elseif (Test-Path (Join-Path $root 'completed.json')) { $previous = Get-Content (Join-Path $root 'completed.json') -Raw | ConvertFrom-Json }
        $native = $null
        $activeValues = @(1,2,3,5,6,7,8,11,12,13,14,15,16,17,18,19,20,21,22)
        foreach ($path in @('HKLM:\SOFTWARE\Symantec\Symantec Endpoint Protection\AV','HKLM:\SOFTWARE\WOW6432Node\Symantec\Symantec Endpoint Protection\AV')) {
            $key = Read-MobileRegistryKey $path
            if ($key.Status -eq 'Found' -and $null -ne $key.Values.GlobalScanStatus) {
                $native = [int]$key.Values.GlobalScanStatus
                if ($native -in $activeValues) { break }
            }
        }
        $task = Get-ScheduledTask -TaskName 'Mobiles-PreflightAV' -ErrorAction SilentlyContinue
        $status = if ($current) { $current.Status } elseif ($native -eq 4) { 'CompletedNeedsReview' } elseif ($native -eq 10) { 'Interrupted' } else { 'NotStarted' }
        if ($task.State -in @('Running','Queued') -or $native -in $activeValues) { $status='Running' }
        elseif ($status -in @('Starting','Running')) {
            $started = if ($current.StartedUtc -is [datetime]) { $current.StartedUtc.ToUniversalTime() }
            elseif ($current.StartedUtc) { [DateTimeOffset]::Parse($current.StartedUtc).UtcDateTime } else { [datetime]::MinValue }
            $status = if ($status -eq 'Starting' -and ([datetime]::UtcNow - $started).TotalSeconds -lt 60) { 'Starting' } else { 'Interrupted' }
        }
        if ($Options.StartScan -and $status -notin @('Starting','Running') -and ($Options.Rescan -or $status -eq 'NotStarted')) {
            $candidates = @($Options.SymantecScanExecutable)
            foreach ($directory in @($env:ProgramFiles,${env:ProgramFiles(x86)})) {
                if ($directory) { $candidates += Join-Path $directory 'Symantec\Symantec Endpoint Protection\DoScan.exe' }
            }
            $executable = $candidates | Where-Object { $_ -and (Test-Path $_ -PathType Leaf) } | Select-Object -First 1
            if (-not $executable) { throw 'Symantec DoScan.exe was not found.' }
            $job = Start-WindowsScanJob $Options $Worker $root $executable
            $current=$job.State; $status='Starting'
        }
        $logs = if ($env:ProgramData) {
            $paths = @(
                'Symantec\Symantec Endpoint Protection\*\Data\Logs\AV\*'
                'Symantec\Symantec Endpoint Protection\Logs\*'
                'Symantec\Symantec Endpoint Protection\Logs\AV\*'
                'Symantec\Syamentec Endpoint Protection\Logs\*'
                'Symantec\Syamentec Endpoint Protection\Logs\AV\*'
            ) | ForEach-Object { Join-Path $env:ProgramData $_ }
            @(Get-ChildItem -Path $paths -File -ErrorAction SilentlyContinue | Sort-Object FullName -Unique |
                    Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 3 | ForEach-Object {
                        $tail=(Get-Content $_.FullName -Tail 40 -ErrorAction SilentlyContinue) -join "`n"
                        [PSCustomObject]@{ Path=$_.FullName; ModifiedUtc=$_.LastWriteTimeUtc.ToString('o'); Tail=$tail.Substring(0,[Math]::Min(65536,$tail.Length)) }
                    })
        } else { @() }
        [PSCustomObject]@{ Status=$status; StateDirectory=$root; Current=$current; LastCompleted=$previous; NativeScanStatus=$native; LatestAVLogs=@($logs) }
    } finally { if ($locked) { $mutex.ReleaseMutex() }; $mutex.Dispose() }
}

function Get-WindowsScanBlock {
    $parts = @('param($Options)',(Get-WindowsCollector-Registry),(Get-WindowsCollector-Symantec))
    foreach ($name in @('ConvertTo-Base64','New-TaskXML','Read-WindowsScan','Start-WindowsScanJob','Get-WindowsScanState')) {
        $parts += 'function ' + $name + ' {' + (Get-Command $name).Definition + '}'
    }
    $parts += '$scanWorker = {' + (Get-WindowsScanWorker).ToString() + '}'
    $parts += ({
            $symantec = Get-SymantecInformation
            $date = [string]$symantec.DefinitionDate
            if ($date -match '^(\d{4})[-/](\d{2})[-/](\d{2})(?:$|[ T])') { $date = '{0}-{1}-{2}' -f $Matches[1],$Matches[2],$Matches[3] }
            elseif ($date -notmatch '^\d{8}$') { $date = '' }
            try { $scan = Get-WindowsScanState -Options $Options -Worker $scanWorker }
            catch { $scan = [PSCustomObject]@{ Status='Failed'; Current=[PSCustomObject]@{ Error=$_.Exception.Message } } }
            [PSCustomObject]@{ HostName=$env:COMPUTERNAME; Platform='Windows'; DefinitionDate=$date; Scan=$scan; Inventory=$symantec }
        }).ToString()
    [scriptblock]::Create($parts -join "`n")
}

function Get-LinuxScanWorker {
    return @'
#!/usr/bin/env bash
set -o pipefail
run_dir="$1"
source "$run_dir/options.sh"
export PATH LC_ALL=C
printf '%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$run_dir/started-utc"
printf 'Running\n' > "$run_dir/status"
exclude_args=(--exclude-dir='^/(proc|sys|dev|run)(/|$)')
# Discover NFS in the scanner's namespace, including bind mounts. No JSON state machinery.
if [[ -r /proc/self/mountinfo ]]; then
    while IFS= read -r record; do
        fields="${record%% - *}"; filesystem="${record#* - }"; filesystem="${filesystem%% *}"
        [[ "$filesystem" == nfs || "$filesystem" == nfs4 ]] || continue
        read -r mount_id parent_id device mount_root target remainder <<< "$fields"
        printf -v target '%b' "$target"
        printf '%s\0' "$target" >> "$run_dir/excluded-nfs"
        pattern="$(printf '%s' "$target" | sed 's/[][\\.^$*+?(){}|]/\\&/g')"
        if [[ "$target" == / ]]; then exclude_args+=(--exclude-dir='^/')
        else exclude_args+=("--exclude-dir=^${pattern}(/|$)"); fi
    done < /proc/self/mountinfo
    if timeout --kill-after=30 "$scan_timeout" clamscan --recursive --infected --stdout --log="$run_dir/clamav.log" \
        "${exclude_args[@]}" -- "${scan_paths[@]}" > "$run_dir/stdout.txt" 2> "$run_dir/stderr.txt"; then
        code=0
    else code=$?; fi
else
    printf 'Cannot read mountinfo; NFS exclusions could not be determined\n' > "$run_dir/stderr.txt"
    code=2
fi
printf '%s\n' "$code" > "$run_dir/exit-code"
printf '%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$run_dir/completed-utc"
printf 'finished\n' > "$run_dir/status"
printf '%s\n' "$run_dir" > "$(dirname "$run_dir")/completed.tmp"
mv -f "$(dirname "$run_dir")/completed.tmp" "$(dirname "$run_dir")/completed"
'@
}

function Get-LinuxScanScript($Options) {
    $root = if ($Options.LinuxScanStateDirectory) { $Options.LinuxScanStateDirectory } else { '/var/log/mobiles/preflight' }
    if (-not $root.StartsWith('/')) { throw 'LinuxScanStateDirectory must be an absolute path.' }
    $directories = if ($Options.LinuxToolDirectories) { @($Options.LinuxToolDirectories) } else { @('/usr/local/sbin','/usr/local/bin','/usr/sbin','/usr/bin','/sbin','/bin') }
    foreach ($directory in $directories) {
        if (-not $directory.StartsWith('/') -or $directory -match '[:\r\n]') { throw 'Invalid Linux tool directory.' }
    }
    $prefix = @"
export PATH=$(ConvertTo-BashArgument ($directories -join ':'))
state_root=$(ConvertTo-BashArgument $root)
legacy_run_dir=$(ConvertTo-BashArgument ([string]$Options.LegacyRunDirectory))
legacy_unit=$(ConvertTo-BashArgument ([string]$Options.LegacyUnit))
scan_paths=($(@($Options.LinuxScanPaths | ForEach-Object { ConvertTo-BashArgument $_ }) -join ' '))
scan_timeout=$([int]$Options.ScanTimeoutMinutes * 60)
start_scan=$(([bool]$Options.StartScan).ToString().ToLowerInvariant())
rescan=$(([bool]$Options.Rescan).ToString().ToLowerInvariant())
"@
    $body = @'
set -o pipefail
export LC_ALL=C
umask 077
command -v flock >/dev/null || { echo "AV scan requires flock; searched PATH=$PATH" >&2; exit 2; }
mkdir -p "$state_root" && chmod 700 "$state_root" || exit 2
exec 9> "$state_root/dispatch.lock"
read_scan() {
    local dir="$1" path="$2" code
    if [[ ! -f "$dir/status" ]]; then
        if [[ -f "$dir/result.json" ]]; then csv_value "$path" json "$(cat "$dir/result.json")"; fi
        return
    fi
    csv_value "$path.RunDirectory" string "$dir"
    csv_value "$path.Status" string "$(cat "$dir/status")"
    csv_value "$path.StartedUtc" string "$(cat "$dir/started-utc")"
    csv_value "$path.CompletedUtc" string "$(cat "$dir/completed-utc")"
    code="$(cat "$dir/exit-code")"
    if [[ -n "$code" ]]; then csv_value "$path.ExitCode" number "$code"; else csv_value "$path.ExitCode" null ''; fi
    csv_value "$path.DefinitionVersion" string "$(cat "$dir/definition-version")"
    csv_list "$path.ScanPaths" "$dir/scan-paths"
    csv_list "$path.ExcludedNfsMounts" <(sort -zu "$dir/excluded-nfs")
    csv_value "$path.LogPath" string "$dir/clamav.log"
    csv_value "$path.StdOut" string "$(head -c 65536 "$dir/stdout.txt")"
    csv_value "$path.StdErr" string "$(head -c 65536 "$dir/stderr.txt")"
}
version="$(clamscan --version 2>/dev/null)"
definition_date="$(date -u -d "${version##*/}" +%F 2>/dev/null)"
run_dir=''; unit=''; status=NotStarted
csv_value Scan.Current null ''
csv_value Scan.LastCompleted null ''
if [[ -f "$state_root/latest" ]]; then run_dir="$(cat "$state_root/latest")"
elif [[ -n "$legacy_run_dir" ]]; then run_dir="$legacy_run_dir"
elif [[ -f "$state_root/latest.json" ]]; then
    # Let PowerShell read the historical JSON pointer; do not parse JSON in Bash.
    csv_value Scan.LegacyLatest json "$(cat "$state_root/latest.json")"
    status=LegacyIndex
fi
if [[ -n "$run_dir" ]]; then
    unit="${legacy_unit:-mobiles-preflight-av-$(basename "$run_dir").service}"
    if [[ -f "$run_dir/status" ]]; then status="$(cat "$run_dir/status")"
    elif [[ -f "$run_dir/result.json" ]]; then status=Legacy; fi
fi
active=false
if [[ -n "$unit" ]] && systemctl show -p ActiveState "$unit" 2>/dev/null | grep -Eq '^ActiveState=(active|activating|reloading)$'; then active=true; fi
for pid in $(pgrep -x clamscan 2>/dev/null); do
    process_state="$(ps -o stat= -p "$pid" 2>/dev/null)"
    if [[ -n "$process_state" && "$process_state" != Z* ]]; then active=true; fi
done
if [[ "$active" == true ]]; then status=Running
elif [[ "$status" == Starting || "$status" == Running ]]; then
    started="$(cat "$run_dir/started-utc")"
    started_epoch="$(date -u -d "$started" +%s 2>/dev/null || echo 0)"
    if [[ "$status" == Running ]] || (( $(date -u +%s) - started_epoch > 60 )); then status=Interrupted; fi
fi
if ! flock -n 9; then status=Starting
elif [[ "$start_scan" == true && "$status" != LegacyIndex && "$status" != Running && "$status" != Starting && ( "$rescan" == true || "$status" == NotStarted ) ]]; then
    run_dir="$(mktemp -d "$state_root/run-XXXXXXXXXX")" || exit 2
    unit="mobiles-preflight-av-$(basename "$run_dir").service"
    declare -p scan_paths scan_timeout PATH > "$run_dir/options.sh"
    for file in completed-utc exit-code excluded-nfs stdout.txt stderr.txt; do : > "$run_dir/$file"; done
    printf '%s\n' "$version" > "$run_dir/definition-version"
    printf '%s\0' "${scan_paths[@]}" > "$run_dir/scan-paths"
    date -u +%Y-%m-%dT%H:%M:%SZ > "$run_dir/started-utc"
    printf 'Starting\n' > "$run_dir/status"
    cat > "$run_dir/worker.sh" <<'MOBILE_CLAM_WORKER'
'@
    $after = @'
MOBILE_CLAM_WORKER
    printf '%s\n' "$run_dir" > "$state_root/latest.tmp"
    mv -f "$state_root/latest.tmp" "$state_root/latest"
    if systemd-run --unit="$unit" /bin/bash "$run_dir/worker.sh" "$run_dir" > "$run_dir/dispatch-out.txt" 2> "$run_dir/stderr.txt"; then status=Starting
    else status=Failed; printf 'Failed\n' > "$run_dir/status"; fi
fi
if [[ -n "$run_dir" ]]; then read_scan "$run_dir" Scan.Current; fi
if [[ -f "$state_root/completed" ]]; then read_scan "$(cat "$state_root/completed")" Scan.LastCompleted
elif [[ -f "$state_root/completed.json" ]]; then csv_value Scan.LastCompleted json "$(cat "$state_root/completed.json")"; fi
csv_value HostName string "$(hostname -s)"
csv_value Platform string Linux
csv_value DefinitionDate string "$definition_date"
csv_value DefinitionVersion string "$version"
csv_value Scan.Status string "$status"
csv_value Scan.Active bool "$active"
csv_value Scan.StateDirectory string "$state_root"
'@
    $worker = if ($Options.StartScan) { Get-LinuxScanWorker } else { '' }
    $delimiter='MOBILE_PREFLIGHT_'+[guid]::NewGuid().ToString('N')
    ("dzdo bash <<'$delimiter'`n"+$prefix+"`n"+(Get-LinuxCsvWriter)+"`n"+$body+"`n"+$worker+"`n"+$after+"`n$delimiter`n").Replace("`r`n","`n")
}

# Query first; only the controller decides whether definitions permit a new scan.
function Invoke-MobileScanQuery([string]$Platform, [array]$Computers, $Options, [switch]$StartScan) {
    $request=$Options.PSObject.Copy()
    $request | Add-Member StartScan ([bool]$StartScan) -Force
    $errors=@(); $raw=@(); $transportError=$null
    try {
        if ($Platform -eq 'Windows') {
            $raw=@(Invoke-Command -ComputerName $Computers -ScriptBlock (Get-WindowsScanBlock) -ArgumentList $request -ErrorAction SilentlyContinue -ErrorVariable errors)
        } else { $raw=@(Invoke-Linux -Computers $Computers -Script (Get-LinuxScanScript $request) -KeyPath $script:Config.SSHKeyPath) }
    } catch { $transportError=$_.Exception.Message }
    foreach ($computer in $Computers) {
        $request=$Options.PSObject.Copy()
        $request | Add-Member StartScan ([bool]$StartScan) -Force
        try {
            if ($Platform -eq 'Windows') {
                $result=$raw | Where-Object PSComputerName -eq $computer | Select-Object -First 1
                if (-not $result) {
                    $messages=@($errors | Where-Object { $_.TargetObject -eq $computer -or $_.OriginInfo.PSComputerName -eq $computer } | ForEach-Object { $_.Exception.Message }) -join '; '
                    throw "No scan result returned. $transportError $messages"
                }
            } else {
                $response=$raw | Where-Object Target -eq $computer | Select-Object -First 1
                if (-not $response) { throw "No scan result returned. $transportError" }
                if ($response.ExitCode -ne 0) { throw "SSH exited $($response.ExitCode): $($response.StdErr)" }
                $result=ConvertFrom-LinuxCsv $response.StdOut
                if ($result.Scan.LegacyLatest) {
                    $request | Add-Member -NotePropertyMembers @{ LegacyRunDirectory=[string]$result.Scan.LegacyLatest.RunDirectory; LegacyUnit=[string]$result.Scan.LegacyLatest.Unit } -Force
                    if (-not $request.LegacyRunDirectory.StartsWith('/')) { throw 'Invalid historical scan run directory.' }
                    $response=Invoke-Linux -Computers @($computer) -Script (Get-LinuxScanScript $request) -KeyPath $script:Config.SSHKeyPath
                    if ($response.ExitCode -ne 0) { throw "SSH exited $($response.ExitCode): $($response.StdErr)" }
                    $result=ConvertFrom-LinuxCsv $response.StdOut
                }
                if ($result.Scan.Status -eq 'Legacy') {
                    $status=$result.Scan.Current.Status
                    if ($status -eq 'Running') { $status='Interrupted' }
                    elseif ($status -eq 'Starting') {
                        $started=[datetime]::MinValue
                        if (-not [datetime]::TryParse([string]$result.Scan.Current.StartedUtc, [ref]$started) -or ([datetime]::UtcNow-$started.ToUniversalTime()).TotalSeconds -gt 60) { $status='Interrupted' }
                    }
                    $result.Scan.Status=$status
                }
            }
            [PSCustomObject]@{ Target=$computer; Result=$result; Error=$null }
        } catch { [PSCustomObject]@{ Target=$computer; Result=$null; Error=$_.Exception.Message } }
    }
}

function Get-MobileScanOutcome([string]$Platform, $Scan) {
    if ($Scan.Status -ne 'finished') { return $Scan.Status } # Also accepts legacy JSON results.
    if ($null -eq $Scan.ExitCode) { return 'Failed' }
    if ($Scan.ExitCode -in @(124,137)) { return 'TimedOut' }
    if ($Platform -eq 'Windows') { if ($Scan.ExitCode -eq 0) { return 'CompletedNeedsReview' }; return 'Failed' }
    switch ([int]$Scan.ExitCode) { 0 { 'Clean' }; 1 { 'ThreatsDetected' }; default { 'Failed' } }
}

function Get-MobileScanEvidence([string]$Platform, $Observation, $Options) {
    if ($Observation.Error) { throw $Observation.Error }
    $result=$Observation.Result
    # Accept the previous response shape during upgrades as well as stored legacy history.
    if ($result.ScanStatus -and $result.Actions) { return $result }
    if (-not $result.Scan.Status) { throw 'Malformed scan response.' }
    $definition=Get-MobileDefinitionAssessment -Date $result.DefinitionDate -MaximumAgeDays $Options.DefinitionMaxAgeDays
    $scan=$result.Scan
    $start = $scan.Status -notin @('Starting','Running') -and ($Options.Rescan -or $scan.Status -eq 'NotStarted')
    $blocked=$start -and -not $Options.Force -and $definition.Status -ne 'Current'
    if ($start -and -not $blocked) {
        $reply=@(Invoke-MobileScanQuery -Platform $Platform -Computers @($Observation.Target) -Options $Options -StartScan)[0]
        if ($reply.Error) { throw $reply.Error }
        $result=$reply.Result; $scan=$result.Scan
    }
    foreach ($attempt in @($scan.Current,$scan.LastCompleted)) {
        if ($attempt) { $attempt.Status=Get-MobileScanOutcome $Platform $attempt }
    }
    $status = if ($blocked) { 'BlockedDefinitions' } elseif ($scan.Status -eq 'finished') { Get-MobileScanOutcome $Platform $scan.Current } else { $scan.Status }
    $scope=$false; $definitions=$false
    if ($Platform -eq 'Linux' -and $scan.Current) {
        $scope=(ConvertTo-Json -InputObject @($scan.Current.ScanPaths) -Compress) -ceq (ConvertTo-Json -InputObject @($Options.LinuxScanPaths) -Compress)
        $definitions=$scan.Current.DefinitionVersion -ceq $result.DefinitionVersion
    }
    $scan | Add-Member -NotePropertyMembers @{ Status=$status; ScanBlocked=$blocked
        Note=$(if ($blocked) { 'Definitions are stale, unknown, or future-dated; use -Force to override.' })
    } -Force
    if ($Platform -eq 'Linux') { $scan | Add-Member -NotePropertyMembers @{ ScopeMatches=$scope; DefinitionsMatch=$definitions } -Force }
    else { $scan | Add-Member -NotePropertyMembers @{ DefinitionAssessment=$definition; Review='SEP completion is not a clean verdict; review native AV logs.' } -Force }
    $name=if ($Platform -eq 'Linux') { 'ClamAV' } else { 'Symantec' }
    $inventory=if ($Platform -eq 'Linux') { [PSCustomObject]@{ Version=$result.DefinitionVersion; DefinitionDate=$result.DefinitionDate } } else { $result.Inventory }
    $inventoryStatus = if ($inventory.Status) { $inventory.Status } elseif ($result.DefinitionDate) { 'Collected' } else { 'Unknown' }
    $actions=@([PSCustomObject]@{ Category='Inventory'; Name=$name; Status=$inventoryStatus; Details=$inventory })
    $actions += [PSCustomObject]@{ Category='AVScan'; Name=$name; Status=$status; Details=$scan }
    [PSCustomObject]@{ HostName=$Observation.Target; Platform=$Platform; DefinitionDate=$result.DefinitionDate; ScanStatus=$status
        LastScanStatus=$scan.LastCompleted.Status; LastScanCompletedUtc=$scan.LastCompleted.CompletedUtc
        ScanEvidenceCurrent=($scope -and $definitions); Actions=$actions
        Failures=@(if ($status -in @('Failed','TimedOut','Interrupted','ThreatsDetected')) { "$name scan: $status. $($scan.Current.Error) $($scan.Current.StdErr)" })
    }
}

function Invoke-MobileScan {
    <#
.SYNOPSIS
Start eligible AV scans or report running/latest scan results.
.DESCRIPTION
Uses Symantec on Windows and ClamAV on Linux. Scans run independently on endpoints;
repeat the command for status. Definition age, scope and timeout come from Preflight
configuration (default definition maximum age: 30 days). NFS mountpoints are excluded
from Linux scans. SEP completion still requires review of the native AV logs.
Scanning does not deploy users, configure SMB or leave the domain.
.PARAMETER MobileName
Definition whose Windows/Linux hosts should be scanned.
.PARAMETER Rescan
Request a fresh scan when idle instead of reusing completed results. Does not restart an active scan.
.PARAMETER Force
Bypass the definition-age gate for scan dispatch; stale definitions remain stale in readiness results.
.PARAMETER PassThru
Also return structured per-host records in addition to displaying/logging results.
.EXAMPLE
Invoke-MobileScan -MobileName Tmobile
Start eligible scans or report current/latest status.
.EXAMPLE
Invoke-MobileScan -MobileName Tmobile -Rescan -Force -PassThru
Request fresh scans despite the definition gate and capture structured results.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$MobileName,
        [switch]$Rescan,
        [switch]$Force,
        [switch]$PassThru
    )
    # Scan policy belongs in configuration; calls only request a fresh attempt or a gate override.
    [ValidateRange(0, 3650)][int]$DefinitionMaxAgeDays = $script:Config.Preflight.DefinitionMaxAgeDays
    [ValidateRange(1, 1440)][int]$ScanTimeoutMinutes = $script:Config.Preflight.ScanTimeoutMinutes
    $run = New-MobileRunLog -MobileName $MobileName -Procedure 'Scan'
    $results = [System.Collections.Generic.List[object]]::new()
    $runSuccess = $false
    $runStatus = 'Failed'
    try {
        $data = Get-MobileData -MobileName $MobileName
        $options = [PSCustomObject]@{
            Rescan = [bool]$Rescan; Force = [bool]$Force; DefinitionMaxAgeDays = $DefinitionMaxAgeDays; ScanTimeoutMinutes = $ScanTimeoutMinutes
            WindowsScanStateDirectory = $script:Config.Preflight.WindowsScanStateDirectory
            LinuxScanStateDirectory = $script:Config.Preflight.LinuxScanStateDirectory
            LinuxToolDirectories = $script:Config.Preflight.LinuxToolDirectories
            SymantecScanName = $script:Config.Preflight.SymantecScanName
            SymantecScanExecutable = $script:Config.Preflight.SymantecScanExecutable
            WindowsScanPaths = @($script:Config.Preflight.WindowsScanPaths)
            LinuxScanPaths = @($script:Config.Preflight.LinuxScanPaths)
        }
        if (-not $options.LinuxScanPaths.Count -or @($options.LinuxScanPaths | Where-Object { [string]::IsNullOrWhiteSpace($_) -or -not $_.StartsWith('/') }).Count) {
            throw 'Scan LinuxScanPaths must contain absolute paths.'
        }
        if (-not $options.WindowsScanPaths.Count -and -not $options.SymantecScanName) { throw 'Configure WindowsScanPaths or SymantecScanName.' }
        Write-MobileRunEvent -Run $run -Event 'Targets' -Data @{ Windows = @($data.Windows); Linux = @($data.Linux) }
        Write-MobileRunEvent -Run $run -Event 'ScanOptions' -Data $options
        foreach ($platform in @('Windows', 'Linux')) {
            $hosts = @($data.$platform)
            if (-not $hosts.Count) { continue }
            Write-Host "[+] Scan $platform targets: $($hosts -join ', '); scans status/start if needed."
            foreach ($observation in @(Invoke-MobileScanQuery -Platform $platform -Computers $hosts -Options $options)) {
                $target=$observation.Target
                try {
                    $result=Get-MobileScanEvidence -Platform $platform -Observation $observation -Options $options
                    $definition = Get-MobileDefinitionAssessment -Date $result.DefinitionDate -MaximumAgeDays $DefinitionMaxAgeDays
                    $actions = @($result.Actions) + @([PSCustomObject]@{
                            Category = 'Readiness'; Name = 'AV definition age'; Status = $definition.Status
                            Details = @{ Date = $definition.Date; AgeDays = $definition.AgeDays; MaximumAgeDays = $DefinitionMaxAgeDays }
                        })
                    $ready = $definition.Status -eq 'Current' -and $result.ScanStatus -eq 'Clean' -and $result.ScanEvidenceCurrent -ne $false -and -not $result.Failures
                    $entry = [PSCustomObject]@{
                        HostName = $target; Platform = $platform; Success = $ready
                        Readiness = if ($ready) { 'Ready' } elseif ($result.Failures) { 'Failed' }
                        elseif ($result.ScanStatus -in @('Starting', 'Running', 'NotStarted')) { 'Pending' } else { 'NeedsReview' }
                        Definitions = $definition.Status; Scan = $result.ScanStatus
                        LastScan = $result.LastScanStatus; LastScanUtc = $result.LastScanCompletedUtc
                        Actions = $actions; Failures = @($result.Failures)
                    }
                } catch {
                    $entry = [PSCustomObject]@{
                        HostName = $target; Platform = $platform; Success = $false; Readiness = 'Failed'
                        Definitions = 'Unknown'; Scan = 'Unknown'
                        Actions = @(); Failures = @($_.Exception.Message)
                    }
                }
                $results.Add($entry)
                Write-MobileRunEvent -Run $run -Event 'HostResult' -Data $entry
            }
        }
        $runSuccess = $results.Count -gt 0 -and @($results | Where-Object { -not $_.Success }).Count -eq 0
        $runStatus = if ($runSuccess) { 'Ready' } elseif (@($results | Where-Object Readiness -eq 'Failed').Count) { 'Failed' }
        elseif (@($results | Where-Object Readiness -eq 'Pending').Count) { 'Pending' } else { 'NeedsReview' }
        Write-MobileTable @($results) @('HostName', 'Platform', 'Definitions', 'Scan', 'LastScan', 'LastScanUtc')
        Write-Host 'Scans run independently on endpoints. Repeat -Scan for status/latest results; use -Rescan for a fresh scan. SEP completion still requires AV-log review.'
        if ($PassThru) { $results.ToArray() }
    } catch {
        $runSuccess = $false
        $runStatus = 'Failed'
        Write-MobileRunEvent -Run $run -Event 'RunError' -Data @{ Message = $_.Exception.Message }
        throw
    } finally {
        Write-MobileRunEvent -Run $run -Event 'RunCompleted' -Data @{ Success = $runSuccess; Status = $runStatus }
        Write-Host "[+] Scan audit log: $($run.ReadablePath)"
    }
}

#endregion

#region Reporting

# Console-only formatting. Audit files retain their plain, terminal-independent layout.
function Get-MobileTerminalWidth {
    try {
        $width = $Host.UI.RawUI.WindowSize.Width
        if ($width -gt 0) { return $width }
    } catch { }
    return 120
}

function Write-MobileCenteredText([string]$Text, [ConsoleColor]$Color = 'Gray') {
    $width = Get-MobileTerminalWidth
    foreach ($line in ($Text -split '\r?\n')) {
        # Wrap rather than discard text when a terminal is narrow.
        for ($offset = 0; $offset -lt [Math]::Max(1, $line.Length); $offset += $width) {
            $part = $line.Substring($offset, [Math]::Min($width, $line.Length - $offset))
            Write-Host ((' ' * [int][Math]::Floor(($width - $part.Length) / 2)) + $part) -ForegroundColor $Color
        }
    }
}

function Write-MobileTable([array]$Rows, [string[]]$Properties, [string[]]$Headers = $Properties) {
    if (-not $Rows.Count) { return }
    $width = Get-MobileTerminalWidth
    $widths = @(for ($i = 0; $i -lt $Properties.Count; $i++) {
            $lengths = @($Headers[$i].Length; foreach ($row in $Rows) {
                    foreach ($line in ([string]$row.($Properties[$i]) -split '\r?\n')) { $line.Length }
                })
            [int]($lengths | Measure-Object -Maximum).Maximum
        })
    # Leave room for separators, then shrink the widest columns first.
    $available = $width - 3 * ($Properties.Count - 1)
    if ($available -lt 3 * $Properties.Count) {
        # Very small windows are easier to read as records than single-character columns.
        foreach ($row in $Rows) {
            $color = if ($row.DisplayColor) { $row.DisplayColor } else { 'Gray' }
            for ($i = 0; $i -lt $Properties.Count; $i++) {
                Write-MobileCenteredText "$($Headers[$i]): $($row.($Properties[$i]))" $color
            }
            Write-Host ''
        }
        return
    }
    while (($widths | Measure-Object -Sum).Sum -gt $available) {
        $largest = 0
        for ($i = 1; $i -lt $widths.Count; $i++) {
            if ($widths[$i] -gt $widths[$largest]) { $largest = $i }
        }
        $widths[$largest]--
    }
    $tableWidth = [int]($widths | Measure-Object -Sum).Sum + 3 * ($Properties.Count - 1)
    $indent = ' ' * [int][Math]::Floor(($width - $tableWidth) / 2)
    $records = @([pscustomobject]@{ Cells = $Headers; Color = 'DarkGray' }
        foreach ($row in $Rows) {
            [pscustomobject]@{
                Cells = @(foreach ($property in $Properties) { [string]$row.$property })
                Color = if ($row.DisplayColor) { $row.DisplayColor } else { 'Gray' }
            }
        })
    foreach ($record in $records) {
        $lines = @(foreach ($cell in $record.Cells) { ,@(([string]$cell) -split '\r?\n') })
        $height = 1
        for ($i = 0; $i -lt $widths.Count; $i++) {
            $wrapped = @(foreach ($line in $lines[$i]) {
                    if (-not $line.Length) { '' }
                    for ($offset = 0; $offset -lt $line.Length; $offset += $widths[$i]) {
                        $line.Substring($offset, [Math]::Min($widths[$i], $line.Length - $offset))
                    }
                })
            $lines[$i] = $wrapped
            $height = [Math]::Max($height, $wrapped.Count)
        }
        for ($n = 0; $n -lt $height; $n++) {
            $cells = for ($i = 0; $i -lt $widths.Count; $i++) {
                $value = if ($n -lt $lines[$i].Count) { $lines[$i][$n] } else { '' }
                $left = [int][Math]::Floor(($widths[$i] - $value.Length) / 2)
                (' ' * $left) + $value + (' ' * ($widths[$i] - $left - $value.Length))
            }
            Write-Host ($indent + ($cells -join ' | ')) -ForegroundColor $record.Color
        }
        if ($record -eq $records[0]) {
            Write-Host ($indent + (($widths | ForEach-Object { '-' * $_ }) -join '-+-')) -ForegroundColor DarkGray
        } elseif ($height -gt 1) { Write-Host '' }
    }
}

function Format-HostCollector {
    [CmdletBinding()]
    param([Parameter(Mandatory, ValueFromPipeline)][object[]]$InputObject)
    begin { $results = [System.Collections.Generic.List[object]]::new() }
    process { foreach ($item in $InputObject) { $results.Add($item) } }
    end {
        if (-not $results.Count) {
            Write-Host '  No telemetry results returned.' -ForegroundColor Yellow
            return
        }

        # Keep shared fields and their order consistent across both tables.
        $commonColumns = @(
            @{ Header = 'HOST'; Getter = { param($r) ([string]$r.HostName).ToUpperInvariant() } }
            @{ Header = 'OS'; Getter = { param($r) $r.Platform } }
            @{ Header = 'KERNEL'; Property = 'Kernel' }
            @{ Header = 'AV DEFS'; Property = 'AVDefs' }
            @{ Header = 'FREE GB'; Property = 'DiskFreeGB' }
        )
        $windowsColumns = @(
            @{ Header = 'LICENSE'; Property = 'License' }
        )
        # PlatformFamily is collector provenance; fall back to the OS label for older results.
        $groups = $results | Group-Object {
            if ($_.PlatformFamily) { $_.PlatformFamily }
            elseif ($_.Platform -match '^WIN') { 'Windows' }
            else { 'Linux' }
        }
        foreach ($family in @('Windows','Linux')) {
            $hosts = @($groups | Where-Object Name -eq $family | ForEach-Object { $_.Group } | Sort-Object HostName)
            if (-not $hosts.Count) { continue }
            $columns = $commonColumns
            if ($family -eq 'Windows') { $columns += $windowsColumns }
            Write-Host ""
            Write-MobileCenteredText "$family hosts" Cyan

            $rows = @(foreach ($hostResult in $hosts) {
                    $values = [ordered]@{}
                    foreach ($column in $columns) {
                        $values[$column.Header] = if ($column.Getter) { & $column.Getter $hostResult }
                        elseif ($hostResult.Success -and $null -ne $hostResult.Summary.($column.Property) -and
                            [string]$hostResult.Summary.($column.Property) -ne '') {
                            $hostResult.Summary.($column.Property)
                        } else { '-' }
                    }
                    if (-not $hostResult.Success) { $values['HOST'] += ' [FAILED]' }
                    $values['DisplayColor'] = if ($hostResult.Success) { 'Gray' } else { 'Red' }
                    [pscustomobject]$values
                })
            Write-MobileTable $rows $columns.Header
            $failed = @($hosts | Where-Object { -not $_.Success })
            if ($failed.Count) {
                Write-MobileCenteredText 'Failures:' DarkRed
                foreach ($hostResult in $failed) {
                    foreach ($failure in @($hostResult.Failures)) {
                        Write-MobileCenteredText "$($hostResult.HostName): $failure" Red
                    }
                }
            }
        }
    }
}

function Format-DeploymentResults {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [array]$Results,

        [Parameter(Mandatory)]
        [array]$AllUsers,

        [switch]$Unregister
    )

    if (-not $Results) {
        Write-Warning "No deployment results returned."
        return
    }

    function Get-ShortHostName ([string]$Name) {
        if ([string]::IsNullOrWhiteSpace($Name)) {
            return '-'
        }

        return ($Name -split '\.')[0]
    }

    function Get-AggregateStatus ($Result, [string]$Category) {
        $actions = @( $Result.Actions | Where-Object Category -eq $Category)

        if (-not $actions) { return '-' }

        if ($actions.Status -contains 'Failed') { return 'FAILED' }

        return 'OK'
    }

    #
    # USERS
    #
    $userRows = foreach ($result in $Results) {

        $hostName = Get-ShortHostName $result.HostName

        foreach ($baseName in ($AllUsers.BaseName | Sort-Object -Unique)) {

            $userDefs = @( $AllUsers | Where-Object BaseName -eq $baseName)

            #
            # Canonical roles come directly from the user model.
            #
            $roles = @( $userDefs | Select-Object -ExpandProperty GroupType -Unique | ForEach-Object { $_.ToString() })

            #
            # Determine the account names actually deployed
            # on this platform.
            #
            $accountNames = if ($result.Platform -eq 'Linux') {
                @( $userDefs.LinuxName | Where-Object { $_ } | Sort-Object -Unique)
            } else {
                @( $userDefs.Name | Where-Object { $_ } | Sort-Object -Unique)
            }

            $accountActions = @( $result.Actions | Where-Object { $_.Category -match 'User(Removal)?' -and $_.Name -in $accountNames }
            )

            #
            # We're intentionally collapsing Created/Existing
            # because deployment reporting only cares whether
            # the desired account state succeeded.
            #
            $status = if (-not $accountActions) {
                '-'
            } elseif ($accountActions.Status -contains 'Failed') { 'FAILED' } else { 'OK' }

            $password = if ($userDefs.MustChangePassword -contains $true) { 'DefaultPasswordSet' } else { 'UserSet' }
            if ($unRegister) { $password = ""}

            [PSCustomObject]@{
                Host     = $hostName
                User     = $baseName
                Groups   = $roles -join ', '
                Status   = $status
                Password = $password
                DisplayColor = if ($status -eq 'FAILED') { 'Red' } elseif ($status -eq 'OK') { 'Green' } else { 'Gray' }
            }
        }
    }

    Write-Host ''
    Write-MobileCenteredText '[USERS]' Cyan
    $userColumns = @('User', 'Groups', 'Host', 'Status')
    if (-not $Unregister) { $userColumns += 'Password' }
    Write-MobileTable @($userRows | Sort-Object User, Host) $userColumns

    #
    # DEPLOYMENT TASKS
    #
    $taskRows = foreach ($result in $Results) {

        $hostName = Get-ShortHostName $result.HostName

        [PSCustomObject]@{
            Host = $hostName

            # Privileges = Get-AggregateStatus  -Result $result  -Category 'Privilege'

            LogArchiveTask = Get-AggregateStatus -Result $result -Category 'Task: LogArchive'
            # ScheduledTasks = Get-AggregateStatus  -Result $result  -Category 'ScheduledTask'

            Encryption = Get-AggregateStatus  -Result $result  -Category 'DiskEncryption'

            DomainDisjoin = if ($result.Platform -eq 'Windows') {
                Get-AggregateStatus -Result $result -Category 'Domain'
            } else {
                'N/A'
            }

            PostDisjoin = if ($result.Platform -eq 'Windows') {
                Get-AggregateStatus  -Result $result  -Category 'Task: Disjoin'
            } else {
                'N/A'
            }
        }
    }

    Write-Host ""
    Write-MobileCenteredText '[DEPLOYMENT TASKS]' Cyan

    Write-MobileTable @($taskRows | Sort-Object Host) @('Host', 'LogArchiveTask', 'Encryption', 'DomainDisjoin', 'PostDisjoin')
    #
    # FAILURES
    #
    $failureRows = foreach ($result in $Results) {

        foreach ($failure in @($result.Failures)) {
            [PSCustomObject]@{
                Host    = Get-ShortHostName $result.HostName
                Failure = $failure
            }
        }
    }

    if ($failureRows) {
        Write-Host ""
        Write-MobileCenteredText '[FAILURES]' Red

        Write-MobileTable @($failureRows) @('Host', 'Failure')
    }
}

function Get-MobileOverview {
    <#
.SYNOPSIS
Display a mobile overview or query host telemetry.
.DESCRIPTION
Omit MobileName to list available mobiles. -Full queries Windows/Linux telemetry; it does not initialize setup, deploy accounts or start AV scans.
.PARAMETER MobileName
Definition to display; omit to list mobiles.
.PARAMETER Full
Query live hosts and display separate Windows/Linux telemetry.
.EXAMPLE
Get-MobileOverview
List definitions.
.EXAMPLE
Get-MobileOverview Tmobile -Full
Query host telemetry for this definition.
#>
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)]
        [string]$MobileName,

        [Parameter()]
        [string]$defaultUsersPath = $Script:Config.mobileDefaultUsers,

        [Parameter()]
        [string]$mobileEntriesPath = $Script:Config.MobileEntries,

        [Parameter()]
        [string]$fallBackPass = $Script:Config.fallbackPass,

        [Parameter()]
        [string]$nfsHome = $Script:Config.NfsHome,

        [Parameter()]
        [string]$mobileDumpPath = $Script:Config.MobileDump,

        [Parameter()]
        [string]$sshKeyPath = $Script:Config.SSHKeyPath,

        [Parameter()]
        [switch]$Full
    )

    $data = Get-MobileData -MobileName $MobileName `
        -defaultUserpath $defaultUsersPath `
        -mobileEntriesPath $mobileEntriesPath `
        -fallbackPass $fallBackPass

    function Write-CenteredHeader([string]$Text) {
        $border = '=' * [Math]::Min(76, (Get-MobileTerminalWidth))
        Write-MobileCenteredText $border Cyan
        Write-MobileCenteredText $Text Cyan
        Write-MobileCenteredText $border Cyan
    }
    function Write-Section([string]$Text, [ConsoleColor]$Color = 'DarkYellow') {
        Write-Host ''
        Write-MobileCenteredText "[$Text]" $Color
    }

    if ($data.AllMobiles.Count -eq 0) {
        Write-Host "No available mobiles found." -ForegroundColor Yellow
        return
    }

    if ([string]::IsNullOrWhiteSpace($MobileName)) {
        Write-CenteredHeader -Text 'AVAILABLE MOBILES'
        foreach ($name in $data.AllMobiles) {
            Write-MobileCenteredText $name Green
        }
        Write-Host ""
        return
    }

    Write-CenteredHeader -Text "MOBILE: $MobileName"

    # --- SECTION: Configured Users ---
    Write-Section -Text 'USERS' -Color DarkYellow
    $userRows = @(foreach ($u in ($data.MobileUsers | Sort-Object Username)) {
            $hasPassword = -not [string]::IsNullOrWhiteSpace($mobileDumpPath) -and
            (Test-Path (Join-Path $mobileDumpPath $u.Username))
            [pscustomobject]@{
                Username = $u.Username; Groups = $u.Groups -join ', '; FullName = $u.Name
                Password = if ($hasPassword) { '[+] SET' } else { '[-] PENDING' }
                DisplayColor = if ($hasPassword) { 'Green' } else { 'Yellow' }
            }
        })
    Write-MobileTable $userRows @('Username', 'Groups', 'FullName', 'Password') @('USERNAME', 'GROUPS', 'FULL NAME', 'PASSWORD SET')

    # --- SECTION: Windows Nodes ---
    if ($data.Windows.Count -gt 0) {
        Write-Section -Text 'WINDOWS ENDPOINTS' -Color DarkCyan
        foreach ($c in ($data.Windows | Sort-Object)) {
            Write-MobileCenteredText "[+] $c" Cyan
        }
    }

    # --- SECTION: Linux Nodes ---
    if ($data.Linux.Count -gt 0) {
        Write-Section -Text 'LINUX ENDPOINTS' -Color DarkRed
        foreach ($c in ($data.Linux | Sort-Object)) {
            Write-MobileCenteredText "[+] $c" Red
        }
    }

    # --- SECTION: Role Expansion ---
    Write-Section -Text 'SIMULATED DEPLOYMENT ACCOUNTS' -Color DarkGreen
    Write-MobileTable @($data.AllUsers) @('Name', 'FullName', 'Description') @('ACCOUNT NAME', 'FULL NAME', 'ROLE DESCRIPTION')

    # --- SECTION: Deep Telemetry (-Full) ---
    if ($Full) {
        Write-Section -Text 'HOST TELEMETRY AUDIT' -Color Magenta

        $computerData = Invoke-InformationCollector `
            -winComputers $data.Windows `
            -linComputers $data.Linux `
            -sshKeyPath $sshKeyPath

        $computerData | Format-HostCollector
    }

    Write-Host "`n"
}

#endregion

#region Deployment commands

# Both procedures use the same host result shape, including hosts that did not reply.
function ConvertFrom-WindowsDeploymentResult([array]$Results, [array]$Computers, [array]$TransportErrors) {
    $returned = @{}
    foreach ($result in $Results) {
        if ($result.PSComputerName) { $returned[$result.PSComputerName] = $true }
        [PSCustomObject]@{
            HostName = $result.PSComputerName
            Platform = 'Windows'
            Success = [bool]$result.Success
            Actions = @($result.Actions)
            Failures = @($result.Failures)
        }
    }
    foreach ($computer in $Computers) {
        if ($returned.ContainsKey($computer)) { continue }
        $hostErrors = @($TransportErrors | Where-Object {
                $_.TargetObject -eq $computer -or $_.OriginInfo.PSComputerName -eq $computer
            })
        $messages = if ($hostErrors) { @($hostErrors | ForEach-Object { $_.Exception.Message }) }
        else { @('No result returned from remote host.') }
        [PSCustomObject]@{
            HostName = $computer; Platform = 'Windows'; Success = $false
            Actions = @(); Failures = @($messages)
        }
    }
}

function ConvertFrom-LinuxDeploymentResult([array]$Results) {
    foreach ($result in $Results) {
        if ($result.ExitCode -eq 0 -and $result.StdOut) {
            try {
                ConvertFrom-LinuxCsv $result.StdOut
                continue
            } catch { $message = "Invalid Linux response: $($_.Exception.Message)" }
        } elseif ($result.StdErr) { $message = $result.StdErr }
        else { $message = "SSH exited with code $($result.ExitCode) without a result." }
        [PSCustomObject]@{
            HostName = $result.Target; Platform = 'Linux'; Success = $false
            Actions = @(); Failures = @($message)
        }
    }
}

function Register-MobileDeployment {
    <#
.SYNOPSIS
Prepare a mobile for check-out, optionally leaving the domain.
.DESCRIPTION
Creates/updates selected accounts, groups and tasks, runs check-out hooks and writes
.log/.jsonl audit files. Initialization prerequisites must already exist. Without
-Disjoin, hosts stay joined. Failed Windows hosts do not prevent Linux deployment;
the overall run remains failed, and each host blocks its own departure after failures.
SMB is optional and uses the existing boot task, not an extra service. Read SMB.md
for reboot, static addressing and return-workflow limits; KEYTAB.md documents
local keytab generation and Centrify authentication requirements.
.PARAMETER MobileName
Registered definition to deploy.
.PARAMETER Disjoin
Request domain departure after successful local preparation/account verification.
.PARAMETER SmbHost
One Windows computer in the definition to mount from Linux. Blank/omitted skips SMB; every Windows member is prepared for sharing when enabled.
.PARAMETER LinuxDisjoinKeytab
BASE64 CONTENT of a keytab, not its filename. Used only with Disjoin and Linux targets.
.PARAMETER DomainPrincipal
Optional user@REALM override for the departure credential. Defaults to the current domain user.
Used explicitly by kinit, including when LinuxDisjoinKeytab is supplied.
.PARAMETER defaultPin
BitLocker PIN/password used for the selected protector; normally supplied through encryptionPin configuration.
.EXAMPLE
Register-MobileDeployment -MobileName Tmobile
Prepare users/tasks without domain departure.
.EXAMPLE
Register-MobileDeployment -MobileName Tmobile -Disjoin -SmbHost WIN01
Request departure and select the storage host.
.EXAMPLE
$keytab = [Convert]::ToBase64String([IO.File]::ReadAllBytes('C:\Secure\leave.keytab'))
Register-MobileDeployment Tmobile -Disjoin -LinuxDisjoinKeytab $keytab
Supply an existing keytab rather than generating one. Validate the Centrify workflow described in KEYTAB.md first.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$MobileName,
        [Parameter()]
        [string]$sshKeyName    = $Script:Config.sshKeyName,
        [string]$sshKeyPath    = $Script:Config.SSHKeyPath,
        [string]$certName      = $Script:Config.certName,
        [string]$adminRoot     = $Script:Config.adminRoot,
        [string]$defaultPass   = $Script:Config.defaultPass,
        [string]$defaultPin    = $Script:Config.encryptionPin,
        [string]$oldEncryption = $Script:Config.curLuks,
        [string]$mobileDump    = $Script:Config.mobileDump,
        [string]$nfsHome       = $Script:Config.NfsHome,
        [switch]$Disjoin,
        [string]$LinuxDisjoinKeytab,
        [string]$DomainPrincipal,
        [string]$SmbHost
    )

    $run = New-MobileRunLog -MobileName $MobileName -Procedure 'Check-out'
    $runSuccess = $false
    try {
        $hooks = @(Get-MobileProcedureHooks -Procedure 'Check-out')
        Write-MobileRunEvent -Run $run -Event 'HookInventory' -Data @($hooks | Select-Object Name, Platform, Sha256)
        $windowsHooks = @($hooks | Where-Object Platform -eq 'Windows')
        $linuxHooks = @($hooks | Where-Object Platform -eq 'Linux')
        Write-MobileRunEvent -Run $run -Event 'TaskSelection' -Data $script:Config.DeploymentTasks
        $provisioningTasks = @(Get-DeploymentTaskSelection -Platform Windows -Phase Provisioning)
        $mobileData = Get-MobileData -MobileName $MobileName
        Write-MobileRunEvent -Run $run -Event 'Targets' -Data @{ Windows = @($mobileData.Windows); Linux = @($mobileData.Linux) }
        Write-MobileRunEvent -Run $run -Event 'EnvironmentCheckStarted' -Data @{ ReadOnly = $true }
        Assert-MobileEnvironment -Linux:($mobileData.Linux.Count -gt 0)
        Write-MobileRunEvent -Run $run -Event 'EnvironmentCheckCompleted' -Data @{ Success = $true; ReadOnly = $true }
        $smbCredential = $null; $smbNetworks = @(); $smbSource = $null
        if (-not [string]::IsNullOrWhiteSpace($SmbHost)) {
            $SmbHost = $SmbHost.Trim()
            if ($SmbHost -notin @($mobileData.Windows)) { throw "SmbHost '$SmbHost' must be a Windows computer in this mobile." }
            if ('PostDeploy' -notin @(Get-DeploymentTaskSelection -Platform Windows -Phase Scheduled)) { throw 'SMB requires the PostDeploy scheduled task.' }
            if ($script:Config.SmbUserName -in @($mobileData.AllUsers.Name)) { throw 'SmbUserName conflicts with a deployment user.' }
            $smbNetworks = @(Get-MobileSmbWindowsNetwork -Computers $mobileData.Windows)
            $smbSource = $smbNetworks | Where-Object HostName -eq $SmbHost
            $smbCredential = Get-MobileSmbCredential -MobileName $MobileName
            Write-MobileRunEvent -Run $run -Event 'SmbInventory' -Data @{ Source = $SmbHost; UserName = $smbCredential.UserName; Windows = $smbNetworks }
        }
        if ($Disjoin -and $mobileData.Linux.Count -gt 0) {
            $departure = Resolve-LinuxDisjoinKeytab -Keytab $LinuxDisjoinKeytab -Principal $DomainPrincipal
            $LinuxDisjoinKeytab = $departure.Keytab
            $DomainPrincipal = $departure.Principal
        }
        $mobileData.AllUsers  = Get-UserCreds -MobileName $MobileName -AllUsers $mobileData.AllUsers -mobileDumpPath $mobileDump
        $taskData = @()
        if (@($mobileData.Windows).Count -gt 0 -and -not $smbCredential) {
            $taskData = @(Get-TaskData -hasLinux:$($mobileData.Linux.Count -gt 0))
        }


        $windowsPayload = [PSCustomObject]@{
            allUsers = @($mobileData.AllUsers)
            taskData = @($taskData)
            MobileName = $MobileName
            Disjoin = $disJoin
            SmbCredential = $null
            Bitlocker = $defaultPin
            ProvisioningTasks = $provisioningTasks
            Hooks = $windowsHooks
            HookRunner = (Get-WindowsProcedureHookRunner).ToString()
            Procedure = 'Check-out'
            RunId = $run.Id

        }

        $winErrors = [System.Collections.Generic.List[object]]::new()
        $rawWindows = @()
        if (@($mobileData.Windows).Count -gt 0) {
            if ($smbCredential) {
                $rawWindows = @(foreach ($network in $smbNetworks) {
                        $windowsPayload.SmbCredential = $smbCredential
                        $windowsPayload.TaskData = @(Get-TaskData -hasLinux:($mobileData.Linux.Count -gt 0) -SmbNetwork $network -SmbUserName $smbCredential.UserName)
                        Invoke-Command -ComputerName $network.HostName -ScriptBlock $script:WindowsDeployBlock -ArgumentList $windowsPayload -ErrorVariable +winErrors -ErrorAction SilentlyContinue
                    })
            } else {
                $rawWindows = Invoke-Command `
                    -ComputerName $mobileData.Windows `
                    -ScriptBlock $Script:WindowsDeployBlock `
                    -ArgumentList $windowsPayload `
                    -ErrorVariable winErrors `
                    -ErrorAction SilentlyContinue
            }
        }


        $winResults = @(ConvertFrom-WindowsDeploymentResult -Results $rawWindows -Computers $mobileData.Windows -TransportErrors $winErrors)

        $linRes = @()
        $linResults = @()
        foreach ($result in $winResults) { Write-MobileRunEvent -Run $run -Event 'HostResult' -Data $result }

        # Host failures remain in the results; other hosts/platforms still get their deployment attempt.
        if ($mobileData.Linux.Count -gt 0) {
            $linSplat = @{ allUsers = $mobileData.AllUsers; Hooks = $linuxHooks; MobileName = $MobileName; RunId = $run.Id }
            if ($smbSource) { $linSplat.SmbSource = $smbSource; $linSplat.SmbCredential = $smbCredential }
            if ($disjoin) {
                $linSplat['disjoin'] = $true
                $linSplat['b64kt'] = $LinuxDisjoinKeytab
                $linSplat['DomainPrincipal'] = $DomainPrincipal
            }
            $linuxDeploy = Get-LinuxDeployScript @linSplat
            $linRes = Invoke-Linux -Computers $mobileData.Linux -Script $linuxDeploy -KeyPath $sshKeyPath

            $linResults = @(ConvertFrom-LinuxDeploymentResult -Results $linRes)
        }
        $results = @($winResults) + @($linResults)
        foreach ($result in $linResults) { Write-MobileRunEvent -Run $run -Event 'HostResult' -Data $result }
        $runSuccess = ($results.Count -gt 0 -and @($results | Where-Object { -not $_.Success }).Count -eq 0)
        Format-DeploymentResults -results $results -allUsers $mobileData.AllUsers
    } catch {
        $runSuccess = $false
        Write-MobileRunEvent -Run $run -Event 'RunError' -Data @{ Message = $_.Exception.Message }
        throw
    } finally {
        Write-MobileRunEvent -Run $run -Event 'RunCompleted' -Data @{ Success = $runSuccess }
        Write-Host "[+] Check-out audit log: $($run.ReadablePath)"
        Write-Verbose "Structured audit log: $($run.Path)"
    }

}

function Unregister-Deployment {
    <#
.SYNOPSIS
Run mobile check-in hooks and cleanup.
.DESCRIPTION
Removes managed tasks/accounts and optionally archives home data. Hook failures block
built-in cleanup on that host. Restores a saved Linux mobile boot selection when present.
This is not an AD rejoin command; DHCP restoration and full SMB rollback are not automated.
Audit paths are printed at completion. Archive behavior is platform-specific.
.PARAMETER MobileName
Definition whose hosts/accounts are being checked in.
.PARAMETER archive
Archive home data before account/home cleanup. Omitted means no archive is requested.
.EXAMPLE
Unregister-Deployment -MobileName Tmobile -Archive
Check in with home-data archiving requested.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$MobileName,
        [Parameter()]
        [string]$sshKeyName = $Script:Config.sshKeyName,
        [string]$sshKeyPath = $Script:Config.SSHKeyPath,
        [string]$certName = $Script:Config.certName,
        [string]$adminRoot = $Script:Config.adminRoot,
        [string]$defaultPass = $Script:Config.defaultPass,
        [string]$defaultPin = $Script:Config.encryptionPin,
        [string]$oldEncryption = $Script:Config.curLuks,
        [string]$mobileDump = $Script:Config.mobileDump,
        [Parameter()]
        [switch]$archive
    )
    $run = New-MobileRunLog -MobileName $MobileName -Procedure 'Check-in'
    $runSuccess = $false
    try {
        $hooks = @(Get-MobileProcedureHooks -Procedure 'Check-in')
        Write-MobileRunEvent -Run $run -Event 'HookInventory' -Data @($hooks | Select-Object Name, Platform, Sha256)
        $windowsHooks = @($hooks | Where-Object Platform -eq 'Windows')
        $linuxHooks = @($hooks | Where-Object Platform -eq 'Linux')
        Write-MobileRunEvent -Run $run -Event 'TaskSelection' -Data $script:Config.DeploymentTasks
        $mobileData = Get-MobileData -MobileName $MobileName
        Write-MobileRunEvent -Run $run -Event 'Targets' -Data @{ Windows = @($mobileData.Windows); Linux = @($mobileData.Linux) }
        $taskData = @(
            [PSCustomObject]@{ TaskName = 'Mobile-LogArchiver' }
            [PSCustomObject]@{ TaskName = 'Mobile-DisjoinTask' }
        )
        $winErrors = [System.Collections.Generic.List[object]]::new()

        $winResults = @()
        $linResults = @()

        if (@($mobileData.Windows).Count -gt 0) {
            $payload = [PSCustomObject]@{
                MobileName = $MobileName
                TaskData = $taskData
                Archive =  [bool]$archive.IsPresent
                AllUsers = $mobileData.AllUsers
                Bitlocker = $oldEncryption
                Hooks = $windowsHooks
                HookRunner = (Get-WindowsProcedureHookRunner).ToString()
                Procedure = 'Check-in'
                RunId = $run.Id
            }

            $rawWindows = Invoke-Command `
                -ComputerName $mobileData.Windows `
                -ScriptBlock $script:WindowsUnregisterBlock `
                -ArgumentList $payload `
                -ErrorAction SilentlyContinue `
                -ErrorVariable winErrors

            $winResults = @(ConvertFrom-WindowsDeploymentResult -Results $rawWindows -Computers $mobileData.Windows -TransportErrors $winErrors)
        }

        foreach ($result in $winResults) { Write-MobileRunEvent -Run $run -Event 'HostResult' -Data $result }

        if (@($mobileData.Linux).Count -gt 0) {
            $linuxUnregister = Get-LinuxUnregisterScript `
                -AllUsers $mobileData.AllUsers `
                -Archive:$archive -Hooks $linuxHooks -MobileName $MobileName -RunId $run.Id

            $rawLinux = Invoke-Linux `
                -Computers $mobileData.Linux `
                -Script $linuxUnregister `
                -KeyPath $sshKeyPath

            $linResults = @(ConvertFrom-LinuxDeploymentResult -Results $rawLinux)
        }

        $results = @($winResults) + @($linResults)
        foreach ($result in $linResults) { Write-MobileRunEvent -Run $run -Event 'HostResult' -Data $result }
        $runSuccess = ($results.Count -gt 0 -and @($results | Where-Object { -not $_.Success }).Count -eq 0)
        Format-DeploymentResults $results -AllUsers $mobileData.AllUsers -Unregister
    } catch {
        $runSuccess = $false
        Write-MobileRunEvent -Run $run -Event 'RunError' -Data @{ Message = $_.Exception.Message }
        throw
    } finally {
        Write-MobileRunEvent -Run $run -Event 'RunCompleted' -Data @{ Success = $runSuccess }
        Write-Host "[+] Check-in audit log: $($run.ReadablePath)"
        Write-Verbose "Structured audit log: $($run.Path)"
    }

}

#endregion
