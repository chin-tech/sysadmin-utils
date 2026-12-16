# Offline regression checks. No domain, remote machine, proprietary software, or Pester required.
# Run: pwsh -NoProfile -File ./tests/Verify-MobileChanges.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$fixture = Join-Path ([IO.Path]::GetTempPath()) ('mobile-review-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $fixture | Out-Null

# Extract the actual implementation under test without executing module initialization.
$tokens = $null
$issues = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $root 'MobileManager.psm1'), [ref]$tokens, [ref]$issues)
if ($issues.Count) { throw ($issues.Message -join "`n") }
$names = @('Get-LinuxCsvWriter', 'ConvertFrom-LinuxCsv', 'ConvertFrom-LinuxCsvTree', 'Get-LinuxDeploymentUsers', 'Get-LinuxResultHeader', 'Get-LinuxResultFooter', 'ConvertFrom-WindowsDeploymentResult', 'ConvertFrom-LinuxDeploymentResult', 'Test-DeploymentTaskPlan', 'Get-DeploymentTaskSelection', 'Set-MobileConfig', 'Remove-MobileDeployment', 'Write-MobileFile', 'Get-MobileDefaultUsers', 'Get-MobileData', 'Set-Groups',
    'Resolve-GroupType', 'Get-LinuxDeployScript', 'New-LinuxTask-LeaveDomain', 'ConvertTo-BashArgument')
$parts = @($ast.FindAll({ param($node)
    ($node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in $names) -or
    ($node -is [System.Management.Automation.Language.TypeDefinitionAst] -and $node.Name -in @('GroupType', 'LinuxAccountType')) -or
    ($node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
        $node.Left.Extent.Text -in @('$script:GroupMetadata', '$script:WindowsDeployBlock', '$script:DeploymentTaskCatalog'))
}, $false) | ForEach-Object { $_.Extent.Text })
$testModule = New-Module -ScriptBlock ([scriptblock]::Create($parts -join "`n"))
try {
    & $testModule {
        param($fixture, $root)
        function Assert($condition, $message) { if (-not $condition) { throw $message } }
        $script:Config = [pscustomobject]@{
            nfsHomeRoot = $fixture; NfsHome = "$fixture/home"; MobileRoot = "$fixture/mobiles"
            MobileEntries = "$fixture/entries"; mobileDefaultUsers = "$fixture/default"
            MobileDump = "$fixture/dump"; MobileDeployments = "$fixture/deployments"
            SshKeyName = 'deployer'; SSHKeyPath = "$fixture/key"; GpoID = [guid]::Empty.ToString()
            DeploymentTasks = (Import-PowerShellDataFile (Join-Path $root 'MobileManager.psd1')).PrivateData.PSData.DefaultConfig.DeploymentTasks
            fallbackPass = 'fixture-only'; curLuks = 'fixture-only'; encryptionPin = 'fixture-only'
        }
        Set-MobileConfig @{ MobileRoot = "$fixture/new-root"; MobileDump = "$fixture/explicit-dump" }
        Assert ($script:Config.MobileEntries -eq "$fixture/new-root/entries") 'Derived entry path was not updated'
        Assert ($script:Config.MobileDump -eq "$fixture/explicit-dump") 'Explicit path was overwritten'
        Set-MobileConfig @{ NfsHome = "$fixture/new-home"; SshKeyName = 'custom-key' }
        Assert ($script:Config.SSHKeyPath -eq "$fixture/new-home/.ssh/custom-key") 'SSH path was not derived'
        $previous = $script:Config
        $rejected = $false
        try { Set-MobileConfig @{ GpoID = 'invalid' } } catch { $rejected = $true }
        Assert ($rejected -and [object]::ReferenceEquals($previous, $script:Config)) 'Invalid configuration changed module state'

        # Task selections reject invalid edits and preserve canonical execution order.
        $plan = (Import-PowerShellDataFile (Join-Path $root 'MobileManager.psd1')).PrivateData.PSData.DefaultConfig.DeploymentTasks
        $plan.Windows.Provisioning = @('BitLocker', 'Users')
        Set-MobileConfig @{ DeploymentTasks = $plan }
        Assert ((@(Get-DeploymentTaskSelection Windows Provisioning) -join ',') -eq 'Users,BitLocker') 'Task selection did not preserve dependency order'
        $invalid = (Import-PowerShellDataFile (Join-Path $root 'MobileManager.psd1')).PrivateData.PSData.DefaultConfig.DeploymentTasks
        $invalid.Linux.Provisioning = @('UnknownTask')
        $previous = $script:Config
        $rejected = $false
        try { Set-MobileConfig @{ DeploymentTasks = $invalid } } catch { $rejected = $true }
        Assert ($rejected -and [object]::ReferenceEquals($previous, $script:Config)) 'Invalid task plan changed configuration'
        $invalid.Linux.Provisioning = @('Luks', 'Luks')
        $rejected = $false
        try { Test-DeploymentTaskPlan $invalid } catch { $rejected = $true }
        Assert $rejected 'Duplicate tasks were accepted'
        $plan = (Import-PowerShellDataFile (Join-Path $root 'MobileManager.psd1')).PrivateData.PSData.DefaultConfig.DeploymentTasks
        Set-MobileConfig @{ DeploymentTasks = $plan }

        # Stub only dependencies outside the definition reader/writer.
        function Get-UserFullName($UserName, $FullName) { $FullName }
        Add-Type 'public class Sha512Crypt { public static string Crypt(string value) { return "fixture-hash"; } }'
        $entries = Join-Path $fixture 'entries'
        $defaults = Join-Path $fixture 'defaults'
        New-Item -ItemType Directory -Path $entries, $defaults | Out-Null
        $mobile = [pscustomobject]@{
            MobileName = 'roundtrip'; WindowsComputers = @('WIN01'); LinuxComputers = @('LNX01')
            Users = @([pscustomobject]@{ username = 'alice'; groups = 'priv;dtrw'; fullname = 'Doe, "Alice"' })
        }
        Write-MobileFile $mobile -mobilesPath $entries
        $data = Get-MobileData 'roundtrip' -mobileEntriesPath $entries -defaultUserpath $defaults -fallbackPass 'fixture'
        Assert ($data.Windows -contains 'WIN01' -and $data.Linux -contains 'LNX01') 'Host lists did not round-trip'
        Assert ($data.AllUsers[0].FullName -eq 'Doe, "Alice"') 'CSV full name did not round-trip'
        Assert ($data.AllUsers.Count -eq 3) 'Roles did not round-trip'
        $mobile.MobileName = '../escape'
        $rejected = $false
        try { Write-MobileFile $mobile -mobilesPath $entries } catch { $rejected = $true }
        Assert $rejected 'Unsafe mobile filename accepted'
        @'
[users]
username,groups,name
legacy,,Legacy User
'@ | Set-Content (Join-Path $entries 'legacy')
        $legacy = Get-MobileData 'legacy' -mobileEntriesPath $entries -defaultUserpath $defaults -fallbackPass 'fixture'
        Assert ($legacy.AllUsers[0].FullName -eq 'Legacy User') 'Legacy name column lost compatibility'

        # Finalization deletes only the selected definition, with native preview support.
        Set-Content (Join-Path $entries 'finished') 'fixture definition'
        Set-Content (Join-Path $entries 'finished-other') 'other mobile'
        Set-Content (Join-Path $fixture 'finished.smb.cms') 'retained credential'
        Set-Content (Join-Path $fixture 'finished.log') 'retained audit'
        Remove-MobileDeployment finished -mobileEntriesPath $entries -WhatIf
        Assert (Test-Path (Join-Path $entries 'finished')) 'WhatIf removed the definition'
        Remove-MobileDeployment finished -mobileEntriesPath $entries -Confirm:$false
        Assert (-not (Test-Path (Join-Path $entries 'finished'))) 'Selected definition was not removed'
        Assert ((Get-Content (Join-Path $entries 'finished-other')) -eq 'other mobile') 'Removal affected a different mobile'
        Assert ((Get-Content (Join-Path $fixture 'finished.smb.cms')) -eq 'retained credential' -and (Test-Path (Join-Path $fixture 'finished.log'))) 'Removal deleted retained deployment data'
        New-Item -ItemType Directory (Join-Path $entries 'directory') | Out-Null
        foreach ($name in @('../finished.smb.cms','..','finished*','directory','missing')) {
            $rejected=$false
            try { Remove-MobileDeployment $name -mobileEntriesPath $entries -Confirm:$false } catch { $rejected=$true }
            Assert $rejected "Unsafe/missing/non-file definition was accepted: $name"
        }
        # Linux fixtures can create a symlink without Windows developer-mode privileges.
        if ([IO.Path]::DirectorySeparatorChar -eq '/') {
            $link=Join-Path $entries 'linked'
            New-Item -ItemType SymbolicLink -Path $link -Target (Join-Path $entries 'finished-other') | Out-Null
            $rejected=$false
            try { Remove-MobileDeployment linked -mobileEntriesPath $entries -Confirm:$false } catch { $rejected=$true }
            Assert ($rejected -and (Test-Path $link)) 'Definition link was not rejected'
        }

        function Get-LocalUser { [CmdletBinding()] param($Name)
            if ($script:mode -eq 'missing') { if ($ErrorActionPreference -eq 'Stop') { throw 'Missing' }; return }
            [pscustomobject]@{ Enabled = ($script:mode -ne 'disabled'); SID = [pscustomobject]@{ Value = 'fixture-sid' } }
        }
        function Set-LocalUser { [CmdletBinding()] param($Name, $FullName, $Password, $Description) $script:userWrites++ }
        function New-LocalUser { [CmdletBinding()] param($Name, $FullName, $Password, $Description) throw 'Creation failed' }
        function Get-LocalGroup { [CmdletBinding()] param($Name) [pscustomobject]@{ Name = $Name } }
        function Get-LocalGroupMember { [CmdletBinding()] param($Group)
            if ($script:mode -ne 'membership') { [pscustomobject]@{ SID = [pscustomobject]@{ Value = 'fixture-sid' } } }
        }
        function Add-LocalGroupMember { [CmdletBinding()] param($Group, $Member) }
        function Get-BitLockerVolume { $script:encryptionQueries++ }
        function Get-Tpm { [pscustomobject]@{ TpmPresent = $false; TpmEnabled = $false } }
        function Remove-Computer { [CmdletBinding()] param($WorkGroupName, [switch]$Force, $Restart) $script:departures++ }
        $payload = [pscustomobject]@{
            ProvisioningTasks = @('Users', 'PasswordExpiry', 'Groups', 'BitLocker')
            MobileName = 'fixture'; Disjoin = $true; TaskData = @()
            AllUsers = @([pscustomobject]@{ Name = 'alice.local'; FullName = 'Alice'; Password = $null
                Description = 'Fixture'; MustChangePassword = $false; WindowsGroups = @('Users') })
        }
        foreach ($mode in @('ready', 'missing', 'disabled', 'membership')) {
            $script:mode = $mode
            $script:departures = 0
            $result = & $script:WindowsDeployBlock $payload
            Assert ($script:departures -eq $(if ($mode -eq 'ready') { 1 } else { 0 })) "Incorrect disjoin behavior: $mode"
            Assert ($result.Success -eq ($mode -eq 'ready')) "Incorrect success result: $mode"
        }

        # Disabled provisioning must not run, but departure still checks existing accounts.
        $payload.ProvisioningTasks = @()
        $script:mode = 'ready'
        $script:departures = 0
        $script:userWrites = 0
        $script:encryptionQueries = 0
        $result = & $script:WindowsDeployBlock $payload
        Assert ($script:userWrites -eq 0 -and $script:encryptionQueries -eq 0 -and $script:departures -eq 1) 'Disabled Windows provisioning ran or valid departure was blocked'
        $script:mode = 'missing'
        $script:departures = 0
        $result = & $script:WindowsDeployBlock $payload
        Assert ($script:departures -eq 0 -and -not $result.Success) 'Disabling provisioning bypassed mandatory verification'

        # Get-Tpm uses TpmPresent/TpmEnabled; the wrong property names silently choose Password.
        function Get-BitLockerVolume {
            [pscustomobject]@{ VolumeType='OperatingSystem'; MountPoint='C:'; VolumeStatus='FullyDecrypted'; ProtectionStatus='Off'; EncryptionPercentage=0 }
        }
        function Get-Tpm { [pscustomobject]@{ TpmPresent=$script:hasTpm; TpmEnabled=$script:hasTpm } }
        function Enable-BitLocker {
            [CmdletBinding()] param($MountPoint,[switch]$TpmAndPinProtector,$Pin,[switch]$PasswordProtector,$Password)
            $script:protector = if ($TpmAndPinProtector) { 'TpmPin' } elseif ($PasswordProtector) { 'Password' }
            if ($script:bitlockerFails) { throw 'The specified directory object has not been modified' }
        }
        $payload.ProvisioningTasks=@('BitLocker')
        $payload.Disjoin=$false
        $payload | Add-Member -NotePropertyName Bitlocker -NotePropertyValue 'fixture-pin'
        foreach ($hasTpm in @($true,$false)) {
            $script:hasTpm=$hasTpm
            $result = & $script:WindowsDeployBlock $payload
            Assert ($result.Success -and $script:protector -eq $(if ($hasTpm) { 'TpmPin' } else { 'Password' })) 'Wrong BitLocker protector selected for TPM state'
        }
        $script:bitlockerFails=$true
        $result = & $script:WindowsDeployBlock $payload
        Assert (-not $result.Success -and $result.Failures[0] -like '*directory object*') 'BitLocker error was hidden'
        Assert ($result.Actions[0].Details.BeforeVolumeStatus -eq 'FullyDecrypted' -and $result.Actions[0].Details.ProtectorRequested -eq 'Password') 'BitLocker failure audit omitted its state/protector'

        function New-LinuxTask-CreateDirectory { '# create directory' }
        function New-LinuxTask-AddUsers { param($Users, $HomeBase) '# account creation marker' }
        $linux = Get-LinuxDeployScript -AllUsers $data.AllUsers -Disjoin -b64kt 'YWJj' -DomainPrincipal 'deployer@EXAMPLE.TEST' -SkipLuks
        Assert (-not $linux.Contains('mobile-logrotate')) 'Check-out still installs the retired Linux log service'
        Assert ($linux.IndexOf('# account creation marker') -lt $linux.IndexOf('# Verify the account')) 'Linux verification precedes account creation'
        Assert ($linux.IndexOf('# Verify the account') -lt $linux.IndexOf('# Task: Domain Departure')) 'Linux departure precedes verification'
        $linuxPath = Join-Path $fixture 'linux.sh'
        [IO.File]::WriteAllText($linuxPath, $linux)
        if (Get-Command bash -ErrorAction SilentlyContinue) {
            & bash -n $linuxPath
            Assert ($LASTEXITCODE -eq 0) 'Generated Linux script is invalid Bash'
            $departure = New-LinuxTask-LeaveDomain 'YWJj' 'deployer@EXAMPLE.TEST'
            $guard = @'
declare -a failures=('provisioning failed')
record_action() { printf '%s\n' "$3"; }
record_failure() { exit 10; }
dzdo() { exit 11; }
'@ + "`n" + $departure
            $guardPath = Join-Path $fixture 'guard.sh'
            [IO.File]::WriteAllText($guardPath, $guard)
            $output = & bash $guardPath
            Assert ($LASTEXITCODE -eq 0 -and $output -eq 'Skipped') 'Linux failure did not block domain departure'
        }
        $script:Config.DeploymentTasks.Linux.Provisioning = @()
        $linux = Get-LinuxDeployScript -AllUsers $data.AllUsers -Disjoin -b64kt 'YWJj' -DomainPrincipal 'deployer@EXAMPLE.TEST'
        Assert (-not $linux.Contains('# account creation marker') -and $linux.Contains('# Verify the account') -and $linux.Contains('# Task: Domain Departure')) 'Empty Linux plan bypassed verification or included disabled provisioning'
        'PASS: configuration, definition round trips, Windows readiness gates, and Linux departure ordering/gate.'
    } $fixture $root
} finally {
    Remove-Module $testModule -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $fixture -Recurse -Force
}
