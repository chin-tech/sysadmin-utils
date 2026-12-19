<#
.SYNOPSIS
Manage mobile definitions, AV scans, check-out, check-in and GPO access.
.DESCRIPTION
Run -New to define a mobile's users and Windows/Linux computers. Review it with
-Info, use -Scan until AV results are ready, then -RegisterDeployment to prepare
hosts. Users submit passwords through the configured GPO logon workflow; check-out
uses stored submissions where available and otherwise uses configured fallback credentials.
Domain departure is opt-in through -Disjoin. Use -UnRegisterDeployment
for check-in cleanup; it does not rejoin the domain or restore DHCP. After any GPO
access cleanup, -Remove deletes the finished mobile definition.

Commands and their options:
  No command / -Info [Name]      Overview; -Full queries host telemetry.
  -New                          Interactive definition builder; no Name argument.
  -AddAdmins                    Add/update shared default Admin/ISSO users for all mobiles.
  -RemoveAdmins                 Select shared default admins to remove from the list.
  -Remove Name                  Delete only the saved definition; -WhatIf previews it.
                                Complete check-in/GPO access cleanup first if needed.
  -Scan Name                    Start eligible scans or show running/latest results.
                                -Rescan requests a new scan when idle.
                                -Force permits scans despite stale/unknown definitions.
  -RegisterDeployment Name      Provision users/tasks; -Disjoin also leaves the domain.
                                -SmbHost selects one Windows storage host from the mobile.
                                A blank/omitted SmbHost skips all SMB preparation.
                                -LinuxDisjoinKeytab accepts BASE64 CONTENT, not a filename.
                                -DomainPrincipal optionally overrides the current domain user.
  -UnRegisterDeployment Name    Cleanup; -Archive archives home data before removal.
  -GPO Name -Add                Grant users read/apply access to the configured GPO.
  -GPO Name -Remove             Remove this mobile's users from GPO access.
                                -Force broadly removes non-protected read/apply entries.
  -Help                         Show this guide without loading config or contacting hosts.

One-time administrator setup is separate: Initialize-Mobiles.ps1 -DryRun previews
resolved values/actions; omit -DryRun to apply. -ForceGpoRefresh backs up and
republishes managed GPO content. Registration checks prerequisites but never runs setup.

Configuration precedence is module defaults, cfg.psd1, then -ConfigOverride.
DeploymentTasks in config selects built-in steps. Scripts/Check-out and Scripts/Check-in
contain optional .ps1 (Windows) and .sh (Linux) hooks, run in filename order.
Host failures remain visible while the other platform continues; each host gates
its own domain departure. Runs write readable .log and structured .jsonl files in
MobileDeployments; the readable log path is printed at completion.

SMB captures current 10.x addresses, prepares static networking and IP-based
/share/<host>/<drive> mounts with nofail. Reboot is manual; DHCP restoration is
not automated. The Linux fips=0 boot entry is a kernel override, not a complete
FIPS policy reversal. Scheduled boot task registration does not prove later execution.
See SETUP.md, SCANS.md, SMB.md, KEYTAB.md and Scripts/README.md beside this script.
.PARAMETER Help
Display full local usage/examples without initialization or deployment.
.PARAMETER Name
Existing mobile name. Optional for the overview; required for scan, deployment, removal and GPO modes.
.PARAMETER Info
Display definitions and account/host summaries. Add -Full to query host telemetry.
.PARAMETER RegisterDeployment
Check out the named mobile. Preparing a deployment does not leave the domain unless -Disjoin is supplied.
.PARAMETER UnRegisterDeployment
Check in the named mobile and remove managed accounts/tasks. Add -Archive to retain home data in archives.
.PARAMETER Scan
Run/status AV scans independently of check-out. Definition age and scope come from the Preflight configuration.
.PARAMETER AddAdmins
Edit the shared default-admin list with user lookup and an Admin/ISSO role picker. No mobile name or host deployment is involved.
.PARAMETER RemoveAdmins
Remove selected users from the shared default-admin list. Existing endpoint accounts and GPO access are unaffected.
.PARAMETER New
Interactively select users and computers, then save a mobile definition.
.PARAMETER Remove
Delete the saved mobile definition. With -GPO, instead remove GPO access. Definition removal keeps hosts, credentials, archives and audit logs.
.PARAMETER GPO
Change GPO permissions with exactly one of -Add or -Remove. This does not publish the GPO scripts.
.PARAMETER ConfigOverride
Override site configuration for this invocation. Use cfg.psd1 for persistent site settings.
.EXAMPLE
.\Mobiles.ps1 -Help
Show this help without reading cfg.psd1 or importing the deployment module.
.EXAMPLE
.\Initialize-Mobiles.ps1 -DryRun
Preview administrator setup. Review SETUP.md before applying it.
.EXAMPLE
.\Mobiles.ps1 -AddAdmins
Add/update shared default admins. Current role suffixes are .admin and .isso.
.EXAMPLE
.\Mobiles.ps1 -RemoveAdmins
Select existing shared admins to remove; Enter confirms and Escape cancels.
.EXAMPLE
.\Mobiles.ps1 -New
Build a new mobile definition interactively; this does not deploy it.
.EXAMPLE
.\Mobiles.ps1
List available mobiles. Use .\Mobiles.ps1 Tmobile to review a particular definition.
.EXAMPLE
.\Mobiles.ps1 -Info Tmobile -Full
Query Windows/Linux telemetry for this mobile; no setup or AV scan is started.
.EXAMPLE
.\Mobiles.ps1 -Scan Tmobile
Start scans if definitions meet policy, otherwise report the gate. Repeat for status/latest results.
.EXAMPLE
.\Mobiles.ps1 -Scan Tmobile -Rescan -Force
Request fresh scans when idle despite the definition-age gate. Force does not make stale definitions ready.
.EXAMPLE
.\Mobiles.ps1 -RegisterDeployment Tmobile
Prepare accounts/tasks without leaving the domain. Results and errors go to the run log.
.EXAMPLE
.\Mobiles.ps1 -RegisterDeployment Tmobile -Disjoin -SmbHost WIN01
Prepare the mobile, select WIN01 as Linux storage, and request domain departure on locally successful hosts.
.EXAMPLE
$keytab = [Convert]::ToBase64String([IO.File]::ReadAllBytes('C:\Secure\leave.keytab'))
.\Mobiles.ps1 -RegisterDeployment Tmobile -Disjoin -LinuxDisjoinKeytab $keytab
Supply keytab bytes as base64, bypassing generation/password prompting. Read KEYTAB.md for current limitations.
.EXAMPLE
.\Mobiles.ps1 -UnRegisterDeployment Tmobile -Archive
Run check-in hooks and cleanup, archiving home data. Rejoin/network restoration are separate operator steps.
.EXAMPLE
.\Mobiles.ps1 -GPO Tmobile -Add
Grant the mobile's users access to the configured GPO. Use -Remove for normal access removal.
.EXAMPLE
.\Mobiles.ps1 -Remove Tmobile -WhatIf
Preview definition deletion. Omit WhatIf to delete it after completing any check-in and GPO cleanup.
.EXAMPLE
Import-Module .\MobileManager.psd1
Show-MobileRunLog -Path 'C:\Temp\.mobiles\.deployments\example.jsonl'
Read a saved run, including expanded host failures and action details.
.EXAMPLE
Import-Module .\MobileManager.psd1
Get-Help Register-MobileDeployment -Examples
Get-Help Invoke-MobileScan -Full
Inspect native PowerShell help for the exported functions. Direct module calls use module configuration;
Set-MobileConfig -Overrides (Import-PowerShellDataFile .\cfg.psd1) applies your site file explicitly.
#>
[CmdletBinding(DefaultParameterSetName = 'Info')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Help')]
    [switch]$Help,

    # Commands. Omitting a command shows the mobile overview.
    [Parameter(ParameterSetName = 'Info')]
    [switch]$Info,
    [Parameter(Mandatory, ParameterSetName = 'RegisterDeployment')]
    [switch]$RegisterDeployment,
    [Parameter(Mandatory, ParameterSetName = 'UnRegisterDeployment')]
    [switch]$UnRegisterDeployment,
    [Parameter(Mandatory, ParameterSetName = 'Scan')]
    [switch]$Scan,
    [Parameter(Mandatory, ParameterSetName = 'NewMobile')]
    [switch]$New,
    [Parameter(Mandatory, ParameterSetName = 'GPO')]
    [switch]$GPO,
    [Parameter(Mandatory, ParameterSetName = 'RemoveMobile')]
    [Parameter(ParameterSetName = 'GPO')]
    [switch]$Remove,

    # Target. Only the overview can omit a name.
    [Parameter(Position = 0, ParameterSetName = 'Info')]
    [Parameter(Mandatory, Position = 0, ParameterSetName = 'RegisterDeployment')]
    [Parameter(Mandatory, Position = 0, ParameterSetName = 'UnRegisterDeployment')]
    [Parameter(Mandatory, Position = 0, ParameterSetName = 'Scan')]
    [Parameter(Mandatory, Position = 0, ParameterSetName = 'GPO')]
    [Parameter(Mandatory, Position = 0, ParameterSetName = 'RemoveMobile')]
    [string]$Name,

    # Explicitly callable, but kept out of the everyday completion menu.
    [Parameter(DontShow)]
    [hashtable]$ConfigOverride
)

dynamicparam {
    # Keep discovery local: completing a command must not import the module,
    # read site configuration, or contact endpoints.
    $mode = 'Info'
    foreach ($command in @('Help', 'Info', 'RegisterDeployment', 'UnRegisterDeployment', 'Scan', 'New', 'AddAdmins', 'RemoveAdmins', 'GPO', 'Remove')) {
        if ($PSBoundParameters.ContainsKey($command)) { $mode = $command; break }
    }
    $options = switch ($mode) {
        'Info' { [ordered]@{ Full = [switch]; AddAdmins = [switch]; RemoveAdmins = [switch] } }
        'RegisterDeployment' { [ordered]@{
            SmbHost = [string]
            Disjoin = [switch]
            LinuxDisjoinKeytab = [string]
            DomainPrincipal = [string]
        } }
        'UnRegisterDeployment' { [ordered]@{ Archive = [switch] } }
        'Scan' { [ordered]@{ Rescan = [switch]; Force = [switch] } }
        'GPO' { [ordered]@{ Add = [switch]; Force = [switch] } }
        'Remove' { [ordered]@{ WhatIf = [switch] } }
        default { [ordered]@{} }
    }
    $parameters = [System.Management.Automation.RuntimeDefinedParameterDictionary]::new()
    foreach ($option in $options.Keys) {
        $attributes = [System.Collections.ObjectModel.Collection[System.Attribute]]::new()
        $parameter = [System.Management.Automation.ParameterAttribute]::new()
        $parameter.ParameterSetName = if ($mode -eq 'Remove') { 'RemoveMobile' } elseif ($option -in @('AddAdmins', 'RemoveAdmins')) { $option } else { $mode }
        if ($option -in @('AddAdmins', 'RemoveAdmins')) { $parameter.Mandatory = $true }
        $attributes.Add($parameter)
        $parameters.Add($option, [System.Management.Automation.RuntimeDefinedParameter]::new($option, $options[$option], $attributes))
    }
    return $parameters
}

end {
    if ($PSCmdlet.ParameterSetName -eq 'Help') {
        Get-Help -Name $PSCommandPath -Full
        return
    }

    # GPO has one command mode; require exactly one action before loading site code.
    if ($PSCmdlet.ParameterSetName -eq 'GPO' -and (($PSBoundParameters.ContainsKey('Add') -eq $PSBoundParameters.ContainsKey('Remove')) -or
            ($PSBoundParameters.ContainsKey('Add') -and $PSBoundParameters.ContainsKey('Force')))) {
        throw [System.Management.Automation.ParameterBindingException]::new('Use -GPO with either -Add or -Remove. -Force applies only to -Remove.')
    }

    Import-Module (Join-Path $PSScriptRoot 'MobileManager.psd1') -Force

    # Local file overrides module defaults; explicit overrides take precedence over the file.
    $configPath = Join-Path $PSScriptRoot 'cfg.psd1'
    $overrides = if (Test-Path -LiteralPath $configPath) {
        Import-PowerShellDataFile -Path $configPath
    } else { @{} }
    if ($ConfigOverride) {
        foreach ($key in $ConfigOverride.Keys) { $overrides[$key] = $ConfigOverride[$key] }
    }
    Set-MobileConfig -Overrides $overrides

    $commandOptions = @{}
    foreach ($option in @('Verbose', 'Debug')) {
        if ($PSBoundParameters.ContainsKey($option)) { $commandOptions[$option] = $PSBoundParameters[$option] }
    }

    switch ($PSCmdlet.ParameterSetName) {
        'Info' { Get-MobileOverview -MobileName $Name -Full:([bool]$PSBoundParameters['Full']) @commandOptions }
        'Scan' {
            foreach ($option in @('Rescan', 'Force')) {
                if ($PSBoundParameters.ContainsKey($option)) { $commandOptions[$option] = $PSBoundParameters[$option] }
            }
            Invoke-MobileScan -MobileName $Name @commandOptions
        }
        'RegisterDeployment' {
            foreach ($option in @('SmbHost', 'Disjoin', 'LinuxDisjoinKeytab', 'DomainPrincipal')) {
                if ($PSBoundParameters.ContainsKey($option)) { $commandOptions[$option] = $PSBoundParameters[$option] }
            }
            Register-MobileDeployment -MobileName $Name @commandOptions
        }
        'UnRegisterDeployment' { Unregister-Deployment -MobileName $Name -Archive:([bool]$PSBoundParameters['Archive']) @commandOptions }
        'GPO' {
            if ($PSBoundParameters.ContainsKey('Add')) { Set-MobileGpoPermission -MobileName $Name -Add @commandOptions }
            else { Set-MobileGpoPermission -MobileName $Name -Remove -Force:([bool]$PSBoundParameters['Force']) @commandOptions }
        }
        'RemoveMobile' {
            if (-not $Remove) { return }
            if ($PSBoundParameters.ContainsKey('WhatIf')) { $commandOptions.WhatIf = $PSBoundParameters['WhatIf'] }
            Remove-MobileDeployment -MobileName $Name @commandOptions
        }
        'AddAdmins' { if ($PSBoundParameters['AddAdmins']) { Add-MobileAdmins @commandOptions } }
        'RemoveAdmins' { if ($PSBoundParameters['RemoveAdmins']) { Remove-MobileAdmins @commandOptions } }
        'NewMobile' { New-MobileDeployment @commandOptions }
    }
}
