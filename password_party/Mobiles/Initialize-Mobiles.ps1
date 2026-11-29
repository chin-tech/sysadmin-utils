<#
.SYNOPSIS
Administrator setup for mobile deployment directories, SSH, certificates, and GPO scripts.
.DESCRIPTION
Run explicitly for initial provisioning or deliberate repairs, using the operator
account and configuration that will manage deployments. Routine mobile commands
never invoke this setup script. Ordinary repeats preserve matching state; use
-ForceGpoRefresh to back up and deliberately republish the managed GPO content.
-DryRun displays resolved setup values and conditional actions without provisioning.

.PARAMETER DryRun
Show resolved setup values and conditional actions without provisioning or password prompts.
A read-only AD lookup attempts to resolve GPO targets; unavailable discovery is reported.
.PARAMETER ForceGpoRefresh
Back up and deliberately republish managed GPO content, advancing its user revision.
Does not recreate the GPO or rotate SSH keys/certificates. With DryRun, only previews this behavior.
.PARAMETER ConfigOverride
Override module defaults and cfg.psd1 for this invocation. Derived paths are recomputed.
.EXAMPLE
.\Initialize-Mobiles.ps1 -DryRun
Preview resolved paths and planned actions before changing the environment.
.EXAMPLE
.\Initialize-Mobiles.ps1
Create missing assets and repair changed managed content. Matching healthy state is preserved.
.EXAMPLE
.\Initialize-Mobiles.ps1 -DryRun -ForceGpoRefresh
Preview backup and forced GPO publication. Omit DryRun only when ready to apply.
#>
[CmdletBinding()]
param([hashtable]$ConfigOverride, [switch]$ForceGpoRefresh, [switch]$DryRun)

$manager = Import-Module (Join-Path $PSScriptRoot 'MobileManager.psd1') -Force -PassThru
$configPath = Join-Path $PSScriptRoot 'cfg.psd1'
$overrides = if (Test-Path -LiteralPath $configPath) {
    Import-PowerShellDataFile -Path $configPath
} else { @{} }
if ($ConfigOverride) {
    foreach ($key in $ConfigOverride.Keys) { $overrides[$key] = $ConfigOverride[$key] }
}
Set-MobileConfig -Overrides $overrides

$options = @{}
foreach ($option in @('Verbose', 'Debug', 'ForceGpoRefresh', 'DryRun')) {
    if ($PSBoundParameters.ContainsKey($option)) { $options[$option] = $PSBoundParameters[$option] }
}
# Setup helpers share the configured module's private state, but are loaded only
# for this invocation and are never exported by MobileManager.
& $manager {
    param($SetupPath, $Options)
    . $SetupPath
    Initialize-Environment -Console -HaltOnError @Options
} (Join-Path $PSScriptRoot 'Setup/MobileEnvironment.ps1') $options
