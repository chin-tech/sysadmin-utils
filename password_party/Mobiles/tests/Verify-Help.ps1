# Verify help from real function definitions without running module initialization or contacting hosts.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
function Assert($condition,$message) { if (-not $condition) { throw $message } }
$manifest = Import-PowerShellDataFile (Join-Path $root 'MobileManager.psd1')
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'MobileManager.psm1'),[ref]$tokens,[ref]$errors)
Assert (-not $errors.Count) 'Module failed to parse'
$functions=@($ast.EndBlock.Statements | Where-Object {
    $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -in $manifest.FunctionsToExport
})
Assert ($functions.Count -eq $manifest.FunctionsToExport.Count) 'An exported function was not found'
$module=New-Module -ScriptBlock ([scriptblock]::Create(($functions.Extent.Text -join "`n")))
try {
    & $module {
        param($names)
        function Assert($condition,$message) { if (-not $condition) { throw $message } }
        foreach ($name in $names) {
            $help=Get-Help $name -Full
            Assert ($help.Synopsis -and $help.Description -and $help.Examples.Example.Count -gt 0) "Missing help/examples for $name"
            # Parameter help must describe a real parameter, not an obsolete or invented option.
            $command=Get-Command $name
            foreach ($parameter in $help.Parameters.Parameter) {
                Assert ($command.Parameters.ContainsKey($parameter.Name)) "Unknown documented parameter $name/$($parameter.Name)"
            }
        }
        $register=Get-Help Register-MobileDeployment -Full | Out-String -Width 160
        Assert ($register.Contains('BASE64 CONTENT') -and $register.Contains('SmbHost') -and $register.Contains('Without')) 'Deployment help omitted important semantics'
        $scan=Get-Help Invoke-MobileScan -Examples | Out-String -Width 160
        Assert ($scan.Contains('-Rescan -Force -PassThru')) 'Scan examples were not available through native help'
        $checkin=Get-Help Unregister-Deployment -Full | Out-String -Width 160
        Assert ($checkin.Contains('not an AD rejoin') -and $checkin.Contains('-Archive')) 'Check-in help suggests an incorrect return workflow'
    } $manifest.FunctionsToExport
    # Native script help reads comments and does not execute the initialization script.
    $setup=Get-Help (Join-Path $root 'Initialize-Mobiles.ps1') -Full | Out-String -Width 160
    Assert ($setup.Contains('-DryRun') -and $setup.Contains('-ForceGpoRefresh') -and $setup.Contains('password prompts')) 'Setup help omitted preview/refresh behavior'
    'PASS: native help/examples for every exported command, valid parameter names, and setup help without initialization.'
} finally { Remove-Module $module -ErrorAction SilentlyContinue }
