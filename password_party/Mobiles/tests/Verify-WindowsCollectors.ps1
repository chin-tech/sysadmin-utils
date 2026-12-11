# Offline fixtures for registry-backed collectors; no Windows agents or Pester needed.
# Run: pwsh -NoProfile -File ./tests/Verify-WindowsCollectors.ps1
$ErrorActionPreference = 'Stop'
$tokens = $null
$issues = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path (Split-Path $PSScriptRoot -Parent) 'MobileManager.psm1'), [ref]$tokens, [ref]$issues)
if ($issues.Count) { throw ($issues.Message -join "`n") }
$names = @('Get-LinuxCsvWriter', 'ConvertFrom-LinuxCsv', 'ConvertFrom-LinuxCsvTree', 'Test-DeploymentTaskPlan', 'Get-DeploymentTaskSelection', 'Get-WindowsCollector-Registry', 'Get-WindowsCollector-Symantec',
    'Get-WindowsInformationBlock', 'Get-WindowsCollector-DiskSpace', 'Get-LinuxInformationScript', 'Get-LinuxCollector-DiskSpace',
    'Edit-UserRight', 'Get-TaskData', 'New-WindowsPostTask-UserRights', 'Get-PostDeployScript')
$definitions = $ast.FindAll({ param($node)
    ($node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in $names) -or
    ($node -is [System.Management.Automation.Language.TypeDefinitionAst] -and $node.Name -eq 'TaskTriggerType') -or
    ($node -is [System.Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -eq '$script:DeploymentTaskCatalog')
}, $false) | ForEach-Object { $_.Extent.Text }
$module = New-Module -ScriptBlock ([scriptblock]::Create($definitions -join "`n"))
try {
    & $module {
        param($taskPlan)
        $script:Config = [pscustomobject]@{ DeploymentTasks = $taskPlan }
        function Assert($condition, $message) { if (-not $condition) { throw $message } }
        . ([scriptblock]::Create((Get-WindowsCollector-Registry)))
        . ([scriptblock]::Create((Get-WindowsCollector-Symantec)))
        function Get-ItemProperty {
            [CmdletBinding()] param($LiteralPath)
            if ($script:denied -contains $LiteralPath) {
                throw [UnauthorizedAccessException]::new('Fixture access denied')
            }
            if ($script:registry.ContainsKey($LiteralPath)) { return $script:registry[$LiteralPath] }
            $PSCmdlet.ThrowTerminatingError([System.Management.Automation.ErrorRecord]::new(
                [System.Management.Automation.ItemNotFoundException]::new('Fixture key absent'),
                'FixtureMissingKey', [System.Management.Automation.ErrorCategory]::ObjectNotFound, $LiteralPath))
        }
        $script:registry = @{}
        $script:denied = @()
        $native = 'HKLM:\SOFTWARE\Symantec\Symantec Endpoint Protection\CurrentVersion\Public-Opstate'
        $legacy = 'HKLM:\SOFTWARE\WOW6432Node\Symantec\Symantec Endpoint Protection\CurrentVersion\Public-Opstate'

        Assert ((Get-SymantecInformation).Status -eq 'NotDetected') 'Missing SEP was reported as an error'
        $script:registry[$native] = [pscustomobject]@{ LatestVirusDefsDate = 'fixture-native-date'; LatestVirusDefsRevision = 0 }
        $script:registry[$legacy] = [pscustomobject]@{ LatestVirusDefsDate = 'fixture-legacy-date'; LatestVirusDefsRevision = 7 }
        $sep = Get-SymantecInformation
        Assert ($sep.DefinitionDate -eq 'fixture-native-date' -and $sep.DefinitionRevision -eq 0) 'Native date/revision selection failed'
        $script:registry.Remove($native)
        $sep = Get-SymantecInformation
        Assert ($sep.DefinitionDate -eq 'fixture-legacy-date' -and $sep.SourcePath -eq $legacy) 'Older SEP path fallback failed'
        $script:registry.Clear()
        $script:registry[$native] = [pscustomobject]@{ LatestVirusDefsRevision = 3 }
        Assert ((Get-SymantecInformation).Status -eq 'DefinitionsUnavailable') 'Missing definition date was not distinguished'
        $script:registry.Clear()
        $script:denied = @($native)
        $sep = Get-SymantecInformation
        Assert ($sep.Status -eq 'CollectionFailed' -and $sep.Failures.Count -eq 1) 'SEP access failure was hidden'
        $script:denied = @()

        $block = Get-WindowsInformationBlock
        $tokens = $null
        $errors = $null
        [System.Management.Automation.Language.Parser]::ParseInput($block.ToString(), [ref]$tokens, [ref]$errors) | Out-Null
        Assert ($errors.Count -eq 0) 'Composed Windows collector failed to parse'
        Assert ($block.ToString().Contains('AVDefsRevision') -and $block.ToString() -notmatch 'Ivanti|LANDesk') 'Collector omitted SEP telemetry or retained retired agent collection'
        Assert ($block.ToString() -notmatch 'AdminRotateVersion|ADMIN-LAPS|PackageCount|LastUpdate|Microsoft.Update.Session|Get-HotFix|Uninstall\\') 'Unused Windows LAPS/package/update collection remains'
        $linuxBlock = Get-LinuxInformationScript
        Assert ($linuxBlock -notmatch 'AdminRotateVersion|laps_path|laps_version|package_count|last_update|rpm -q|yum history|dnf history') 'Unused Linux LAPS/package/update collection remains'
        if (Get-Command bash -ErrorAction SilentlyContinue) {
            $linuxBlock | & bash -n
            Assert ($LASTEXITCODE -eq 0) 'Composed Linux collector failed to parse'
        }
        # Optional post-deployment fragments must compose into executable PowerShell.
        $payloads = @(
            New-WindowsPostTask-UserRights
            foreach ($rights in @($false, $true)) {
                Get-PostDeployScript -UserRights:$rights
            }
        )
        foreach ($payload in $payloads) {
            $tokens = $null
            $errors = $null
            [System.Management.Automation.Language.Parser]::ParseInput($payload, [ref]$tokens, [ref]$errors) | Out-Null
            Assert ($errors.Count -eq 0) 'Generated post-deployment payload failed to parse'
        }
        function New-TaskXML { param($Description, $Author, $Execute, $ToEncode, $TriggerConfigs) 'fixture-xml' }
        function Get-WindowsTask-LogArchiver { { 'fixture log archiver' } }
        $scheduled = @(Get-TaskData -hasLinux:$false)
        Assert (($scheduled.TaskName -join ',') -eq 'Mobile-LogArchiver,Mobile-DisjoinTask') 'Default scheduled selection changed'
        $script:Config.DeploymentTasks.Windows.PostDeployment = @()
        $postScript = Get-PostDeployScript
        Assert (-not $postScript.Contains('secedit')) 'Disabled post-deployment tasks were assembled'
        $scheduled = @(Get-TaskData -hasLinux:$false)
        Assert ($scheduled.Count -eq 1 -and $scheduled[0].TaskName -eq 'Mobile-LogArchiver') 'Empty post-deployment selection registered an empty task'
        $script:Config.DeploymentTasks.Windows.Scheduled = @()
        Assert (@(Get-TaskData -hasLinux:$false).Count -eq 0) 'Disabled scheduled tasks were registered'
        'PASS: SEP native/legacy values, missing/denied keys, retired collector removal, and composed script syntax.'
    } (Import-PowerShellDataFile (Join-Path (Split-Path $PSScriptRoot -Parent) 'MobileManager.psd1')).PrivateData.PSData.DefaultConfig.DeploymentTasks
} finally { Remove-Module $module -ErrorAction SilentlyContinue }
