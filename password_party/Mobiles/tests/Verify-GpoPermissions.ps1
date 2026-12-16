# Offline GPO DACL lifecycle. LDAP/identity/rule constructors are the only stand-ins.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'MobileManager.psm1'), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors.Message -join "`n") }
$names=@('Set-MobileGpoPermission','Get-MobileGpoUserPermission')
$source=$ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in $names }, $false).Extent.Text
$module=New-Module -ScriptBlock ([scriptblock]::Create($source -join "`n"))
try {
    & $module {
        function Assert($condition, $message) { if (-not $condition) { throw $message } }
        function New-Rule($Sid, $Rights=131220, $ObjectType=[guid]::Empty, $Access='Allow', $Inherited=$false, $Propagation=0) {
            [pscustomobject]@{
                IdentityReference=[pscustomobject]@{ Value=$Sid }; ActiveDirectoryRights=$Rights
                ObjectType=[guid]$ObjectType; AccessControlType=$Access; IsInherited=$Inherited; PropagationFlags=$Propagation
            }
        }
        function New-Security([array]$Rules) {
            $descriptor=[pscustomobject]@{ Rules=[System.Collections.Generic.List[object]]::new() }
            foreach ($rule in $Rules) { $descriptor.Rules.Add($rule) }
            $descriptor | Add-Member ScriptMethod GetAccessRules {
                param($Explicit,$Inherited,$Type)
                @($this.Rules | Where-Object { ($Explicit -and -not $_.IsInherited) -or ($Inherited -and $_.IsInherited) })
            }
            $descriptor | Add-Member ScriptMethod AddAccessRule {
                param($Rule)
                $same=@($this.Rules | Where-Object {
                    $_.IdentityReference.Value -eq $Rule.IdentityReference.Value -and
                    $_.ActiveDirectoryRights -eq $Rule.ActiveDirectoryRights -and $_.ObjectType -eq $Rule.ObjectType -and
                    $_.AccessControlType -eq $Rule.AccessControlType
                })
                if (-not $same.Count) { $this.Rules.Add($Rule) }
            }
            $descriptor | Add-Member ScriptMethod RemoveAccessRuleSpecific { param($Rule) $null=$this.Rules.Remove($Rule) }
            $descriptor
        }
        function Reset-Fixture([array]$Rules=@()) {
            $script:InitialRules=$Rules
            $script:lookupFails=$false; $script:commitFails=$false; $script:discardWrites=$false
            $script:entry=[pscustomobject]@{ ObjectSecurity=(New-Security $Rules); Commits=0; Refreshes=0; Disposed=$false }
            $script:entry | Add-Member ScriptMethod CommitChanges {
                if ($script:commitFails) { throw 'Access denied saving DACL' }
                $this.Commits++
                if ($script:discardWrites) { $this.ObjectSecurity=New-Security $script:InitialRules }
            }
            $script:entry | Add-Member ScriptMethod RefreshCache { param($Properties) $this.Refreshes++ }
            $script:entry | Add-Member ScriptMethod Dispose { $this.Disposed=$true }
        }
        function Get-MobileGpoPermissionContext($GpoID) {
            [pscustomobject]@{ Entry=$script:entry; Id=$GpoID; Server='dc.example.test'; Domain='example.test' }
        }
        function Get-MobileData($MobileName) {
            [pscustomobject]@{
                AllUsers=@([pscustomobject]@{ BaseName='alice' }, [pscustomobject]@{ BaseName='alice' }, [pscustomobject]@{ BaseName='admin' })
                MobileUsers=@([pscustomobject]@{ UserName='alice' })
            }
        }
        function Resolve-MobileGpoUserSid($Domain, $UserName) {
            if ($script:lookupFails -and $UserName -eq 'alice') { throw 'Account not found' }
            [pscustomobject]@{ Value=if ($UserName -eq 'alice') { 'S-1-5-21-1-2-3-1101' } else { 'S-1-5-21-1-2-3-1102' } }
        }
        function New-MobileGpoAccessRule($Sid, [switch]$Apply) {
            if ($Apply) { New-Rule $Sid.Value 256 'edacfc86-b327-11d2-9701-00c04fd91ab0' }
            else { New-Rule $Sid.Value }
        }
        function Assert-Rejected([scriptblock]$Action, [string]$Message) {
            $failed=$false
            try { & $Action } catch { $failed=$true }
            Assert $failed $Message
        }
        $alice='S-1-5-21-1-2-3-1101'; $admin='S-1-5-21-1-2-3-1102'
        $apply=[guid]'edacfc86-b327-11d2-9701-00c04fd91ab0'
        $unrelated=New-Rule 'S-1-5-11' # Preserve Authenticated Users' read during normal operations.
        Reset-Fixture @($unrelated)
        Set-MobileGpoPermission fixture -Add -GpoID ([guid]::Empty)
        Assert ($script:entry.Commits -eq 1 -and $script:entry.Refreshes -eq 1 -and $script:entry.Disposed) 'Save/readback/disposal lifecycle was not completed'
        Assert ($script:entry.ObjectSecurity.Rules.Count -eq 5) 'Add did not create both rights for each unique base username'
        Set-MobileGpoPermission fixture -Add -GpoID ([guid]::Empty)
        Assert ($script:entry.ObjectSecurity.Rules.Count -eq 5) 'Repeat add duplicated permissions'
        Set-MobileGpoPermission fixture -Remove -GpoID ([guid]::Empty)
        Assert (@($script:entry.ObjectSecurity.Rules | Where-Object { $_.IdentityReference.Value -eq $alice }).Count -eq 0) 'Definition user permissions were not removed'
        Assert (@($script:entry.ObjectSecurity.Rules | Where-Object { $_.IdentityReference.Value -eq $admin }).Count -eq 2) 'Normal removal removed shared admin access'
        Assert ($script:entry.ObjectSecurity.Rules.Contains($unrelated)) 'Normal operation changed unrelated read access'

        Reset-Fixture
        $script:lookupFails=$true
        Assert-Rejected { Set-MobileGpoPermission fixture -Add } 'An unresolved user was silently skipped'
        Assert ($script:entry.Commits -eq 0 -and $script:entry.ObjectSecurity.Rules.Count -eq 0 -and $script:entry.Disposed) 'Unresolved user allowed a partial DACL write'
        Reset-Fixture
        $script:commitFails=$true
        Assert-Rejected { Set-MobileGpoPermission fixture -Add } 'A failed DACL save reported success'
        Assert $script:entry.Disposed 'Failed save leaked the directory entry'
        Reset-Fixture
        $script:discardWrites=$true
        Assert-Rejected { Set-MobileGpoPermission fixture -Add } 'Missing persisted ACEs passed verification'
        Reset-Fixture @((New-Rule $alice 256 $apply 'Deny'))
        Assert-Rejected { Set-MobileGpoPermission fixture -Add } 'An explicit deny passed verification'

        $state=Get-MobileGpoUserPermission @((New-Rule $alice 16), (New-Rule $alice 0 $apply)) $alice
        Assert (-not $state.Read -and -not $state.Apply) 'Partial read or a matching GUID without ExtendedRight counted as Read/Apply'
        $state=Get-MobileGpoUserPermission @((New-Rule $alice 131220), (New-Rule $alice 256 $apply 'Allow' $false 2)) $alice
        Assert ($state.Read -and -not $state.Apply) 'InheritOnly ACE granted apply permission to the GPO itself'
        $state=Get-MobileGpoUserPermission @((New-Rule $alice 131220), (New-Rule $alice 256 $apply), (New-Rule $alice 256 $apply 'Deny' $true)) $alice
        Assert ($state.Read -and -not $state.Apply -and $state.Denied) 'Inherited deny was ignored'
        Reset-Fixture @((New-Rule $alice 131220 ([guid]::Empty) 'Allow' $true))
        Assert-Rejected { Set-MobileGpoPermission fixture -Remove } 'Inherited permissions were reported as successfully removed'

        $system=New-Rule 'S-1-5-18' 983551
        $domainAdmin=New-Rule 'S-1-5-21-1-2-3-512' 983551
        $denied=New-Rule $alice 256 $apply 'Deny'
        Reset-Fixture @($system, $domainAdmin, $denied, (New-Rule $alice), (New-Rule $alice 256 $apply))
        Set-MobileGpoPermission fixture -Remove -Force
        Assert ($script:entry.ObjectSecurity.Rules.Count -eq 3 -and $script:entry.ObjectSecurity.Rules.Contains($denied)) 'Force removed protected/deny ACEs or retained user allow ACEs'
        'PASS: GPO add/repeat/remove, full Read+Apply validation, SID/save/readback failures, deny/inherited rules, unrelated entries, and protected Force entries.'
    }
} finally { Remove-Module $module }
