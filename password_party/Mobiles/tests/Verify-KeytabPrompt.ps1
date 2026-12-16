# Offline credential wiring plus harmless Bash fixtures; no domain/WinRM/Centrify required.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'MobileManager.psm1'), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors.Message -join "`n") }
$names = @('Resolve-LinuxDisjoinKeytab','New-LinuxTask-LeaveDomain')
$source = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in $names }, $false).Extent.Text
$module = New-Module -ScriptBlock ([scriptblock]::Create($source -join "`n"))
$fixture = Join-Path ([IO.Path]::GetTempPath()) ('mobile-keytab-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $fixture | Out-Null
$oldPath=$env:PATH
$oldLog=$env:FIXTURE_LOG; $oldInit=$env:FAIL_INIT; $oldLeave=$env:FAIL_LEAVE
try {
    & $module {
        param($fixture)
        function Assert($condition, $message) { if (-not $condition) { throw $message } }
        function Get-MobileDomainController {
            $script:discoveries++
            if ($script:failDiscovery) { throw 'Fixture DC discovery failed' }
            'dc.example.test'
        }
        function Get-MobileKeytabAccount($DomainController, $Principal) {
            Assert ($DomainController -eq 'dc.example.test') 'Account lookup used another DC'
            $script:lookups++
            [pscustomobject]@{ Principal=if ($Principal) { $Principal } else { 'deployer@EXAMPLE.TEST' } }
        }
        function Read-Host {
            param($Prompt, [switch]$AsSecureString)
            $script:prompts++
            Assert ($AsSecureString -and $Prompt -like '*deployer@EXAMPLE.TEST*') 'Prompted for principal/version or the wrong password'
            ConvertTo-SecureString 'fixture-password' -AsPlainText -Force
        }
        function New-KeytabBase64 {
            param($DomainController, $Principal, $SecurePassword)
            $script:generations++
            Assert ($SecurePassword -is [securestring] -and $SecurePassword.Length -gt 0) 'Generator received a plaintext or empty password'
            Assert ($Principal -eq 'deployer@EXAMPLE.TEST' -and $DomainController -eq 'dc.example.test') 'Generator did not use AD account principal'
            if ($script:failGeneration) { throw 'Fixture generation failed' }
            'YWJj'
        }
        $script:prompts=0; $script:discoveries=0; $script:generations=0; $script:lookups=0
        $result = Resolve-LinuxDisjoinKeytab -Keytab 'YWJj' -Principal 'other@EXAMPLE.TEST'
        Assert ($result.Keytab -eq 'YWJj' -and $result.Principal -eq 'other@EXAMPLE.TEST' -and $script:discoveries -eq 0 -and $script:prompts -eq 0) 'Prepared credential prompted or changed principal'
        $result = Resolve-LinuxDisjoinKeytab -Keytab 'YWJj'
        Assert ($result.Principal -eq 'deployer@EXAMPLE.TEST' -and $script:lookups -eq 1 -and $script:prompts -eq 0) 'Prepared keytab did not discover the current user without a password prompt'
        $result = Resolve-LinuxDisjoinKeytab
        Assert ($result.Keytab -eq 'YWJj' -and $result.Principal -eq 'deployer@EXAMPLE.TEST' -and $script:prompts -eq 1) 'Automatic account/password flow failed'
        $result = Resolve-LinuxDisjoinKeytab -Principal 'deployer@EXAMPLE.TEST'
        Assert ($script:prompts -eq 2) 'Explicit principal required extra prompts'
        $script:failGeneration=$true
        $rejected=$false
        try { Resolve-LinuxDisjoinKeytab } catch { $rejected=$true }
        Assert $rejected 'Generation failure was swallowed'
        foreach ($bad in @('invalid principal', "a'b@EXAMPLE.TEST", 'a*@EXAMPLE.TEST')) {
            $before=$script:generations; $rejected=$false
            try { Resolve-LinuxDisjoinKeytab -Principal $bad } catch { $rejected=$true }
            Assert ($rejected -and $script:generations -eq $before) 'Invalid principal reached generation'
        }
        $script:failDiscovery=$true; $script:prompts=0; $rejected=$false
        try { Resolve-LinuxDisjoinKeytab } catch { $rejected=$_.Exception.Message -eq 'Fixture DC discovery failed' }
        Assert ($rejected -and $script:prompts -eq 0) 'Discovery failure prompted for a password'

        if (Get-Command bash -ErrorAction SilentlyContinue) {
            # Stand-in executables record the actual principal/cache, never authenticate or leave a domain.
            $bin = Join-Path $fixture 'bin'
            New-Item -ItemType Directory $bin | Out-Null
            [IO.File]::WriteAllText("$bin/kinit", @'
#!/bin/bash
printf 'kinit:%s:%s\n' "$*" "$KRB5CCNAME" >> "$FIXTURE_LOG"
[[ "$*" == *deployer@EXAMPLE.TEST ]] || exit 21
[[ "$FAIL_INIT" != 1 ]] || exit 22
touch "${KRB5CCNAME#FILE:}"
'@)
            [IO.File]::WriteAllText("$bin/adleave", @'
#!/bin/bash
printf 'adleave:%s:%s\n' "$*" "$KRB5CCNAME" >> "$FIXTURE_LOG"
[[ -f "${KRB5CCNAME#FILE:}" && "$*" == -I ]] || exit 23
[[ "$FAIL_LEAVE" != 1 ]]
'@)
            [IO.File]::WriteAllText("$bin/kdestroy", @'
#!/bin/bash
printf 'kdestroy:%s\n' "$KRB5CCNAME" >> "$FIXTURE_LOG"
rm -f -- "${KRB5CCNAME#FILE:}"
'@)
            & chmod +x "$bin/kinit" "$bin/adleave" "$bin/kdestroy"
            $departure = (New-LinuxTask-LeaveDomain 'YWJj' 'deployer@EXAMPLE.TEST').Replace('/usr/share/centrifydc/kerberos/bin', $bin)
            $header = @'
declare -a failures=()
dzdo() { "$@"; }
record_failure() { failures+=("$1"); }
record_action() { :; }
'@
            [IO.File]::WriteAllText("$fixture/leave.sh", $header + "`n" + $departure + "`n" + '[[ ${#failures[@]} -eq 0 ]]')
            & bash -n "$fixture/leave.sh"
            Assert ($LASTEXITCODE -eq 0) 'Generated departure is invalid Bash'
            $env:PATH="$bin$([IO.Path]::PathSeparator)$env:PATH"
            $env:FIXTURE_LOG="$fixture/commands.log"
            foreach ($mode in @('success','init-failed','leave-failed')) {
                $env:FAIL_INIT=if ($mode -eq 'init-failed') { '1' } else { '0' }
                $env:FAIL_LEAVE=if ($mode -eq 'leave-failed') { '1' } else { '0' }
                [IO.File]::WriteAllText($env:FIXTURE_LOG, '')
                & bash "$fixture/leave.sh"
                Assert (($LASTEXITCODE -eq 0) -eq ($mode -eq 'success')) 'Departure lost an authentication/leave failure'
                $log=Get-Content $env:FIXTURE_LOG
                Assert ($log[0] -like 'kinit:*deployer@EXAMPLE.TEST:FILE:*' -and $log[-1] -like 'kdestroy:FILE:*') 'Principal or ticket cleanup was lost'
                Assert ((@($log | Where-Object { $_ -like 'adleave:*' }).Count -gt 0) -eq ($mode -ne 'init-failed')) 'adleave ran without authentication or was skipped'
                $cache=($log[-1] -replace '^kdestroy:FILE:', '')
                Assert (-not (Test-Path (Split-Path $cache))) 'Temporary credentials were retained'
            }
        }
        'PASS: AD-derived principal, secure password-only prompt, explicit overrides, error propagation, and Bash principal/cache/cleanup on success and failure.'
    } $fixture
} finally {
    $env:PATH=$oldPath
    $env:FIXTURE_LOG=$oldLog; $env:FAIL_INIT=$oldInit; $env:FAIL_LEAVE=$oldLeave
    Remove-Module $module
    Remove-Item $fixture -Recurse -Force
}
