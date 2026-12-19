# Exercise the interactive shared-default editor with scripted prompts/AD/picker replies only.
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$fixture=Join-Path ([IO.Path]::GetTempPath()) ('mobile-admins-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $fixture | Out-Null
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'MobileManager.psm1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw ($errors.Message -join '; ')}
$names=@('Add-MobileAdmins','Remove-MobileAdmins','Write-MobileDefaultUsers','Get-MobileDefaultUsers','Resolve-MobileUserInput','Get-MobileData','Set-Groups','Resolve-GroupType')
$parts=$ast.EndBlock.Statements | Where-Object {
    ($_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -in $names) -or
    ($_ -is [System.Management.Automation.Language.TypeDefinitionAst] -and $_.Name -in @('GroupType','LinuxAccountType')) -or
    ($_ -is [System.Management.Automation.Language.AssignmentStatementAst] -and $_.Left.Extent.Text -eq '$script:GroupMetadata')
} | ForEach-Object {$_.Extent.Text}
$module=New-Module -ScriptBlock ([scriptblock]::Create($parts -join "`n"))
try {
    & $module {
        param($fixture)
        function Assert($condition,$message){if(-not $condition){throw $message}}
        function Read-Host {param($Prompt) if(-not $script:answers.Count){throw "Unexpected prompt: $Prompt"}; $script:answers.Dequeue()}
        function Find-ADUserMatch {param($SearchTerm)
            if($SearchTerm -eq 'cancel'){return}
            [pscustomobject]@{UserName=$SearchTerm;FullName='Doe, "Admin"';DisplayText=$SearchTerm}
        }
        function Show-TerminalSinglePicker {param($Title,$Options,$DisplayProperty)
            Assert (($Options.Role -join ',') -eq 'Admin,ISSO') 'Default editor offered non-admin roles'
            if($script:cancelRole){return}
            $Options | Where-Object Role -eq $script:role
        }
        function Edit-Fixture($Path,$Role,[string[]]$Answers){
            $script:role=$Role
            $script:answers=[Collections.Generic.Queue[string]]::new()
            foreach($answer in $Answers){$script:answers.Enqueue($answer)}
            Add-MobileAdmins -DefaultUsersPath $Path
            Assert ($script:answers.Count -eq 0) 'Editor left expected answers unconsumed'
        }
        $defaults=Join-Path $fixture 'defaults'
        Edit-Fixture $defaults Admin @('alice','')
        Edit-Fixture $defaults ISSO @('bob','')
        $users=@(Get-MobileDefaultUsers $defaults)
        Assert ($users.Count -eq 2 -and $users[0].Name -eq 'Doe, "Admin"') 'Repeated adds lost rows or CSV name quoting'
        Edit-Fixture $defaults ISSO @('alice','')
        $users=@(Get-MobileDefaultUsers $defaults)
        Assert ($users.Count -eq 2 -and ($users | Where-Object UserName -eq alice).Groups[0] -eq 'ISSO') 'Existing default was duplicated rather than updated'
        # A second legacy CSV must keep its own header and unrelated rows intact.
        'username,groups,name', 'legacy,admin,Legacy Person' | Set-Content (Join-Path $defaults 'legacy.csv')
        Edit-Fixture $defaults Admin @('legacy','')
        Assert (@(Import-Csv (Join-Path $defaults 'legacy.csv')).Count -eq 1) 'Existing user was written to another file'
        Assert (@(Get-MobileDefaultUsers $defaults).Count -eq 3) 'Multiple CSV headers became users'
        $before=[IO.File]::ReadAllText((Join-Path $defaults 'admins.csv'))
        Edit-Fixture $defaults Admin @('')
        $script:cancelRole=$true
        Edit-Fixture $defaults Admin @('ignored','')
        $script:cancelRole=$false
        Edit-Fixture $defaults Admin @('cancel','n','')
        Assert ([IO.File]::ReadAllText((Join-Path $defaults 'admins.csv')) -ceq $before) 'Empty/declined/cancelled editing changed defaults'
        # Relative paths must preserve existing rows when appending to an existing file.
        Push-Location $fixture
        try { Edit-Fixture 'defaults' Admin @('charlie','') } finally {Pop-Location}
        Assert (@(Get-MobileDefaultUsers $defaults).Count -eq 4) 'Relative-path append lost existing users'
        $single=Join-Path $fixture 'single.csv'
        'username,groups,name', 'retained,isso,Retained User' | Set-Content $single
        Edit-Fixture $single Admin @('singleadmin','')
        Assert (@(Import-Csv $single).Count -eq 2) 'Single-file configuration was not preserved'
        # Verify shared rows expand for every mobile, while their ordinary user lists stay unchanged.
        Add-Type 'public class Sha512Crypt { public static string Crypt(string value) { return "fixture-hash"; } }'
        function Get-UserFullName($UserName,$FullName){$FullName}
        $entries=Join-Path $fixture 'entries'
        New-Item -ItemType Directory $entries | Out-Null
        foreach($mobile in @('one','two')) {
            $path=Join-Path $entries $mobile
            "[windows]`nWIN01`n[users]`nusername,groups,fullname`ntraveler,,Travel User" | Set-Content $path
            $content=[IO.File]::ReadAllText($path)
            $data=Get-MobileData $mobile -mobileEntriesPath $entries -defaultUserpath $defaults -fallbackPass fixture
            Assert ($data.DefaultUsers.Count -eq 4 -and $data.MobileUsers.Count -eq 1) 'Shared defaults were mixed into the mobile user section'
            Assert ('charlie.admin' -in $data.AllUsers.Name -and 'alice.isso' -in $data.AllUsers.Name -and 'traveler.local' -in $data.AllUsers.Name) 'Default role names failed to propagate into account expansion'
            Assert ([IO.File]::ReadAllText($path) -ceq $content) 'Default editing rewrote a mobile definition'
        }
        # Ambiguous defaults are rejected instead of deleting one source silently.
        'username,groups,name', 'alice,admin,Duplicate' | Set-Content (Join-Path $defaults 'duplicate.csv')
        $failed=$false
        try{Edit-Fixture $defaults Admin @('alice')}catch{$failed=$_.Exception.Message -like '*appears more than once*'}
        Assert $failed 'Duplicate defaults were silently replaced'
        # Removal selects saved usernames only: no AD lookup or mobile/endpoint operations.
        $lookup=(Get-Command Find-ADUserMatch).ScriptBlock
        function Find-ADUserMatch { throw 'Removal unexpectedly queried AD' }
        function Show-TerminalMultiPicker { param($Title,$Options,$SelectedOptions)
            $script:removePickerCalls++
            $script:offered=@($Options)
            Assert (-not $SelectedOptions.Count) 'Removal preselected users'
            $script:removeNames
        }
        $removePath=Join-Path $fixture 'remove-defaults'
        $script:removeNames=@(); $script:removePickerCalls=0
        Remove-MobileAdmins -DefaultUsersPath $removePath
        Assert (-not (Test-Path $removePath) -and $script:removePickerCalls -eq 0) 'Removing from a missing list created files or prompted'
        New-Item -ItemType Directory $removePath | Out-Null
        Remove-MobileAdmins -DefaultUsersPath $removePath
        Assert ($script:removePickerCalls -eq 0) 'Empty directory prompted for removal'
        $a=Join-Path $removePath 'a.csv'; $b=Join-Path $removePath 'b.csv'; $other=Join-Path $removePath 'other.csv'
        'username,groups,name', 'alice,admin,Admin Alice', 'bob,isso,Bob', 'alice,local,"Doe, ""Local"""' | Set-Content $a
        'username,groups,fullname', 'ALICE,ISSO,Duplicate Admin', 'legacy,adm,Legacy' | Set-Content $b
        'username,groups,name', 'observer,local,Observer' | Set-Content $other
        $beforeA=[IO.File]::ReadAllText($a); $beforeB=[IO.File]::ReadAllText($b); $beforeOther=[IO.File]::ReadAllText($other)
        Remove-MobileAdmins -DefaultUsersPath $removePath
        Assert (($script:offered -join ',') -eq 'alice,bob,legacy') 'Removal did not limit the picker to unique Admin/ISSO usernames or missed a role alias'
        Assert ([IO.File]::ReadAllText($a) -ceq $beforeA -and [IO.File]::ReadAllText($b) -ceq $beforeB) 'Cancellation rewrote the CSVs'
        $script:removeNames=@('unknown'); $failed=$false
        try { Remove-MobileAdmins -DefaultUsersPath $removePath } catch { $failed=$true }
        Assert ($failed -and [IO.File]::ReadAllText($a) -ceq $beforeA) 'Unknown selection modified the shared list'
        $script:removeNames=@('alice')
        Push-Location $fixture
        try { Remove-MobileAdmins -DefaultUsersPath 'remove-defaults' } finally { Pop-Location }
        $users=@(Get-MobileDefaultUsers $removePath)
        Assert ($users.Count -eq 4 -and @($users | Where-Object { $_.UserName -ieq 'alice' }).Count -eq 1) 'Removal retained a duplicate admin or deleted the non-admin row'
        Assert (($users | Where-Object UserName -eq alice).Name -eq 'Doe, "Local"') 'Removal broke CSV quoting or legacy name preservation'
        Assert ([IO.File]::ReadAllText($other) -ceq $beforeOther) 'Removal rewrote an unrelated file'
        $script:removeNames=@('bob','legacy')
        Remove-MobileAdmins -DefaultUsersPath $removePath
        Assert ((Test-Path $b -PathType Leaf) -and @(Import-Csv $b).Count -eq 0 -and (Get-Content $b -First 1) -like '*username*groups*fullname*') 'Removing the final entry did not retain a usable header-only CSV'
        foreach($mobile in @('one','two')) {
            $data=Get-MobileData $mobile -mobileEntriesPath $entries -defaultUserpath $removePath -fallbackPass fixture
            Assert ('alice.isso' -notin $data.AllUsers.Name -and 'alice.admin' -notin $data.AllUsers.Name -and 'alice.local' -in $data.AllUsers.Name -and 'traveler.local' -in $data.AllUsers.Name) 'Shared removal did not propagate correctly to every mobile'
        }
        $script:removeNames=@('singleadmin','retained')
        Remove-MobileAdmins -DefaultUsersPath $single
        Assert ((Test-Path $single -PathType Leaf) -and @(Get-MobileDefaultUsers $single).Count -eq 0) 'Single-file removal failed or deleted the configured file'
        $calls=$script:removePickerCalls
        Remove-MobileAdmins -DefaultUsersPath $single
        Assert ($script:removePickerCalls -eq $calls) 'Header-only file prompted for removal'
        Set-Item Function:Find-ADUserMatch $lookup
        Edit-Fixture $single Admin @('readded','')
        Assert ((Get-MobileDefaultUsers $single).UserName -eq 'readded') 'AddAdmins could not reuse an emptied defaults file'
        'PASS: shared admin add/update/remove, bulk/duplicate removal, no AD lookup, role restrictions, CSV compatibility/quoting, cancellation, empty-file reuse, relative paths and propagation to all mobiles.'
    } $fixture
} finally {
    Remove-Module $module -ErrorAction SilentlyContinue
    Remove-Item $fixture -Recurse -Force
}
