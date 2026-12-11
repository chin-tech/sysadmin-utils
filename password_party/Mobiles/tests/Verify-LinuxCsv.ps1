# Linux wire-format fixtures. No jq/Python, host changes, or proprietary software needed.
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'MobileManager.psm1'),[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw ($errors.Message -join '; ') }
$names=@('Get-LinuxCsvWriter','ConvertFrom-LinuxCsv','ConvertFrom-LinuxCsvTree','Get-LinuxResultHeader','Get-LinuxResultFooter',
    'ConvertTo-BashArgument','Get-LinuxCollector-DiskSpace','Get-LinuxInformationScript','Invoke-InformationCollector')
$source=$ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -in $names } | ForEach-Object { $_.Extent.Text }
$module=New-Module -ScriptBlock ([scriptblock]::Create($source -join "`n"))
$fixture=Join-Path ([IO.Path]::GetTempPath()) ('linux-csv-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $fixture | Out-Null
try {
    & $module {
        param($fixture,$root)
        function Assert($condition,$message) { if (-not $condition) { throw $message } }
        Assert (-not (Select-String -Path (Join-Path $root 'MobileManager.psm1') -Pattern '\bjq\b')) 'Module still invokes jq'
        if (Get-Command bash -ErrorAction SilentlyContinue) {
            $text="comma, quote `" and tab`t plus Unicode café`nsecond line"
            $script=(Get-LinuxResultHeader -TextDetails)+"`nrecord_action Test fixture Success "+(ConvertTo-BashArgument $text)+"`nrecord_failure "+(ConvertTo-BashArgument $text)+"`n"+@'
csv_value Numbers array ''
for ((i=0; i<12; i++)); do csv_value "Numbers.$i" number "$i"; done
csv_value Fraction number 1.25
'@+"`n"+(Get-LinuxResultFooter)
            $path=Join-Path $fixture 'result.sh'
            [IO.File]::WriteAllText($path,$script)
            $wire=(& bash $path) -join "`n"
            Assert ($LASTEXITCODE -eq 0) 'CSV writer failed'
            $result=ConvertFrom-LinuxCsv $wire
            Assert ($result.Actions[0].Details -ceq $text -and $result.Failures[0] -ceq $text) 'CSV quoting changed commas, quotes, Unicode, tabs or newlines'
            Assert ($result.Success -eq $false -and $result.Numbers.Count -eq 12 -and $result.Numbers[10] -eq 10) 'CSV decoder lost booleans/array ordering'
            $culture=[Threading.Thread]::CurrentThread.CurrentCulture
            try {
                [Threading.Thread]::CurrentThread.CurrentCulture=[Globalization.CultureInfo]::GetCultureInfo('fr-FR')
                Assert ((ConvertFrom-LinuxCsv $wire).Fraction -eq 1.25) 'CSV numbers depended on controller culture'
            } finally { [Threading.Thread]::CurrentThread.CurrentCulture=$culture }
            $empty=(Get-LinuxResultHeader)+"`n"+(Get-LinuxResultFooter)
            [IO.File]::WriteAllText($path,$empty)
            $result=ConvertFrom-LinuxCsv ((& bash $path) -join "`n")
            Assert ($result.Success -and $result.Actions.Count -eq 0 -and $result.Failures.Count -eq 0 -and $null -ne $result.Actions) 'Empty result arrays were lost'
            # Execute actual telemetry with a deterministic disk scanner substitute.
            $mocks=@'
df() { printf '%s\n' 'Filesystem 1024-blocks Used Available Capacity Mounted on' '/dev/root 10485760 5242880 5242880 50% /'; }
clamscan() { printf 'ClamAV 1.4/12345/Dec 10 2026\n'; }
'@
            $inventory=Get-LinuxInformationScript
            [IO.File]::WriteAllText($path,$mocks+"`n"+$inventory)
            $reply=(& bash $path) -join "`n"
            $data=ConvertFrom-LinuxCsv $reply
            Assert ($data.Summary.DiskFreeGB -eq 5 -and $data.Details.Disks[0].TotalGB -eq 10 -and $data.Details.Disks[0].FreePercent -eq 50) 'CSV telemetry lost disk quantities'
            function Invoke-Linux { param($Computers,$Script,$KeyPath) [pscustomobject]@{ Target='fixture'; ExitCode=0; StdOut=$reply; StdErr='' } }
            $report=@(Invoke-InformationCollector -winComputers @() -linComputers @('fixture'))
            Assert ($report[0].Success -and $report[0].Summary.DiskFreeGB -eq 5) 'Telemetry orchestration did not decode CSV'
        }
        foreach ($bad in @('not CSV', "`"Path`",`"Type`",`"Value`"`n`"HostName`",`"unknown`",`"x`"")) {
            $rejected=$false
            try { ConvertFrom-LinuxCsv $bad | Out-Null } catch { $rejected=$true }
            Assert $rejected 'Malformed/unknown CSV response was accepted'
        }
        Assert ((ConvertFrom-LinuxCsv '{"HostName":"historical"}').HostName -eq 'historical') 'Historical JSON response compatibility was lost'
        'PASS: Linux CSV quoting, multiline/Unicode values, typed arrays/nulls/numbers, telemetry decoding and JSON compatibility without jq.'
    } $fixture $root
} finally {
    Remove-Module $module -ErrorAction SilentlyContinue
    Remove-Item $fixture -Recurse -Force
}
