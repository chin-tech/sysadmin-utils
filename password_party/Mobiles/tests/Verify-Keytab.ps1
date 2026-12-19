# RFC 3962 vectors, independent FILE-keytab decoding, and local KDC protocol fixtures.
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
Add-Type -Path (Join-Path $root 'Support/KerberosKeytab.cs'), (Join-Path $root 'Support/KerberosKdc.cs')
function Assert($condition,$message) { if (-not $condition) { throw $message } }
function Reject([scriptblock]$Action,$message) {
    $failed=$false; try { & $Action | Out-Null } catch { $failed=$true }; Assert $failed $message
}
function Read-Keytab([string]$Base64) {
    $data=[Convert]::FromBase64String($Base64); $script:cursor=0
    function Number([int]$Count) {
        [uint64]$value=0
        for($i=0;$i -lt $Count;$i++) { $value=($value -shl 8) -bor $data[$script:cursor++] }
        $value
    }
    function Bytes([int]$Count) {
        $value=[byte[]]::new($Count); [Array]::Copy($data,$script:cursor,$value,0,$Count); $script:cursor+=$Count; ,$value
    }
    Assert ((Number 2) -eq 0x0502) 'Wrong keytab header'
    Assert ((Number 4) -eq $data.Length-6) 'Wrong entry length'
    Assert ((Number 2) -eq 1) 'Expected one user component'
    $realm=[Text.Encoding]::UTF8.GetString((Bytes (Number 2)))
    $user=[Text.Encoding]::UTF8.GetString((Bytes (Number 2)))
    Assert ((Number 4) -eq 1) 'Wrong principal name type'
    $timestamp=Number 4; $legacy=Number 1; $enctype=Number 2
    $key=Bytes (Number 2); $kvno=Number 4
    Assert ($script:cursor -eq $data.Length) 'Trailing/missing keytab fields'
    [pscustomobject]@{ Principal="$user@$realm"; Enctype=$enctype; Key=[BitConverter]::ToString($key).Replace('-','').ToLowerInvariant(); Kvno=$kvno; Legacy=$legacy; Timestamp=$timestamp }
}
# Appendix B: both AES types, several iteration counts, and the UTF-8 g-clef password.
$vectors=@(
    @('password','ATHENA.MIT.EDUraeburn',1,'42263c6e89f4fc28b8df68ee09799f15','fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161'),
    @('password','ATHENA.MIT.EDUraeburn',2,'c651bf29e2300ac27fa469d693bdda13','a2e16d16b36069c135d5e9d2e25f896102685618b95914b467c67622225824ff'),
    @('password','ATHENA.MIT.EDUraeburn',1200,'4c01cd46d632d01e6dbe230a01ed642a','55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a'),
    @(('X'*64),'pass phrase equals block size',1200,'59d1bb789a828b1aa54ef9c2883f69ed','89adee3608db8bc71f1bfbfe459486b05618b70cbae22092534e56c553ba4b34'),
    @(('X'*65),'pass phrase exceeds block size',1200,'cb8005dc5f90179a7f02104c0018751d','d78c5c9cb872a8c9dad4697f0bb5b2d21496c82beb2caeda2112fceea057401b'),
    @([char]::ConvertFromUtf32(0x1D11E),'EXAMPLE.COMpianist',50,'f149c1f2e154a73452d43e7fe62a56e5','4b6d9839f84406df1f09cc166db4b83c571848b784a3d6bdc346589a3e393f9e')
)
foreach($v in $vectors) {
    $secret=ConvertTo-SecureString $v[0] -AsPlainText -Force
    try {
        foreach($etype in @(17,18)) {
            $result=[MobileKerberos.Keytab]::CreateBase64($secret,'pianist@EXAMPLE.COM',513,$etype,$v[1],$v[2])
            $entry=Read-Keytab $result
            Assert ($entry.Key -eq $v[$etype-14]) "RFC 3962 vector mismatch for enctype $etype / iterations $($v[2])"
            Assert ($entry.Principal -eq 'pianist@EXAMPLE.COM' -and $entry.Kvno -eq 513 -and $entry.Legacy -eq 1 -and $entry.Enctype -eq $etype) 'Keytab fields/extended KVNO were damaged'
            Assert ($entry.Timestamp -gt 1700000000 -and $secret.Length -gt 0) 'Timestamp or caller SecureString was damaged'
        }
    } finally { $secret.Dispose() }
}
$secret=ConvertTo-SecureString 'fixture spaces " & ü' -AsPlainText -Force
try {
    $result=[MobileKerberos.Keytab]::CreateBase64($secret,'fixture@EXAMPLE.COM',4294967295,18,'',1)
    Assert ((Read-Keytab $result).Kvno -eq 4294967295) 'Empty KDC salt or full uint32 KVNO failed'
    Reject { [MobileKerberos.Keytab]::CreateBase64($secret,'fixture@EXAMPLE.COM',0,18,'salt',1) } 'Missing KVNO was accepted'
    Reject { [MobileKerberos.Keytab]::CreateBase64($secret,'host/fixture@EXAMPLE.COM',1,18,'salt',1) } 'Service principal was accepted'
    Reject { [MobileKerberos.Keytab]::CreateBase64($secret,'fixture@EXAMPLE.COM',1,23,'salt',1) } 'Unsupported enctype was accepted'
    foreach($count in @(0,1000001)) {
        Reject { [MobileKerberos.Keytab]::CreateBase64($secret,'fixture@EXAMPLE.COM',1,18,'salt',$count) } 'Unbounded KDF work was accepted'
    }
} finally { $secret.Dispose() }

if ($env:OS -ne 'Windows_NT' -and (Get-Command klist -ErrorAction SilentlyContinue)) {
    $path=Join-Path ([IO.Path]::GetTempPath()) ('mobile-rfc-keytab-' + [guid]::NewGuid().ToString('N'))
    $secret=ConvertTo-SecureString 'PUBLIC-FIXTURE-ONLY' -AsPlainText -Force
    try {
        # A single-component user principal exposes file(1)'s fixed two-component magic rule.
        # MIT klist must read the actual KVNO/timestamp/enctype, not file's shifted fields.
        $result=[MobileKerberos.Keytab]::CreateBase64($secret,'Administrator@WIN.CHIN-TECH.ORG',1,18,'WIN.CHIN-TECH.ORGAdministrator',4096)
        $entry=Read-Keytab $result
        $now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        Assert ($entry.Kvno -eq 1 -and [Math]::Abs($entry.Timestamp-$now) -le 10) 'Single-component keytab has an incorrect KVNO or creation timestamp'
        [IO.File]::WriteAllBytes($path,[Convert]::FromBase64String($result))
        $listing=(& klist -k -t -e $path) -join "`n"
        Assert ($LASTEXITCODE -eq 0 -and $listing -match '(?m)^\s*1\s+.*Administrator@WIN\.CHIN-TECH\.ORG.*aes256-cts-hmac-sha1-96') 'MIT klist did not read KVNO 1, the user principal and AES256 enctype'
    } finally { $secret.Dispose(); Remove-Item $path -Force }
}

# Independent DER fixture writer: enough to make KRB-ERROR / ETYPE-INFO2 responses.
function Der([byte]$Tag,[byte[]]$Value) {
    $length=if($Value.Length -lt 128) { [byte[]]@($Value.Length) } else { [byte[]]@(0x82,($Value.Length -shr 8),($Value.Length -band 255)) }
    ,([byte[]]@($Tag)+$length+$Value)
}
function Field([int]$Id,[byte[]]$Value) { ,(Der (0xa0+$Id) $Value) }
function Reply([int]$Code=25,[int]$Enctype=18,[string]$Realm='EXAMPLE.COM',[AllowNull()][string]$Salt='KDC-returned-salt',[byte[]]$Iterations=@(0,0,0x10,0),[switch]$OmitSalt,[switch]$OmitIterations,[switch]$Duplicate) {
    $entry=Field 0 (Der 2 ([byte[]]@($Enctype)))
    if(-not $OmitSalt) { $entry+=Field 1 (Der 0x1b ([Text.Encoding]::UTF8.GetBytes($Salt))) }
    if(-not $OmitIterations) { $entry+=Field 2 (Der 4 $Iterations) }
    $entries=Der 0x30 $entry
    if($Duplicate) { $entries+=$entries }
    $method=(Field 1 (Der 2 ([byte[]]@(19))))+(Field 2 (Der 4 (Der 0x30 $entries)))
    $fields=(Field 0 (Der 2 ([byte[]]@(5))))+(Field 1 (Der 2 ([byte[]]@(30))))+(Field 6 (Der 2 ([byte[]]@($Code))))+(Field 9 (Der 0x1b ([Text.Encoding]::UTF8.GetBytes($Realm))))+(Field 12 (Der 4 (Der 0x30 (Der 0x30 $method))))
    ,(Der 0x7e (Der 0x30 $fields))
}
$reply=Reply
$info=[MobileKerberos.Kdc]::ParseReply($reply,'fixture@EXAMPLE.COM',18)
Assert ($info.Salt -eq 'KDC-returned-salt' -and $info.Iterations -eq 4096) 'Advertised salt/iterations were ignored'
$info=[MobileKerberos.Kdc]::ParseReply((Reply -OmitSalt -OmitIterations),'fixture@EXAMPLE.COM',18)
Assert ($info.Salt -eq 'EXAMPLE.COMfixture' -and $info.Iterations -eq 4096) 'KDC-signaled default parameters were wrong'
$info=[MobileKerberos.Kdc]::ParseReply((Reply -Salt '' -Iterations @(0,0,0,2)),'fixture@EXAMPLE.COM',18)
Assert ($info.Salt -eq '' -and $info.Iterations -eq 2) 'Explicit empty salt/custom iterations were lost'
foreach($bad in @((Reply -Code 6),(Reply -Enctype 17),(Reply -Realm 'OTHER.TEST'),(Reply -Iterations @(0,0,0,0)),(Reply -Iterations @(0,0)),(Reply -Duplicate),[byte[]]@(0x7e,0x80),[byte[]]@(0x7e,0x82,0xff))) {
    Reject { [MobileKerberos.Kdc]::ParseReply($bad,'fixture@EXAMPLE.COM',18) } 'Invalid/ambiguous/mismatched KDC response was accepted'
}

# Verify TCP framing and short-read handling against a local stand-in KDC.
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
public sealed class FixtureKdc : IDisposable {
    TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
    public int Port { get; private set; }
    public byte[] Request { get; private set; }
    public Task Work { get; private set; }
    public FixtureKdc(byte[] reply, bool truncate) {
        listener.Start(); Port=((IPEndPoint)listener.LocalEndpoint).Port;
        Work=Task.Run(() => {
            using(TcpClient client=listener.AcceptTcpClient()) using(NetworkStream stream=client.GetStream()) {
                stream.ReadTimeout=5000;
                byte[] length=Read(stream,4); Array.Reverse(length);
                Request=Read(stream,BitConverter.ToInt32(length,0));
                length=BitConverter.GetBytes(reply.Length); Array.Reverse(length); stream.Write(length,0,4);
                int count=truncate ? reply.Length-1 : reply.Length;
                for(int i=0;i<count;i++) stream.WriteByte(reply[i]);
            }
        });
    }
    static byte[] Read(Stream stream,int count) { byte[] data=new byte[count]; int n=0; while(n<count) { int r=stream.Read(data,n,count-n); if(r==0) throw new EndOfStreamException(); n+=r; } return data; }
    public void Dispose() { listener.Stop(); if(!Work.Wait(6000)) throw new Exception("Fixture timed out"); }
}
'@
foreach($truncate in @($false,$true)) {
    $server=[FixtureKdc]::new($reply,$truncate)
    try {
        if($truncate) { Reject { [MobileKerberos.Kdc]::Query('127.0.0.1','fixture@EXAMPLE.COM',18,$server.Port) } 'Truncated TCP reply was accepted' }
        else {
            $info=[MobileKerberos.Kdc]::Query('127.0.0.1','fixture@EXAMPLE.COM',18,$server.Port)
            Assert ($info.Salt -eq 'KDC-returned-salt') 'TCP probe lost KDC metadata'
        }
        Assert ($server.Work.Wait(6000)) 'KDC fixture did not finish'
        $request=[Text.Encoding]::UTF8.GetString($server.Request)
        Assert ($server.Request[0] -eq 0x6a -and $request.Contains('fixture') -and $request.Contains('EXAMPLE.COM') -and $request.Contains('krbtgt')) 'AS-REQ did not contain the expected identities'
    } finally { $server.Dispose() }
}

# Exercise the actual PowerShell generator, mocking only the domain lookups.
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'MobileManager.psm1'),[ref]$tokens,[ref]$errors)
if($errors.Count) { throw ($errors.Message -join "`n") }
$node=$ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'New-KeytabBase64' },$false)
$module=New-Module -ScriptBlock ([scriptblock]::Create($node.Extent.Text))
try {
    & $module {
        function Get-MobileDomainController { $script:discoveries++; 'dc.example.test' }
        function Read-Host {
            param($Prompt,[switch]$AsSecureString)
            if(-not $AsSecureString -or $Prompt -notlike '*pianist@EXAMPLE.COM*') { throw 'Password prompt was not secure or used the wrong user' }
            $script:prompts++
            $script:promptPassword=ConvertTo-SecureString ([char]::ConvertFromUtf32(0x1D11E)) -AsPlainText -Force
            $script:promptPassword
        }
        function Assert-Disposed($Password) {
            $disposed=$false
            $copy=$null
            try { $copy=$Password.Copy() } catch {
                if($_.Exception.InnerException -is [ObjectDisposedException]) { $disposed=$true } else { throw }
            } finally { if($copy) { $copy.Dispose() } }
            if(-not $disposed) { throw 'Function-owned password was not disposed' }
        }
        function Get-MobileKeytabAccount($DomainController,$Principal) {
            if($script:lookupFails) { throw 'Expected one domain user' }
            [pscustomobject]@{ Principal='pianist@EXAMPLE.COM'; Kvno=513 }
        }
        function Get-MobileKerberosKeyInfo($DomainController,$Principal,$Enctype) {
            if($Principal -ne 'pianist@EXAMPLE.COM' -or $DomainController -ne 'dc.example.test') { throw 'Wrong KDC/account' }
            if($script:kdcFails) { throw 'KDC metadata unavailable' }
            [pscustomobject]@{ Salt='EXAMPLE.COMpianist'; Iterations=50 }
        }
        function Invoke-Command { throw 'Generator attempted WinRM' }
        $secret=ConvertTo-SecureString ([char]::ConvertFromUtf32(0x1D11E)) -AsPlainText -Force
        try {
            $result=@(New-KeytabBase64 -DomainController dc.example.test -Principal pianist@EXAMPLE.COM -SecurePassword $secret)
            if($result.Count -ne 1 -or -not ($result[0] -is [string])) { throw 'Generator emitted more than the base64 keytab' }
            if($secret.Length -eq 0) { throw 'Generator disposed the caller password' }
            $defaultResult=@(New-KeytabBase64)
            if($script:discoveries -ne 1 -or $script:prompts -ne 1 -or $defaultResult.Count -ne 1) { throw 'Standalone discovery/prompt did not return only a keytab' }
            Assert-Disposed $script:promptPassword
            $script:lookupFails=$true; $failed=$false
            try { New-KeytabBase64 -DomainController dc.example.test -Principal pianist@EXAMPLE.COM -SecurePassword $secret } catch { $failed=$true }
            if(-not $failed) { throw 'Account lookup failure was swallowed' }
            $script:lookupFails=$false; $script:kdcFails=$true; $failed=$false
            try { New-KeytabBase64 -DomainController dc.example.test -Principal pianist@EXAMPLE.COM -SecurePassword $secret } catch { $failed=$true }
            if(-not $failed) { throw 'KDC metadata failure was swallowed' }
            $failed=$false
            try { New-KeytabBase64 } catch { $failed=$true }
            if(-not $failed) { throw 'Standalone KDC failure was swallowed' }
            Assert-Disposed $script:promptPassword
            if($secret.Length -eq 0) { throw 'Failure disposed the caller password' }
            $script:kdcFails=$false
            $result[0]
            $defaultResult[0]
        } finally { $secret.Dispose() }
    } | ForEach-Object { Assert ((Read-Keytab $_).Key -eq '4b6d9839f84406df1f09cc166db4b83c571848b784a3d6bdc346589a3e393f9e') 'Generator ignored the discovered metadata' }
} finally { Remove-Module $module }
'PASS: RFC AES128/AES256/Unicode vectors, keytab fields and KVNO, KDC salt/iterations, malformed and TCP replies, standalone discovery/prompt/secret ownership, and local generator failure propagation.'
