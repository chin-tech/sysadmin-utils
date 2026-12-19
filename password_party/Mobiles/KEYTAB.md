# Centrify keytab departure review

Keytab-based departure is supported as a Kerberos-ticket workflow, rather than a keytab argument to `adleave`:

1. Obtain a ticket with `kinit -kt <keytab> <principal>` under the privileged identity that will run the leave operation.
2. Run `adleave` using those cached credentials.

Delinea publishes this sequence in its [agent deactivation playbook](https://docs.delinea.com/online-help/integrations/redhat/cloud-suite/agents-activation-playbook.htm). [Centrify's own automation](https://github.com/centrify/AWS-Automation/blob/master/centrifydc-adleave.service) uses `/usr/share/centrifydc/kerberos/bin/kinit -kt ... <principal>`, followed by `adleave -I -r`.

The [command reference](https://docs.delinea.com/online-help/server-suite/commandref/centrify-command-reference-2025.pdf), in the adleave section dated March 2022, documents `-I`/`--noprompt`: fail instead of requesting credentials if none are available. This establishes documented behavior by that date; it does not identify the first agent release implementing it. The [2022 release notes](https://docs.delinea.com/online-help/server-suite/release-notes/auth/2022.htm) identify that product generation as 5.9.0. Neither source establishes 5.9.0 as a minimum version. No authoritative first-release statement was found. The reported production agent is CentrifyDC 6.1. Delinea identifies 6.1.0 as Server Suite 2024, released June 5, 2024, in its [6.1 release notes](https://docs.delinea.com/online-help/server-suite/release-notes/auth/2024.htm). The vendor automation above was archived in 2022 and already demonstrates keytab-backed tickets followed by noninteractive adleave. Together, these support using this workflow with 6.1; the agent version is not the apparent limitation. They do not establish the first supported release or prove that a particular generated keytab/account has the required permissions.

`adleave -k` means **remove the system keytab**, not authenticate with a supplied keytab. `--remove` deletes the computer object; without it, the default leave deactivates it. Do not add either flag as a substitute for authenticating. These meanings are in the command reference above.

## Current implementation

`New-KeytabBase64` replaces the remote ktpass wrapper. It derives the AES key and builds a MIT FILE keytab v2 locally, in memory. There is no native password argument, password-reset operation, temporary keytab file on Windows, or WinRM connection to the DC. There is no `SetAccountPassword` switch or manual KVNO option.

The Windows controller discovers a writable DC and reads the current domain user's account through LDAP. `-DomainPrincipal user@REALM` selects another account. Lookup is limited to user objects and requires exactly one result; computer accounts and service-principal-shaped inputs are rejected. The account's `sAMAccountName` and actual AD DNS domain form the canonical `user@REALM`, with the account-name casing retained and the realm uppercase. This also avoids using an alternate UPN suffix as the Kerberos realm. AD must return a positive `msDS-KeyVersionNumber`; missing data fails rather than defaulting to 1. Only the secure password prompt requires operator input. Metadata is read again when generating the keytab.

The selected DC is probed over **TCP 88** with a password-free AS-REQ. Its PA-ETYPE-INFO2 response supplies the AES salt and string-to-key iteration count. No password, derived key, or encrypted timestamp is sent in this probe. A missing salt or iteration parameter inside an advertised entry selects the defaults defined by [RFC 4120 section 5.2.7.5](https://datatracker.ietf.org/doc/html/rfc4120#section-5.2.7.5) and [RFC 3962](https://www.rfc-editor.org/rfc/rfc3962.txt); absent AES metadata, malformed replies, other realms, and unsupported iterations fail explicitly. Network connect/read/write timeouts are five seconds, replies are bounded to 1 MiB, and the iteration bound is 1..1,000,000. The probe expects PREAUTH_REQUIRED with ETYPE-INFO2; accounts without that response (including pre-authentication-disabled accounts returning AS-REP) are not supported by this generator. It does not silently guess a salt or fall back to ktpass.

The PowerShell wrapper handles domain lookup and orchestration. `Support/KerberosKdc.cs` contains only the metadata probe and its bounded DER reader/writer. `Support/KerberosKeytab.cs` handles SecureString extraction, PBKDF2-HMAC-SHA1/AES derivation, and keytab serialization. Both compile on demand through Add-Type using the installed .NET libraries; keep the Support directory beside the module when copying it into the airgapped environment. No downloaded packages, AD module, or GroupPolicy module are required. Restart PowerShell after editing already-loaded C# helper types.

The generator supports AES256-SHA1 by default and AES128-SHA1 through its existing Crypto parameter. UTF-16 password units are handled as unsigned values before strict UTF-8 encoding. Password/derived-key buffers and keytab stream buffers are cleared in finally blocks, and disposable resources are released. The returned base64 string is itself a credential and cannot be erased in place; keep it out of logs. The KDC probe obtains metadata, not proof of a correct password or permission to leave AD.

`-LinuxDisjoinKeytab` continues to accept existing base64 content. With `-DomainPrincipal`, it bypasses discovery and prompting entirely; without it, the current domain user is discovered. For a prepared keytab, select the principal actually contained in that file. The controller does not inspect its entries or regenerate it.

The Linux departure fragment passes the selected principal explicitly to `/usr/share/centrifydc/kerberos/bin/kinit`. Authentication and `adleave -I` run inside one `dzdo bash` invocation with an isolated temporary `KRB5CCNAME`. Authentication failure prevents departure. An EXIT trap destroys tickets and removes the cache; the outer script removes the temporary keytab/directory. Existing provisioning/local-account gates still apply. No computer-object deletion flag is added.

Run `pwsh -NoProfile -File ./tests/Verify-Keytab.ps1` for RFC AES128/AES256/Unicode vectors, independent keytab-field checks, KDC salt/iteration/error fixtures, and a local TCP stand-in KDC. The localhost listener requires permission to bind a TCP port. `tests/Verify-KeytabPrompt.ps1` covers secure prompting, explicit principals, prepared-keytab bypass, and Linux credential-cache/gate cleanup. Real Windows PowerShell 5.1, AD KDC and Centrify 6.1 authentication/departure still require target-environment validation.

## Confirm the installed build

These commands inspect the target without leaving the domain:

```bash
adleave --version
adleave --help
rpm -q CentrifyDC
adinfo
```

The agent may have a different RPM package name after rebranding; `adleave --version` is the direct check. A successful ticket test below proves authentication, not permission to deactivate the computer or modify its Centrify zone.

## Test the keytab without leaving the domain

Inspect keytab metadata with the installed Kerberos parser, not `file`:

```bash
/usr/share/centrifydc/kerberos/bin/klist -k -t -e /secure/path/leave.keytab
# Or MIT klist, if installed:
klist -k -t -e /secure/path/leave.keytab
```

`file` can recognize a keytab but misread its fields. The [upstream file magic rule](https://github.com/file/file/blob/master/magic/Magdir/kerberos) assumes two principal components; a user principal such as `Administrator@WIN.CHIN-TECH.ORG` has one. It then consumes the following fields at the wrong offsets, displaying a trailing slash, an incorrect type/date, and the AES256 enctype 18 as the KVNO. This was reproduced with a generated KVNO-1 test keytab that MIT klist parsed correctly. Do not alter the keytab layout to match that output. `klist` checks structure/metadata; `kinit` below tests authentication. The entry timestamp records generation time, not password age or ticket expiration.


Generate a keytab independently on the domain-joined Windows controller:

```powershell
Import-Module .\MobileManager.psd1 -Force
$keytab = New-KeytabBase64 -Verbose
# Or select another account:
# $keytab = New-KeytabBase64 -Principal 'deployer@EXAMPLE.COM' -Verbose
$testPath = Join-Path $env:LOCALAPPDATA 'leave-test.keytab'
[IO.File]::WriteAllBytes($testPath, [Convert]::FromBase64String($keytab))
```

This is credential generation only: it runs no deployment, password reset, GPO update or domain departure. It contacts AD/KDC and prompts securely for the password. Verbose output identifies the canonical principal, DC, KVNO and crypto type without printing the credential. This is not `-WhatIf`: it actually generates the file content needed for a test. Use `Get-Help New-KeytabBase64 -Full` for explicit DC/password/crypto parameters.

Securely transfer the keytab to a location on Linux accessible only to the intended privileged operator/root (permissions 0600). Use the exact principal printed by the generator in the test below. Do not paste base64 content into logs. Remove the Windows file with `Remove-Item -LiteralPath $testPath` and clear the variable with `$keytab = $null` after the test. Protect/remove the Linux copy too.

Run this interactively on a joined target with AD connectivity. Enter a root shell with `dzdo bash`; the remaining commands stay in that same shell. Substitute an existing protected keytab and the exact principal it contains. The temporary cache avoids replacing the shell's normal ticket cache.

```bash
work=$(mktemp -d) || exit 1
export KRB5CCNAME="FILE:$work/ccache"
/usr/share/centrifydc/kerberos/bin/kinit -kt /secure/path/leave.keytab 'account@REALM'
/usr/share/centrifydc/kerberos/bin/klist
/usr/share/centrifydc/kerberos/bin/kdestroy
unset KRB5CCNAME
rmdir "$work"
exit
```

Check that `kinit` succeeds and `klist` shows the intended account's TGT. Stop at this authentication test; it does not run `adleave` or modify domain membership. Successful authentication must still be followed by a representative, authorized leave test to establish AD/Centrify permissions and end-to-end behavior.

DC discovery for keytab generation uses the controller's current AD domain. There is no `-DomainController` CLI option. This Windows-side discovery is separate from the Linux agent's own DC selection during departure.
