# Ice and Fire Ops

A home lab attack-and-detect series: run a real attack from Kali against [GOAD](https://github.com/Orange-Cyberdefense/GOAD) (Game of Active Directory), then switch hats and triage it cold from the defender's seat in Security Onion, like a ticket just landed.

Built on top of a Proxmox homelab, see [proxmox-purple-team-lab](https://github.com/callmesas/proxmox-purple-team-lab) for the full build.

Written together with Claude: commands, triage steps, and write-ups worked through collaboratively, not auto-generated end to end.

## Overview

The lab consists of five Windows servers spanning two forests and three domains (`sevenkingdoms.local`, its child `north.sevenkingdoms.local`, and the separate forest `essos.local`), an attacker host (Kali), and a monitoring stack (Security Onion with Elastic Agent on every domain-joined server), all behind a pfSense router segmenting the network into four VLANs. Each episode follows the same structure:

1. **Attack** a specific, well-known Active Directory or adjacent weakness from Kali, documented with the exact commands used and the reasoning behind each step.
2. **Defend** against the same attack by switching to the analyst's seat and triaging it cold in Security Onion, starting from an alert or a broad time-boxed search rather than from foreknowledge of what was done.

Six techniques are covered in total, moving from classic credential-access attacks against a single domain toward structural trust abuse across domains and forests:

| # | Technique | Primary weakness exploited |
|---|---|---|
| 1 | Password spraying | Weak password policy, anonymous enumeration |
| 2 | AS-REP roasting | Kerberos pre-authentication disabled on an account |
| 3 | Kerberoasting | Service accounts with crackable passwords |
| 4 | NTLM relay / poisoning | LLMNR/NBT-NS broadcast name resolution |
| 5 | ACL abuse chain | Misconfigured Active Directory permissions |
| 6 | Cross-forest trust abuse | A database-level trust (MSSQL linked server) bridging two forests |

## Episodes

1. [Password spraying](episode-1-password-spraying.md)
2. [AS-REP roasting](episode-2-asrep-roasting.md)
3. [Kerberoasting](episode-3-kerberoasting.md)
4. [NTLM relay / poisoning (LLMNR/NBT-NS)](episode-4-ntlm-relay.md)
5. [ACL abuse chain](episode-5-acl-abuse-chain.md)
6. [Cross-domain/forest trust abuse](episode-6-cross-forest-mssql.md)

## Problems encountered and fixes

The following issues were specific to standing up and operating this lab, rather than to any individual attack technique, and are documented here in case they help someone building a similar environment.

**DNS misconfiguration on member servers and one domain controller.** Several hosts in this build (two member servers, and one of three domain controllers) were left configured to use the network gateway for DNS rather than an Active Directory-integrated domain controller. This is a documented behavior of GOAD's own provisioning process ([GOAD issue #265](https://github.com/Orange-Cyberdefense/GOAD/issues/265)): hosts need external DNS access during provisioning, before the domain's own DNS service is usable, and the setting is not always switched back afterward. The practical effect was subtle: broadcast name resolution (LLMNR) silently covered for the misconfiguration for any host referenced by its real machine name, so the problem went unnoticed until a fully-qualified, cross-forest name needed to be resolved and no fallback was available. Recommendation: after any GOAD deployment, explicitly verify DNS client settings (`Get-DnsClientServerAddress`) on every domain-joined host, including the domain controllers themselves, not only the member servers.

**A computer account name mismatch breaking a domain secure channel.** One member server's actual Windows machine name and its Active Directory computer account name had never matched. This broke the machine's domain trust relationship, and the standard repair tools (`Test-ComputerSecureChannel -Repair`, `netdom resetpwd`) both failed, because each looks up "the local computer's own account" by the current hostname, which did not exist under that name in the directory. The fix was to correct the Active Directory object's `sAMAccountName` to match the real hostname instead, followed by a full reboot (a Netlogon service restart alone was not sufficient).

**BloodHound Community Edition's ingest schema differs from the legacy collector.** The legacy `bloodhound-python` collector produces JSON that BloodHound CE's ingest API rejects outright for several fields (`Domain.Trusts.TrustDirection` and `TrustType` must be strings, not the legacy tool's numeric codes). Use the CE-native collector instead (`bloodhound-ce-python`, from the `bloodhound-ce` package).

**A confirmed bug in BloodHound CE's native local-admin collection.** `bloodhound-ce-python -c localadmin` resolves local administrator group membership correctly over SAMR/LSARPC (observable directly in debug output) but writes an empty result to its own output file regardless. Collected data had to be reconstructed by hand against BloodHound CE's published ingest schema.

## Credits and resources

This series would not have been possible without the following projects and resources:

- [GOAD (Game of Active Directory)](https://github.com/Orange-Cyberdefense/GOAD) by Orange Cyberdefense, the vulnerable Active Directory environment this entire series attacks.
- [mayfly277's GOADv2 pwning series](https://mayfly277.github.io), used to cross-check several ACL abuse paths and the forest-to-forest MSSQL linked-server configuration against this lab's own findings.
- [BloodHound / BloodHound CE](https://github.com/SpecterOps/BloodHound) by SpecterOps, used for Active Directory attack path analysis in episode 5.
- [Impacket](https://github.com/fortra/impacket) by Fortra, used throughout for Kerberos, SMB, LDAP, and MSSQL interaction.
- [NetExec](https://github.com/Pennyw0rth/NetExec), used throughout for credential validation and enumeration.
- [Kerbrute](https://github.com/ropnop/kerbrute), used for password spraying in episode 1.
- [Responder](https://github.com/lgandx/Responder), used for LLMNR/NBT-NS poisoning in episode 4.
- [Hashcat](https://hashcat.net/hashcat/), used for offline password cracking in episodes 2 and 3.
- [Security Onion](https://securityonion.net/), the detection and monitoring platform used for every episode's defensive triage.
- [Proxmox VE](https://www.proxmox.com/) and [pfSense](https://www.pfsense.org/), the virtualization and networking platform the whole lab is built on.
- Microsoft's own documentation on [diagnosing a broken domain secure channel](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/broken-trust-relationship-domain-joined-device-its-domain-secure-channel-issues), referenced while diagnosing the computer account mismatch in episode 6.
