# Ice and Fire Ops

A home lab attack-and-detect series: run a real attack from Kali against [GOAD](https://github.com/Orange-Cyberdefense/GOAD) (Game of Active Directory), then switch hats and triage it cold from the defender's seat in Security Onion, like a ticket just landed.

Built on top of a Proxmox homelab, see [proxmox-purple-team-lab](https://github.com/callmesas/proxmox-purple-team-lab) for the full build.

Written together with Claude: commands, triage steps, and write-ups worked through collaboratively, not auto-generated end to end.

## Episodes

1. [Password spraying](episode-1-password-spraying.md)
2. [AS-REP roasting](episode-2-asrep-roasting.md)
3. [Kerberoasting](episode-3-kerberoasting.md)
4. [NTLM relay / poisoning (LLMNR/NBT-NS)](episode-4-ntlm-relay.md)
5. [ACL abuse chain](episode-5-acl-abuse-chain.md)
6. [Cross-domain/forest trust abuse](episode-6-cross-forest-mssql.md)
