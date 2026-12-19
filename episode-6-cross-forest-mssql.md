# Episode 6: Cross-Forest Trust Abuse (MSSQL Linked Servers)

Every episode so far has abused something inside Active Directory itself, Kerberos, LLMNR, ACLs. This one is different. It abuses a trust relationship that lives entirely outside AD, a database-level link between two SQL Servers, and it crosses a real forest boundary doing it. It also turned into the biggest infrastructure rabbit hole of the whole series, so buckle up.

## Starting point, and an honest correction first

Episode 5 left a lead dangling: `robb.stark`, an attacker-earned credential from Episode 4, supposedly had "confirmed real local-admin rights" on `castelblack`, a server tied into a documented MSSQL link to `braavos` in a completely separate forest, `essos.local`.

First thing this episode: I got asked directly whether that claim actually held up, and I'm glad I checked rather than just restating it. The original "confirmation" was never netexec's own admin marker, it was inferred from one specific command succeeding. Checked the actual original screenshots. No admin marker anywhere, then or now. The claim had been overstated. Corrected it in the notes and moved on to actually finding who has real rights on this box.

Got the ground truth straight from the machine itself:

```bash
qm guest exec 107 -- cmd /c net localgroup Administrators
```

![Real local admins on castelblack](episode-6-media/01-castelblack-real-local-admins-confirmed.png)

`Administrator`, `cloudbase-init`, `vagrant`. Not `robb.stark` at all. And `vagrant:vagrant`, the famous default credential baked into every Vagrant-provisioned box, worked immediately, confirmed admin, Pwn3d tag and everything. Worth being upfront about this: using a well-known default credential is a different kind of finding than cracking or chaining your way in, so I'm calling it exactly what it is rather than dressing it up.

With real admin access, pulled `sql_svc`'s actual password straight out of the SQL Server service's own stored LSA secret, the completely standard way service account passwords get captured in practice:

```bash
impacket-secretsdump 'castelblack/vagrant:vagrant@192.168.10.22'
```

`sql_svc` came back as `YouWillNotKerboroast1ngMeeeeee`. Genuinely `sysadmin` on castelblack's own SQL instance once logged in as him.

## Finding the actual bridge, and the double-hop problem

```sql
SELECT name, data_source, provider FROM sys.servers WHERE is_linked = 1;
```

One row: `BRAAVOS`, pointing at `braavos.essos.local`. Exactly the documented cross-forest link. Querying through it immediately failed though, `Login failed for user 'NT AUTHORITY\ANONYMOUS LOGON'`, the classic double-hop problem. NTLM just can't forward a passed-through identity two hops deep.

Rather than assume that was a dead end, checked the linked server's actual configured security mapping:

```sql
EXEC sp_helplinkedsrvlogin;
```

![The jon.snow to sa mapping](episode-6-media/04-linked-server-jon-snow-to-sa-mapping.png)

A specific, deliberate mapping exists: log in locally as `NORTH\jon.snow`, and the linked server authenticates to `BRAAVOS` as `sa` instead of trying to pass anything through. Completely sidesteps the double-hop problem and hands over the highest privilege level possible on the other side. `jon.snow`'s password has been sitting in my notes since Episode 3's Kerberoasting, `iknownothing`.

## The DNS saga

Tried connecting as `jon.snow` and the whole thing fell apart in a completely different direction. Got asked a fair question partway through this, "how is everything else working then, have we never checked this before?", and that question is honestly what cracked the case properly rather than me chasing symptoms in circles.

The SQL query to braavos failed first with a plain DNS error. Checked braavos itself was actually up (it was), checked its actual hostname versus the one in the linked server definition, then checked castelblack's own DNS configuration directly:

![castelblack's DNS pointed at pfSense](episode-6-media/02-castelblack-dns-pointed-at-pfsense.png)

Pointed at the network gateway, not its own domain controller. Proved, rather than just assumed, why this hadn't broken everything already. Single-label hostnames (`ping kingslanding`) resolved fine through LLMNR broadcast, the exact mechanism from Episode 4, while the same test against `braavos` failed outright:

![LLMNR explains the pattern](episode-6-media/03-llmnr-single-label-vs-fqdn-proof.png)

Turns out `braavos`'s real machine name is `SRV03-BRAAVOS`, not "braavos" at all, LLMNR only answers for a host's genuine name, not a DNS-only friendly alias. That fully explained why day-to-day stuff kept working while this one fully-qualified lookup had nothing left to fall back on.

Checked whether this was a known GOAD thing before touching anything. It is, there's a documented "chicken-and-egg" DNS problem in GOAD's own provisioning process, machines need outside DNS access before the domain controller's own DNS service is even usable, and that temporary setting apparently doesn't always get switched back afterward. Checked the scope properly rather than assuming only castelblack was affected: `braavos` had the identical problem, and so did `meereen`, `essos.local`'s own domain controller, a genuinely new finding nobody had noticed yet because this was the first episode to actually touch that domain.

Tried the smallest possible fix first, a single hosts-file entry on castelblack just for braavos's name. That fixed the SQL connection specifically, but a second, different symptom then showed up that a hosts file genuinely cannot fix (hosts files don't do the SRV-record lookups that domain logon validation needs), so ended up doing the real fix properly: pointed castelblack and braavos at the correct domain controller, pointed meereen at itself.

## A second, completely separate problem

Fixing DNS didn't finish the job. Fresh domain logons on castelblack still failed, now with a different, more specific error about a broken trust relationship. Confirmed it directly rather than guess, `Test-ComputerSecureChannel` came back false. Turned out castelblack's actual Windows machine name and its Active Directory computer account had never matched, two genuinely different names, sitting there unreconciled this whole time. Every standard repair tool failed the exact same way, because they all look up "this machine's own account" by its current hostname, and that lookup came up empty every time.

Fixed it by renaming the AD side to match the machine instead of the other way around, then rebooted. Secure channel came back clean immediately after. Retested every account that had been failing, all clean.

## The actual pivot

```bash
impacket-mssqlclient -windows-auth 'north.sevenkingdoms.local/jon.snow:iknownothing@192.168.10.22'
```

```sql
SELECT * FROM OPENQUERY(BRAAVOS, 'SELECT SYSTEM_USER');
```

![Authenticated to braavos as sa](episode-6-media/05-openquery-system-user-sa-confirmed.png)

`sa`. Confirmed full `sysadmin` on braavos too.

![Sysadmin confirmed](episode-6-media/06-sysadmin-confirmed-on-braavos.png)

For the actual payoff, wanted real operating-system command execution, not just database access, proof this genuinely reaches across the forest boundary:

```sql
EXEC('sp_configure ''show advanced options'', 1; RECONFIGURE;') AT BRAAVOS;
EXEC('sp_configure ''xp_cmdshell'', 1; RECONFIGURE;') AT BRAAVOS;
EXEC('xp_cmdshell ''whoami''') AT BRAAVOS;
```

![Real code execution on braavos](episode-6-media/07-xp-cmdshell-whoami-essos-sql-svc.png)

`essos\sql_svc`. Starting from a credential in one forest, ending in genuine command execution in a completely separate one, using nothing but a database trust relationship that AD's own security model has no say over at all. Decided to stop the attack right there rather than push further into essos.local's own domain, chasing more loot there would mostly replay techniques Episode 5 already covered, not add anything new to this episode's actual point.

## Switching to the defender's side

Opened Security Onion's Alerts page, this time a plain relative "last 24 hours" window worked fine since the attack had literally just happened. Two high-severity hits, both an exact match:

![The two alerts](episode-6-media/08-securityonion-alerts-sp-configure-xp-cmdshell.png)

**"ET EXPLOIT SQL sp_configure - configuration change"** and **"GPL EXPLOIT xp_cmdshell - program execution"**, both Suricata, both the same single network flow, same exact millisecond. And here's the detail that actually matters for a defender: the source IP on both alerts is `castelblack`, not Kali. Suricata caught the *second hop*, castelblack looking like the attacker from braavos's own point of view. Anyone watching only braavos's traffic would never see the real originating machine at all.

The decoded payload is honestly the best piece of evidence this whole series has produced:

![The literal SQL in the packet capture](episode-6-media/09-alert-decoded-sql-payload.png)

Every single command we ran, `SELECT SYSTEM_USER`, both `sp_configure` calls, `xp_cmdshell` itself, sitting right there in plain text inside the network capture.

Checked whether braavos's own Windows logs showed anything to match. Nothing, not even widening the search window. Got pushed on this fairly, "we can see events at other times, so maybe it's not the audit policy", a completely reasonable objection, so settled it directly instead of arguing from theory:

```bash
qm guest exec 109 -- cmd /c auditpol /get /subcategory:"Process Creation"
```

`No Auditing`. Confirmed, empirically, not just reasoned about. Process creation auditing was genuinely off on braavos, so `xp_cmdshell` spawning a real process left zero trace on the host side, regardless of anything else going on. Same category of real logging gap as Episode 5's Directory Service Changes finding. Turned it on, same as every other gap this series has found.

## Where this leaves things

Full cross-forest compromise, caught cleanly on the network side with evidence good enough to reconstruct the entire attack from the packet capture alone, invisible on the host side until a genuine, confirmed audit gap got found and closed. Three separate, real infrastructure problems surfaced and fixed along the way that had nothing to do with the actual attack technique: a lab-wide DNS misconfiguration, a years-old computer account mismatch, and a disabled audit category. Sometimes the detour is half the lesson.
