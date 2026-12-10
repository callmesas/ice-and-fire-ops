# Episode 1: Password Spraying

I'm kicking off a new series where I attack my own home lab (GOAD, running on Proxmox) and then switch hats to play SOC analyst, using Security Onion to see what actually got caught. First up: password spraying.

## Setup

Three VLANs are in play here:
- Attack box (Kali) — .20
- Monitoring (Security Onion) — .30
- Victim (GOAD domain controllers) — .10

For this one, I've got access to the victim network from Kali, and I already know the IP of one of the domain controllers, winterfell (192.168.10.11). My goal: get valid credentials for a user in the domain.

## Step 1: finding valid usernames

Before I can spray passwords, I need real usernames to spray against. One classic (and surprisingly common) misconfiguration is allowing anonymous RPC sessions — basically authenticating as a "null" user, no credentials at all. It's not that RPC itself is some exotic hole — RPC runs on every Windows box, it's core plumbing. The actual weakness is that **SAMR**, the protocol that handles domain user enumeration, will sometimes still answer anonymous queries. Older Windows left this wide open by default; modern Windows locks it down more, but plenty of real environments (and GOAD, on purpose) still leave it exposed.

```bash
rpcclient -U "" -N 192.168.10.11
```

- `-U ""` — log in with a blank username (the "null" session)
- `-N` — don't even prompt for a password
- the IP is winterfell, the DC I'm targeting

This connects fine — no creds needed. From there:

```bash
rpcclient -U "" -N 192.168.10.11 -c 'enumdomusers'
```

`enumdomusers` is the actual rpcclient command that dumps every domain username. I saved the output to a text file — that's my target list for the spray.

![Nine real domain usernames pulled from an anonymous RPC session](episode-1-media/05-enumdomusers-oneliner-clean.png)

## Step 2: spraying

This is where kerbrute comes in. Quick terminology note since I kept catching myself calling this "brute forcing" out of habit — it's not quite the same thing. Brute force means hammering *one* account with a huge password list. Spraying means the opposite: try a *small* number of passwords against *many* accounts, spaced out, specifically so you don't trip account lockout. That's exactly what kerbrute's `passwordspray` command does.

```bash
kerbrute passwordspray -d north.sevenkingdoms.local --dc 192.168.10.11 --delay 2000 --safe users.txt 'Password123!'
```

- `-d` — the domain
- `--dc` — the DC's IP
- `--delay` — milliseconds between attempts, for a bit of stealth
- `--safe` — bail out immediately if any account looks like it's about to lock out
- `users.txt` — the list from rpcclient

Obviously that one didn't land. I ran through a handful of other generic weak guesses too, no luck — this GOAD build gives every account its *own* unique password rather than one shared default, so a generic wordlist alone wasn't going to get there on its own.

![Zero successes spraying a generic weak password across all nine accounts](episode-1-media/08-spray-password123-zero-hits.png)

I happen to know one of GOAD's classic weak defaults: the account `hodor` literally has the password `hodor`. So:

```bash
kerbrute passwordspray -d north.sevenkingdoms.local --dc 192.168.10.11 --delay 2000 --safe -v users.txt 'hodor'
```

`-v` just gives verbose output. And here's where things got weird — every account showed a plain "invalid password," except `hodor`, which threw a completely different error.

![hodor throwing a clock-skew error instead of a normal invalid-password rejection](episode-1-media/10-spray-hodor-verbose-clock-skew-error.png)

## The clock skew detour

Turns out `hodor`'s password *was* actually right — the real problem was Kerberos' clock tolerance. The protocol expects your client and the DC's clock to agree within about 5 minutes. Mine were off by around **7 hours**. Classic GOAD-VM-been-off-for-days problem: the domain controller's internal clock just drifted while it sat powered down.

Kerberos doesn't care about *real* time, just that both sides agree — so the fix was syncing my attack box's clock to match the DC's (wrong) clock:

```bash
sudo timedatectl set-ntp false
sudo net time set -S <dc-ip>
```

- `timedatectl` is the systemd tool for managing the system clock on Linux
- `set-ntp false` turns off automatic background time sync — important, because without this, Kali's own NTP service quietly pulls the clock back to the *correct* real-world time a few seconds later, undoing the fix
- `net` is a Samba tool, same family as `rpcclient`, for talking to Windows over SMB
- `time set -S <dc-ip>` asks the DC what time it thinks it is and sets my clock to match

I used SMB here instead of plain NTP because straight-up NTP against the DC got flat-out rejected (Windows Time Service sent back a "kiss of death" packet). SMB worked since I already knew the DC answered on that protocol.

With clocks aligned, I reran the spray — and this time, `hodor` came back as a valid login. One account, one real foothold.

![VALID LOGIN: hodor, confirmed after fixing the clock skew](episode-1-media/15-spray-hodor-valid-login-success.png)

*Side note for later: this syncing-Kali-to-match-the-DC trick is really just a band-aid — it has to be redone every time either machine reboots. The actual fix is pointing the DC's own clock at a real time source. My lab's firewall happens to already allow NTP traffic from this network to its own gateway, so `w32tm /config /manualpeerlist:"<gateway-ip>" /syncfromflags:manual /reliable:yes /update` followed by `w32tm /resync /force` fixes the DC for good. Mentioning it here because it matters a lot once you flip over to the defender side — accurate timestamps make triage way easier.*

![Clock fixed for good: synced to the firewall, correct time confirmed](episode-1-media/45-w32tm-fixed-synced-to-pfsense.png)

## Switching hats: the defender's view

Attack done. Now I log into Security Onion (from mgmt-win, my browser VM on the management network) and go looking for what actually got caught.

### Alerts tab: barely anything

Two things show up here: a DNS lookup for kerbrute's own GitHub download, and a Suricata rule flagging Kali's hostname showing up in a DHCP request. Neither one is the actual password spray. A burst of normal-looking Kerberos auth traffic just doesn't match any default Suricata signature — so if I'd only checked Alerts, I'd have missed the whole attack.

![The Alerts page over a wider window — still nothing that reflects the spray itself](episode-1-media/16-alerts-overview-24h.png)

### Hunt tab: digging into raw logs

Hunt is where the raw data lives — the stuff Alerts gets built from. First search, just filtering by the DC's hostname, came back completely empty.

![A plain hostname filter, zero results — not because the data's missing](episode-1-media/17-hunt-host.name-winterfell-zero-hits.png)

Not because the logs weren't there, but because of that same clock skew: the DC's own (wrong) clock gets baked into every log entry's timestamp, so its logs were landing way outside my search window even though they'd *just* happened. Widening the time range brought everything back.

(Good trick worth remembering: if you suspect a clock problem, compare a log's own embedded timestamp against when it was actually *ingested*. A big gap between those two is basically proof of drift, no need to even touch the host.)

The first thing I actually found in there wasn't even related to my attack — just some background noise from an unrelated account tied to a provisioning process.

![Unrelated background activity from a provisioning account — ruled out as noise](episode-1-media/19-hunt-system.security-24h-robbstark.png)

Worth calling out specifically, because ruling that kind of thing out *is* part of the job, not a distraction from it. Once I set that aside, I found exactly what I was after: a Kerberos ticket request for `hodor`, sourced straight from Kali's IP. Confirmed compromise.

![Two matching events for hodor, including the ticket request](episode-1-media/20-hunt-user.name-hodor-two-hits.png)
![Expanded event detail — source IP traces straight back to Kali](episode-1-media/25-event-detail-source-ip-192-168-20-101.png)

### The part that's actually missing: every failed attempt

Here's the interesting bit — none of the dozens of failed guesses I threw at this domain show up in the Windows Security log *at all*. Turns out the DC's default audit policy only logs *successful* Kerberos logons — that's just standard Windows Server behavior, not something GOAD specifically broke. Other failure types (NTLM-style logons) get logged just fine under a different audit category; Kerberos pre-auth failures specifically just... don't, by default.

Network-side telemetry told a completely different story, though — Zeek had captured the full volume of the spray regardless, over 300 connection and protocol records for traffic Windows never logged a word about.

![311 Kerberos connection records on the wire — the full spray, caught regardless of what Windows chose to log](episode-1-media/31-hunt-zeek-port88-311-hits.png)

Good reminder that a blind spot in one data source doesn't mean it's blind everywhere — checking network telemetry alongside host logs is just worth doing as a habit, not only when something looks missing.

### Fixing the gap

Since this is my own lab, built specifically to learn both sides of this, nothing's stopping me from actually fixing it. Logged into the DC and checked:

```powershell
auditpol /get /category:"Account Logon"
```

![Confirmed: Kerberos Authentication Service set to log Success only — the default](episode-1-media/36-auditpol-confirmed-gap.png)

Confirmed it: "Kerberos Authentication Service" was set to log Success only. Flipped on failure logging specifically for that:

```powershell
auditpol /set /subcategory:"Kerberos Authentication Service" /success:enable /failure:enable
```

Ran a tiny follow-up spray to actually prove it worked rather than just trust it — and this time, every failed attempt showed up.

![After the fix: eight failed Kerberos pre-auth attempts, all now fully visible](episode-1-media/42-hunt-4771-eight-failures-fix-proven.png)

One gotcha here: a failed *pre-auth* attempt and a failed *ticket request* actually use two different Windows event codes (4771 and 4768), so it's worth checking for both rather than assuming one covers everything.

One more thing worth being clear-eyed about: just because the log now exists doesn't mean an alert fires.

![Alerts page, same window, after the fix — still nothing new](episode-1-media/43-alerts-still-only-dhcp-no-new-alert.png)

Logging and alerting are genuinely two separate layers — Security Onion still has nothing built in that recognizes "a bunch of failed Kerberos attempts across different accounts" as suspicious on its own. That's a real gap, and I'm deliberately leaving it for later — once I've run through the rest of this series, I'll go back and build proper detections for all of it at once, rather than bolting one narrow rule on per episode.

---

That's roughly episode 1. Up next: AS-REP roasting — and I already know exactly which account to go after, thanks to a freebie kerbrute handed me during this very spray.
