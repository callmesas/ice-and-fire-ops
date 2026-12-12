# Episode 4: NTLM Relay and Poisoning (LLMNR/NBT-NS)

This one took two full sessions and a lot of dead ends to get right, more than any episode so far. Worth saying up front: this write-up includes some of that mess, not just the clean final answer, because the troubleshooting itself turned out to be half the lesson.

## How this actually works

When a Windows machine tries to reach a name it can't resolve through DNS, it doesn't just give up. It falls back to shouting the question onto the local network segment, LLMNR and NBT-NS are both just "does anyone here know what this is?" broadcasts. Anything listening on that same segment can answer, and Windows has no way to tell a real answer from a fake one. If Kali answers first, claiming to be whatever was being looked for, the victim's machine happily tries to authenticate to Kali instead.

Here's the part that makes this genuinely different from Kerberoasting or AS-REP roasting: instead of capturing that authentication attempt and taking it home to crack, you can relay it live, in real time, straight into another server. No cracking, no password needed, ever. The attacker just borrows someone else's live login for a few seconds. A victim with an uncrackable, 40-character password offers zero protection here, their password is never guessed, it's hijacked mid-use.

One important setup note before any of this works: LLMNR and NBT-NS are broadcast protocols, they don't cross VLAN boundaries. Kali normally lives on the Attack VLAN, completely separate from the Victims segment. For this attack to work at all, I had to give Kali a second network interface sitting directly on the Victims VLAN, basically simulating an attacker who's already landed a foothold inside the network, since that's realistically how this attack gets used anyway. Nobody runs this from the open internet.

## Day one: a long, honest dead end

I started by trying to relay straight to SMB on one of the regular member servers. Immediately hit a wall: `signing:True`. When SMB signing is required, the relayed authentication gets cryptographically tied to that one connection and simply can't be forwarded anywhere else. Dead end.

So I pivoted to relaying into LDAP on the domain controller instead, and manually simulated a mistake using a Domain Admin account, since LDAP relay with enough privilege can actually let you create a persistent foothold. This is where things got messy. For a long stretch, nothing reached my relay listener at all, no matter what I tried, and `ping` to a made-up hostname was resolving to `[::1]`, the loopback address, meaning the victim was accidentally pinging itself instead of me. Turned out my attacking machine's new network interface had no real IPv6 address of its own, so Responder was falling back to a broken placeholder identity for anything resolved over IPv6, and Windows was quietly preferring that broken answer over the correct one. Took a proper diagnostic rabbit hole to actually fix.

Once that was sorted and the relay finally reached a real target, it still failed, same reason as before: `"The client requested signing."` Checked more carefully this time and found the real culprit: modern Windows ships *optional* SMB signing on by default, everywhere, even when it's not strictly *required*. That's enough to break relay on its own. This wasn't a GOAD misconfiguration I'd missed, it's just how current Windows behaves out of the box. A whole day's worth of struggling, and it was honestly the correct, realistic outcome: this attack is a lot harder against anything reasonably up to date.

Rather than keep guessing, I went and actually read how other people have documented attacking this exact lab. Turns out GOAD ships its own built-in, designed trigger for this technique: a simulated bot account that repeatedly tries to mount a typo'd share, a one-letter misspelling of a real server's name in a different domain entirely. I'd been watching that exact traffic get poisoned all day, assuming it was random background noise. It wasn't. It was the actual intended attack vector, the whole time.

## Day two: finding the real target

Started fresh, checked which of the domain's servers actually has SMB signing turned off:

```bash
netexec smb 192.168.10.23
```

![Confirming the real unsigned target](episode-4-media/02-netexec-braavos-signing-false.png)

`signing:False`. This one's an older Windows Server 2016 box, sitting in a completely separate domain, genuinely part of a different forest entirely from everything else I've attacked so far. Compared against the DC I'd been fighting with the day before:

![Comparing against the signed, modern DC](episode-4-media/03-netexec-winterfell-signing-true-nullauth.png)

Clear difference. Older build, no signing, exactly the kind of host this technique actually works against.

## The attack

Got Responder listening on the right interface, with its own SMB and HTTP servers turned off so the relay tool can own those connections instead:

![Responder running with the right servers disabled](episode-4-media/04-responder-mdns-off-ipv6-fixed.png)

Pointed the relay tool straight at the unsigned target:

```bash
sudo impacket-ntlmrelayx -t smb://192.168.10.23 -smb2support
```

![Relay listener set up against the real target](episode-4-media/06-ntlmrelayx-targeting-braavos-smb.png)

And just waited. The bot's typo attempt showed up on its own, no manual trigger needed this time:

![The bot's own typo getting poisoned, no manual trick required](episode-4-media/05-responder-poisoning-bravos-to-winterfell.png)

```
[*] (SMB): Authenticating connection from NORTH/ROBB.STARK@192.168.10.11 against smb://192.168.10.23 SUCCEED [1]
[-] smb://NORTH/ROBB.STARK@192.168.10.23 [1] → rpc_s_access_denied
```

![The relay actually succeeding this time](episode-4-media/07-ntlmrelayx-succeed-relay-robbstark.png)

Real success. The bot's account got relayed live into a genuine, accepted session on the target. The `access_denied` right after isn't a failure of the attack, that's the relay tool automatically checking whether the account has local admin rights, which it doesn't. Ordinary accounts get ordinary access, that part tracks.

Worth being honest about what an attacker actually walks away with here: just the relay succeeding only tells you it worked, and that the account isn't privileged. To see what it can actually touch, I separately authenticated with that account's real (already known to me as the lab operator) password and listed its shares:

![Listing real shares with the account's known password](episode-4-media/08-smbclient-shares-listing-robbstark.png)

Two shares stood out as open to any domain user, one read-write, one read-only. A real attacker without that shortcut would need to drive the live relayed session itself in the brief window it's open, rather than check back afterward the way I did.

## Comparison: the simple version

Same captured authentication could have just been captured and cracked offline instead, no relay at all, same pattern as Episodes 2 and 3. Flipped Responder's own SMB server back on and let the next attempt land there directly:

![The raw hash, captured straight off the wire](episode-4-media/09-captured-ntlmv2-hash-robbstark.png)

```bash
hashcat -m 5600 captured_hash.txt /usr/share/wordlists/rockyou.txt
```

![Cracked instantly](episode-4-media/10-hashcat-cracked-sexywolfy.png)

Cracked in seconds. So the same mistake offers an attacker two completely different paths: crack it if the password's weak, or just borrow it live regardless of password strength at all. The second one is the genuinely scarier lesson.

## Switching hats: the defender's view

### Alerts: nothing, and even the one hit was stale

![Four alert groups, nothing specific to this attack](episode-4-media/11-alerts-four-groups-nothing-relevant.png)

Checked closely, and the one "exploit" looking alert in the list turned out to be leftover noise from an entirely earlier episode's activity still sitting inside the search window, not anything from this attack at all. The actual poisoning and relay produced zero alerts of any kind.

### Hunt: the network saw it, the hosts mostly didn't

Zeek, the network traffic analyzer, caught the whole thing cleanly:

![Zeek's own connection records for this attack](episode-4-media/12-hunt-zeek-braavos-22-events.png)
![Confirmed NTLM success at the network level](episode-4-media/13-zeek-ntlm-success-true.png)

`ntlm.success: true`, straight from the wire. No username in this particular log type though, just confirmation that something succeeded. The actual useful signal here isn't a protocol detail, it's the source address itself: an unfamiliar IP showing up on a network segment that should only ever contain five known machines. That's suspicious on its own, no deep NTLM knowledge required.

One real, honest side effect worth calling out: broadcast poisoning doesn't just catch your intended target, it catches everything asking. While this was running, it also interfered with a legitimate server's own monitoring agent trying to check in with its real management server, redirecting that traffic to me by accident:

![Collateral damage: a legitimate agent's check-in got poisoned too](episode-4-media/14-hunt-elastic-agent-poisoned-fleet-checkin.png)

Something worth remembering: this kind of attack doesn't just compromise one account, it can quietly disrupt other legitimate traffic on the whole segment while it's active.

Went looking for the actual logon event on the target server itself, expecting the same kind of clean, attributable signal Episode 2 found. Came up completely empty, every single attempt, every reasonable variation of the username, nothing. Before assuming it was a logging gap, checked directly:

![Confirming logon auditing is actually fully enabled](episode-4-media/15-auditpol-logon-success-and-failure.png)

Fully configured, success and failure both audited. Not a policy gap. Checked the server's clock too, in case it was drifted and we were searching the wrong moment entirely:

![Confirming the clock is legitimately synced](episode-4-media/16-w32tm-braavos-synced-meereen.png)

Properly synced, not drifted either. So the absence was real, not a mistake on my end.

Chased the validation chain one hop at a time, since a cross-domain login like this has to get vouched for by the account's actual home domain controller, not just the target server. Checked that domain controller too:

![Nothing relevant on the intermediate domain controller either](episode-4-media/17-hunt-meereen-4776-cloudbaseinit-only.png)

Nothing. At this point I went down a wrong path, briefly blaming a specific Windows security patch for summarizing this kind of log into a daily digest instead of logging it live. Checked that claim properly before putting it in writing, and it didn't hold up, that patch only summarizes *blocked* attempts, and this one wasn't blocked at all. Worth admitting when a plausible-sounding explanation turns out to be wrong rather than leaving it in just because it sounded right.

The piece that actually explained everything turned out to be on the bot's own machine, not the target, and not the domain controllers at all:

![The real explanation: one explicit-credential logon the day before, and nothing since](episode-4-media/18-hunt-winterfell-4648-robbstark-found.png)

Five entries, all from the day before, all the bot process authenticating fresh. Nothing from the actual day of the attack at all. That one detail explains the whole chain of silence: the bot only ever logged in with fresh credentials once, and every attempt since, including the one that got poisoned and relayed, was just that same already-running process reusing a session it already had. No fresh authentication meant no fresh validation anywhere down the line, and no fresh validation meant nothing new to log, at any point in the chain, not because anything was broken, but because there was genuinely nothing new happening from the account's own machine's perspective.

That's the real, complete lesson of this episode: a successful, real attack that handed over working access to a server in an entirely different domain, and it left no usable trace anywhere in the host-based security logs, not from a missing setting, but from how ordinary, long-running credential reuse actually behaves. The only thing that saw any of it at all was raw network traffic, and even that couldn't say who.

---

That's episode 4. Longest one yet, by a wide margin, and the one that actually surprised me the most. Up next: ACL abuse chains, a completely different kind of weakness, less about tricking someone and more about finding permissions nobody noticed they'd handed out.
