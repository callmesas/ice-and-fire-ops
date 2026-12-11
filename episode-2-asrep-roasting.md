# Episode 2: AS-REP Roasting

Picking up right where Episode 1 left off. While I was password spraying winterfell, kerbrute quietly handed me a freebie: one account, `brandon.stark`, doesn't require Kerberos pre-authentication at all. That's its own separate weakness, AS-REP roasting, and it's what this episode is about.

## How this actually works

Normal Kerberos authentication starts with a proof step called pre-authentication. Before the domain controller hands out anything useful, the client has to show it already knows the account's password, by sending an encrypted timestamp built with a key derived from that password. The DC decrypts it, confirms it's valid, and only then issues a ticket. No proof, no ticket.

"Do not require Kerberos preauthentication" is an account setting that skips that whole step. With it on, the DC will hand back a ticket to literally anyone who just asks for that username. No password, no proof, nothing.

Here's the catch for the attacker, though: that ticket isn't free of the password entirely. Part of it is encrypted with a key derived from the real account's password. I can't decrypt it live since I don't know the password, but I can take that encrypted blob home and try candidate passwords against it offline, as many as I want, with zero contact with the DC after the initial request. No failed logons, no lockouts, nothing, because from the DC's point of view nothing failed. It just answered a question. When a guessed password derives the right key and the blob decrypts cleanly, that's the real password.

One more thing that matters a lot for how practical this actually is: whether that blob is encrypted with RC4 or AES. RC4's key comes straight from the NT hash, a single unsalted hash of the password, so it's extremely cheap to brute force, billions of guesses a second on a decent GPU. AES instead runs the password through thousands of rounds of salted PBKDF2, deliberately slow, often 1000x slower to crack. A domain that's disabled RC4 and forces AES-only doesn't stop the roast (you still get a ticket back), it just makes actually cracking it impractical against anything but a trivially weak password.

## The attack

First, make sure Impacket's installed, I'm using its `GetNPUsers` script for this:

```bash
sudo apt-get update && sudo apt-get install -y python3-impacket impacket-scripts
```

Reused the username list from Episode 1 rather than re-enumerating from scratch:

```bash
impacket-GetNPUsers north.sevenkingdoms.local/ -usersfile users.txt -no-pass -dc-ip 192.168.10.11 -format hashcat -outputfile asrep_hashes.txt
```

- `north.sevenkingdoms.local/`: target domain, nothing after the slash since I'm not authenticating as anyone
- `-usersfile users.txt`: try every username on this list
- `-no-pass`: no password needed, that's the whole point
- `-dc-ip`: target winterfell directly
- `-format hashcat`: output straight into a format hashcat can chew on
- `-outputfile asrep_hashes.txt`: save results instead of just printing them

Every account except `brandon.stark` correctly got rejected (pre-auth required, as it should be). `brandon.stark` handed back a crackable hash with zero authentication.

![Every account rejected except brandon.stark, which handed back a crackable AS-REP hash](episode-2-media/03-getnpusers-brandon-stark-hash-captured.png)

One more detail worth catching: whether it's RC4 or AES is sitting right there in the hash itself. Impacket's output was formatted `$krb5asrep$23$...`, and that `23` right after "asrep" is literally the encryption type number. Etype 23 is RC4-HMAC. Confirmed a second way too: the hashcat mode that actually worked, `-m 18200`, is documented by hashcat itself as "Kerberos 5 AS-REP, etype 23 (RC4-HMAC)". If this account had AES enforced instead, I'd have needed mode 19600/19700, and cracking would've taken a lot longer against anything but a trivially weak password.

## Cracking it

```bash
sudo gunzip /usr/share/wordlists/rockyou.txt.gz   # still gzipped from last time
hashcat -m 18200 asrep_hashes.txt /usr/share/wordlists/rockyou.txt
```

![hashcat running in mode 18200 against the AS-REP hash](episode-2-media/04-hashcat-running-18200.png)

Cracked in a couple seconds: `iseedeadpeople`. Makes sense given what we just covered, RC4 is cheap to brute force, and this is a well-known weak password already sitting in rockyou.txt.

![Cracked: iseedeadpeople](episode-2-media/05-hashcat-cracked-iseedeadpeople.png)

## Switching hats: the defender's view

Attack done. One account compromised with zero live guessing against the DC at all, just one request and an offline crack. Now the interesting part: what does this actually look like from Security Onion?

Since AS-REP roasting doesn't generate failures or any real volume, the honest framing for this one isn't "an alert fired," it's proactive: check whether any pre-auth-disabled accounts in the domain have actually been exploited, since `brandon.stark` is a known weak point.

### Alerts: a real hit, wrong label

Checked Alerts anyway, and surprisingly, something did fire: **"ET EXPLOIT Possible GoldenPac Priv Esc in-use,"** high severity. GoldenPAC is actually a completely different Kerberos exploit (MS14-068), not AS-REP roasting, so this looked off.

![The GoldenPac alert sitting alongside the familiar Kali DHCP hostname one](episode-2-media/06-alerts-goldenpac-and-dhcp.png)

Dug into the rule itself, and it explains everything. The signature's own reference is `code.google.com/p/impacket/source/browse/trunk/examples/goldenPac.py`, a rule from 2014 written to fingerprint specific bytes in how Impacket's library constructs Kerberos packets, not GoldenPAC's actual behavior. Any Impacket-based tool can trip it, since they all share the same underlying packet-crafting code. Real signal (Impacket was used against this DC), misleading name. Classic case of not trusting what an alert calls itself without checking what it actually matched on.

![The rule's own reference points straight at an Impacket example script, not the real GoldenPac exploit](episode-2-media/10-alert-detail-rule-rule-impacket-reference.png)

A couple more things worth knowing from that same alert:
- The rule has `threshold: type limit, track by_src, seconds 60, count 1` built in, that's why only one alert exists even though I sent 9 separate requests (one per username). Suricata rate-limited itself.
- The actual packet payload in that one alert shows `arya.stark`, not `brandon.stark`. Since the rule fires on any Impacket-shaped request regardless of outcome, the one alert that survived the rate limit was just whichever username happened to be checked first. This alert alone never tells you which account was actually vulnerable.

![The captured packet payload shows arya.stark, not the account that was actually vulnerable](episode-2-media/08-alert-detail-message-payload.png)

Security Onion's Guided Analysis panel added some useful context too: this DC sees around 718 connections on port 88 over the past week, so volume alone wouldn't separate this from normal domain noise.

![718 Kerberos connections to this DC over the past week, normal background noise](episode-2-media/12-guided-analysis-718-connections-7days.png)

It also flagged an unrelated outbound connection from Kali as a possible correlation, checked it, and it's unrelated, just background noise, not part of the attack. Worth remembering that AI-suggested leads still need checking like anything else.

![Guided Analysis flagged this outbound connection as a possible lead, turned out unrelated](episode-2-media/13-guided-analysis-unrelated-outbound-traffic.png)

### Hunt: this account is permanently ambiguous

Went looking for the actual TGT request event for `brandon.stark`, and got way more than expected: **19 events** over the last 24 hours, not just today's one attack. Turns out `brandon.stark` was already in my username list back in Episode 1, and kerbrute tries every username on every spray round. Since this account skips pre-auth, every single one of yesterday's password-guessing rounds silently produced a usable ticket for this account too, kerbrute just never bothered saving one. Today's attack is the first time anyone actually captured and cracked it.

![19 TGT-request events, almost all of them from yesterday's password spray, not today's attack](episode-2-media/14-hunt-brandon-stark-19-events-two-days.png)

Here's the real problem: since "no pre-auth required" is a permanent setting on this account, every single authentication to it looks identical forever, wrong guess, right password, doesn't matter. There's no field on this event that ever separates real intent from recon noise, for this account specifically. Checked the source IP on all 19 events anyway, every single one traces back to Kali, meaning this account has literally zero legitimate use in this lab, but that still only tells you something touched it, not what they did with it.

![All 19 events, every single one tracing back to Kali's IP](episode-2-media/15-hunt-all-19-source-kali.png)

Which gets at the real lesson here: the crack itself happens entirely offline, on my own machine. There is nothing for any monitoring system to ever see about that step. The only place visibility can ever come back is in what happens after, if the cracked password actually gets used for something.

### Proving that half too

Hadn't actually used the cracked password for anything yet, just cracked it. So:

```bash
smbclient -L //192.168.10.11 -U 'north.sevenkingdoms.local\brandon.stark%iseedeadpeople'
```

![Authenticated for real this time, a genuine share list came back](episode-2-media/16-smbclient-authenticated-share-list.png)

Authenticated fine, real share list came back. Checked Alerts again afterward: the same NTLM Session Setup signatures from Episode 1's anonymous recon fired again (still can't tell "anonymous null session" apart from "authenticated access with a stolen password," just means SMB/NTLM happened), and the GoldenPac-labeled rule fired once more too, smbclient apparently tries Kerberos first before falling back to NTLM.

![NTLM session setup signatures and the GoldenPac rule, both firing again](episode-2-media/17-alerts-after-smbclient-ntlm-goldenpac-again.png)

Back in Hunt, though, three brand new event types showed up for this account, nothing like the permanent TGT-request pattern:

1. "The computer attempted to validate the credentials for an account" (NTLM validation)
2. **"An account was successfully logged on"**, event 4624, Logon Type 3 (Network), workstation name literally `KALI`, source IP straight back to Kali, logged on as `brandon.stark`
3. "An account was logged off" (matches `smbclient -L` just listing shares and disconnecting)

![Three new event types: credential validation, a real logon, and a logoff](episode-2-media/18-hunt-brandon-stark-logon-events-appear.png)
![Event 4624, Logon Type 3, straight back to Kali, as brandon.stark](episode-2-media/22-logon-event-full-message.png)

That's the clean, fully attributable signal that was missing this whole episode. A real logon event, specific and unambiguous, completely unlike the permanently-vulnerable Kerberos pattern. So the practical takeaway: don't bother trying to catch the roast itself for an account like this, treat it as permanently suspicious instead, and watch closely for what the credential actually gets used for afterward.

---

That's episode 2. Up next: Kerberoasting, same family of attack, different target, service accounts with SPNs this time. I've already got a few candidates lined up from poking around the domain so far.
