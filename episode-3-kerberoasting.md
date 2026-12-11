# Episode 3: Kerberoasting

Same family of attack as Episode 2, same idea of stealing a crackable ticket instead of guessing a password live against the DC. Different target this time though: not a user account with a weird setting, but service accounts, the ones with an SPN (Service Principal Name) attached.

## How this actually works

Any account that represents a service, a web app, a file share, a SQL Server instance, gets an SPN registered in AD so clients know how to ask for a ticket to talk to it. Here's the thing: any valid domain user can ask the DC for a service ticket to any SPN, any time. That's completely normal Kerberos behavior, nothing broken about it. The DC doesn't check whether you have a real reason to talk to that service before handing the ticket over.

The ticket itself is encrypted with a key derived from the *service account's* password, not mine. I can't read it live, but just like the AS-REP from last episode, I can take it home and try to crack it offline. Same RC4-vs-AES story as before: RC4's key is just the account's raw NT hash, cheap to brute force. AES is salted and deliberately slow. A service account using RC4 with a weak password is basically a stolen credential waiting to be picked up by anyone who's already logged into the domain, no special privileges needed at all.

That last part is really what makes this attack dangerous: I don't need to be an admin, I don't need to find a vulnerability, I just need any valid login. `hodor`'s account from Episode 1 is plenty.

## The attack

Three accounts in this domain have SPNs set, from the config dump I already had sitting around: `jon.snow`, `sansa.stark`, and `sql_svc`. `sql_svc` is the obvious juicy one, service accounts tied to real services tend to carry more privilege, and their passwords usually get set once and never touched again. `jon.snow` and `sansa.stark` having SPNs at all is actually its own small misconfiguration, SPNs are supposed to live on service accounts, not regular people.

```bash
impacket-GetUserSPNs north.sevenkingdoms.local/hodor:hodor -dc-ip 192.168.10.11 -request -outputfile kerberoast_hashes.txt
```

Worth knowing: `GetUserSPNs.py` doesn't have a `-format` flag at all, unlike `GetNPUsers` from last episode. It just outputs hashcat-ready format automatically the moment you add `-request`.

Came back with **5 SPN entries across 3 accounts**, one more than expected. Turns out `jon.snow` actually holds two SPNs, `CIFS/thewall...` and `HTTP/thewall...`, both pointing at the same host, just two different services. Didn't change the actual target list though, still only 3 accounts, which means still only 3 passwords, just more entries listed:

![Five SPN entries found across the three accounts](episode-3-media/03-getuserspns-five-spns-found.png)

The `"[-] CCache file is not found. Skipping..."` message that shows up is nothing to worry about, that's just Impacket checking if I had a cached ticket sitting around before falling back to the password I gave it. The file it actually saved has 3 real crackable hashes:

![Three service ticket hashes saved to file](episode-3-media/04-kerberoast-hashes-file-three-tickets.png)

## Cracking it

```bash
hashcat -m 13100 kerberoast_hashes.txt /usr/share/wordlists/rockyou.txt
```

`-m 13100` is Kerberos 5 TGS-REP, etype 23, basically the Kerberoasting version of the AS-REP mode from last episode.

![hashcat running against all three hashes](episode-3-media/05-hashcat-13100-running.png)

**1 of 3 cracked.** `jon.snow`'s password came straight out of rockyou.txt. `sansa.stark` and `sql_svc` both survived, marked Exhausted:

![Only jon.snow cracked on the first pass](episode-3-media/06-hashcat-partial-crack-jonsnow-only.png)

Before giving up on the other two, worth actually trying harder rather than just calling it done. A plain dictionary only catches passwords that appear verbatim in the wordlist. A rule-based attack applies common tweaks, swapping letters for numbers, adding a digit on the end, that kind of thing, to every word in the list, which catches a lot more real-world passwords without brute forcing the whole keyspace.

Checked what rule files were actually available first:

```bash
ls /usr/share/hashcat/rules/
```

![Listing the available hashcat rule files](episode-3-media/07-hashcat-rules-list.png)

This Kali build ships `best66.rule`, 66 common mutation patterns, letter-to-number swaps, digits tacked on the end, that kind of thing.

```bash
hashcat -m 13100 -a 0 kerberoast_hashes.txt /usr/share/wordlists/rockyou.txt -r /usr/share/hashcat/rules/best66.rule
```

![Running the rule-based attack with best66.rule](episode-3-media/08-hashcat-best66-rule-running.png)

Took about 8 and a half minutes, a lot slower than the plain dictionary pass since every word gets tried 66 extra ways. Worth it though: `sansa.stark` cracked, `345ertdfg`:

![sansa.stark cracked with the rule-based attack](episode-3-media/09-hashcat-sansastark-cracked-345ertdfg.png)

2 of 3 now. `sql_svc` still didn't budge, and being honest, that tracks. Its real password is a long deliberate passphrase, not something 66 mutation patterns on top of a leaked password list would ever stumble into. Calling 2 of 3 the final result here rather than throwing bigger wordlists or rule sets at it. The vulnerability (the ticket is crackable at all) exists either way, a strong password on `sql_svc` just means this particular path goes nowhere in practice, which is honestly the right outcome.

## Switching hats: the defender's view

This one's a harder framing than Episode 2 even. A TGS-REQ from an already-authenticated user asking for a service ticket is completely normal Kerberos, every domain does this constantly, all day, for totally legitimate reasons. There's no pre-auth-skipped tell like `brandon.stark` gave us either. The one thing that actually stands out: the ticket's encryption type. A modern, properly configured domain defaults to AES when both sides support it. Seeing RC4 show up is the anomaly, whether that's a genuinely old system that can't do AES, or a tool deliberately asking for it.

### Alerts: same two, still nothing new

Checked Alerts first. Same two as last episode, the GoldenPac-labeled rule (still just fingerprinting generic Impacket packet construction, not an actual GoldenPAC exploit) and the Kali DHCP hostname one. Nothing Kerberoasting-specific fired at all:

![Same two familiar alerts, nothing new](episode-3-media/10-alerts-same-goldenpac-dhcp.png)

### Hunt: volume is useless, filtering by requester isn't

Went looking for the actual event. 4769 is "a Kerberos service ticket was requested," so:

```
event.dataset:system.security AND event.code:4769
```

**1,318 events in 24 hours.** Completely unusable as a starting point, this is just normal domain noise, `robb.stark`, `eddard.stark`, machine accounts, constant routine ticket requests that happen regardless of anything malicious going on:

![1,318 events of pure background noise](episode-3-media/11-hunt-4769-unfiltered-1318-noise.png)
![More of the same routine noise](episode-3-media/12-hunt-4769-robbstark-noise-continued.png)

Narrowed it to the account that actually ran the attack:

```
event.dataset:system.security AND event.code:4769 AND user.name:hodor
```

**3 events, all within the last hour.** Clean separation from everything else:

![Narrowed to exactly 3 events from hodor](episode-3-media/13-hunt-4769-filtered-hodor-three-events.png)

Expanded one of them:

![First set of event fields](episode-3-media/14-event-detail-fields-1.png)
![Service name field shows sql_svc as the target](episode-3-media/15-event-detail-message-sqlsvc-target.png)
![More event fields](episode-3-media/16-event-detail-fields-2.png)
![Source IP traces back to Kali, service name confirmed](episode-3-media/17-event-detail-source-ip-service-name.png)

And there it is: `TicketEncryptionType: 0x17`, logged as `RC4-HMAC`, on the ticket request for `sql_svc`, source IP straight back to Kali.

![Ticket encryption type confirmed as RC4-HMAC](episode-3-media/18-event-detail-ticket-encryption-rc4.png)
![Task category confirms this as a Kerberos service ticket operation](episode-3-media/19-event-detail-task-kerberos-service-ticket.png)

Exactly the anomaly I was looking for. A real detection rule built on `event.code:4769 AND TicketEncryptionType:0x17` would catch this cleanly, sitting inside 1,318 events of completely normal traffic, without needing to already know `hodor` did it first. That's the actual value of this signal over just filtering by username after the fact.

So the honest summary of this whole episode: Kerberoasting itself leaves no fingerprint beyond "someone asked for a ticket," which is normal, constant, unavoidable Kerberos traffic. The one thing that gives it away is RC4 showing up where AES should be. Logging that one as a real finding, writing the actual alert rule is going on the list for after all six episodes are done, same as every other detection gap so far.

---

That's episode 3. Three down, three to go. Next up: NTLM relay and poisoning, LLMNR/NBT-NS style, a completely different attack surface than anything Kerberos-based we've done so far.
