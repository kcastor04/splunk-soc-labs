# Lab 7 — Beaconing over DNS

**Level:** Advanced · **Time:** 20 min · **Index:** `dns`
**MITRE ATT&CK:** T1071.004 (Application Layer Protocol: DNS), T1048.003 (Exfiltration Over Unencrypted Protocol)

## Scenario

Endpoint tooling flagged nothing, but DNS logs remember everything. Somewhere in the dns index, one workstation has been resolving the same odd domain at suspiciously regular intervals for hours — classic C2 beaconing — and it's also firing off long random subdomains that smell like data being tunneled out inside DNS queries.

## Approach

**Step 1 — Open the DNS logs.** Start with a raw look at the index to learn the domain mix before aggregating anything.

```spl
index=dns
```

**Step 2 — See the metronome with timechart.** Chart query volume over time by domain. A beacon domain appears as its own flat, regular series — machines are punctual in a way users never are.

```spl
index=dns | timechart span=1h count by query
```

**Step 3 — Filter to the busy domains with `where`.** Count queries by domain, then keep only the high-volume domains to cut the long tail of normal lookups.

```spl
index=dns | stats count by query | where count>=30
```

**Step 4 — Name the beaconing host.** For the beacon domain, count by source IP to identify which workstation is checking in.

```spl
index=dns query=update.cdn-sync.net | stats count by src_ip | sort -count
```

## Findings

- **Beacon domain: `update.cdn-sync.net`** — resolved **36 times at ~10-minute intervals**, a metronome pattern no human browsing produces.
- **Infected host: 10.0.1.42 (WS-1055)** — the single source behind the check-ins.
- The same host also issued **14 queries to long, random-looking subdomains of `*.exfil.dnslog.io`** — the shape of data encoded into DNS labels and tunneled out, riding along with the beacon.

## Conclusion / response

Regular-interval resolution of a rare domain plus high-entropy subdomains from the same host is a C2-and-exfiltration pairing. Response: isolate WS-1055, sinkhole `update.cdn-sync.net` and block `dnslog.io` at the resolver, pull the full subdomain strings (they may literally contain the exfiltrated data, encoded), and hunt fleet-wide for any other host resolving either domain.
