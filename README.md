# Splunk SOC Labs — Threat Hunting with SPL

Hands-on Splunk investigations written up by **Kenson Castor**, SOC Analyst. Each lab is a self-contained hunt: a realistic scenario, the SPL I used to work it, what the data showed, and the conclusion I reached.

The labs run against a simulated environment of **3,212 events across 5 indexes** (`auth`, `web`, `firewall`, `windows`, `dns`) with real attack patterns buried in normal traffic noise — the same way they show up on an actual shift.

> All data is simulated. Every IP, user, host, and domain in this repo is fictitious test data.

## Skills demonstrated

- SPL search fundamentals: index/field filtering, wildcards, `table` / `fields` shaping
- Aggregation with `stats count by` and `sort` to surface top offenders
- `dc()` (distinct count) to separate password spraying from brute force
- Windows Security EventCode analysis (4625 / 4624 / 4672 / 4688)
- `timechart` and `where` to expose beaconing intervals and high-volume DNS domains
- Detection thinking mapped to MITRE ATT&CK

## The labs

| # | Lab | Level | What it covers |
|---|-----|-------|----------------|
| 1 | [Your First Search](labs/01-your-first-search.md) | Beginner | Search structure, field filters, output shaping |
| 2 | [Brute Force Hunt](labs/02-brute-force-hunt.md) | Intermediate | `stats` aggregation, attacker timeline, confirmed compromise |
| 3 | [Password Spray vs. Brute Force](labs/03-password-spray-vs-brute-force.md) | Intermediate | `dc()` distinct counts, spray pattern recognition |
| 4 | [Web Attack: SQL Injection](labs/04-sql-injection.md) | Intermediate | Keyword hunting, error-rate analysis, payload extraction |
| 5 | [Port Scan Detection](labs/05-port-scan-detection.md) | Advanced | Firewall denies, distinct-port counting, recon enumeration |
| 6 | [Capstone: The Windows Account](labs/06-windows-account-capstone.md) | Advanced | EventCode investigation, failure-to-success pattern, privilege assignment |
| 7 | [Beaconing over DNS](labs/07-beaconing-over-dns.md) | Advanced | `timechart`, `where`, C2 beaconing and DNS tunneling |

## Attack patterns covered (MITRE ATT&CK)

- **T1110.001** Brute Force: Password Guessing — SSH brute force ending in a root compromise
- **T1110.003** Brute Force: Password Spraying — one source, 24 accounts, few attempts each
- **T1190** Exploit Public-Facing Application — sqlmap UNION SELECT injection probes
- **T1046** Network Service Discovery — 45-port scan against a single server
- **T1059.001** Command and Scripting Interpreter: PowerShell — post-logon process creation
- **T1071.004** Application Layer Protocol: DNS — metronome C2 beaconing
- **T1048.003** Exfiltration Over Unencrypted Protocol — data tunneled in DNS subdomains

## Environment

| Index | Events | Contents |
|-------|--------|----------|
| auth | 750 | SSH logins from web-prod-01, vpn-gw-01, db-prod-01 |
| web | 896 | HTTP access logs for the production web app |
| firewall | 685 | Allow/deny traffic logs |
| windows | 401 | Windows Security events from domain workstations |
| dns | 480 | DNS query logs |

## About me

SOC Analyst working in Splunk daily — alert triage, investigation, and escalation. CompTIA Security+ and Cisco CyberOps Associate. These labs document how I approach an alert: start with the data, aggregate to find the signal, then build the timeline before concluding anything.
