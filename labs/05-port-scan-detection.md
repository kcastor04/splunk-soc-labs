# Lab 5 — Port Scan Detection

**Level:** Advanced · **Time:** 15 min · **Index:** `firewall`
**MITRE ATT&CK:** T1046 (Network Service Discovery)

## Scenario

Before attackers exploit, they recon. The firewall is quietly denying one external source over and over — each time on a different destination port of the same server. That's a port scan mapping 10.0.0.5 for open services.

## Approach

**Step 1 — Isolate denied traffic.** Recon against closed ports shows up as denies, so filter the firewall index to denied events only.

```spl
index=firewall action=denied
```

**Step 2 — Count distinct ports per source.** A scanner's signature is breadth, not volume: use `dc(dest_port)` grouped by source to find one source touching many ports.

```spl
index=firewall action=denied | stats dc(dest_port) as ports_probed by src_ip | sort -ports_probed
```

**Step 3 — Enumerate the scanned ports.** Pull the scanner's denied events and list the distinct destination ports in order — the port list itself reveals what the attacker is hoping to find.

```spl
index=firewall action=denied src_ip=193.32.162.55 | table _time, dest_ip, dest_port | sort dest_port
```

## Findings

- **Scanner: 193.32.162.55**, probing a single target: **10.0.0.5**.
- **45 distinct destination ports** denied in about **20 minutes**.
- The port selection is a greatest-hits list of exploitable services: **22** (SSH), **3389** (RDP), **3306** (MySQL), **5432** (PostgreSQL), **6379** (Redis), **9200** (Elasticsearch), **445** (SMB), **27017** (MongoDB), plus backdoor-adjacent ports like **4444** and **31337**.

## Conclusion / response

All probes were denied, so this is recon, not compromise — but the target list says the attacker is shopping for remote access and database services on 10.0.0.5. Response: block 193.32.162.55, verify none of the probed services are reachable on 10.0.0.5 from untrusted networks, and alert on distinct-port thresholds per source so the next scan pages before the exploit attempt follows it.
