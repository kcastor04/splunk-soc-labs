# Lab 4 — Web Attack: SQL Injection

**Level:** Intermediate · **Time:** 15 min · **Index:** `web`
**MITRE ATT&CK:** T1190 (Exploit Public-Facing Application)

## Scenario

The web team reports the app throwing 500 errors. In the access logs, one client is walking the site with an automated scanner, sending UNION SELECT payloads at the product and search pages. Find the scanner and its payloads.

## Approach

**Step 1 — Find the scanner's events.** Injection payloads have to appear literally in the request, so a keyword hook like `UNION` in the web index surfaces the attempt events directly.

```spl
index=web UNION
```

**Step 2 — Rank clients by error responses.** Count error-status events by client to see who is generating the 500s the web team reported.

```spl
index=web status>=400 | stats count by clientip | sort -count
```

**Step 3 — Extract the payload URIs.** Table just the URIs the scanner requested, with status, to read exactly what it tried to extract.

```spl
index=web clientip=185.220.101.4 UNION | table _time, uri, status
```

## Findings

- **Scanner: 185.220.101.4**, user-agent `sqlmap/1.7#stable` — an automated SQL injection tool, not a browser.
- 8 injection probes, including:
  - `/products?id=1 UNION SELECT username,password FROM users--`
  - `/api/v1/users?id=1 UNION SELECT email,ssn FROM customers--`
  - `/search?q=' OR 1=1 --` and an `information_schema.tables` probe
  - A time-based probe: `/products?id=5 AND SLEEP(5)--`
- Responses were mostly **403/500**, with a couple of **200s** — the payloads were **targeting the `username`/`password` and `email`/`SSN` columns specifically**, which tells you the attacker's intent even where the application held.

## Conclusion / response

Treat the two 200 responses as the priority thread: pull the full response sizes and downstream database logs for those requests to rule out successful extraction, block 185.220.101.4, and hand the payload list to the app team as evidence for parameterized-query remediation on the product, search, and users endpoints.
