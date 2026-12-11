# Lab 2 — Brute Force Hunt

**Level:** Intermediate · **Time:** 15 min · **Index:** `auth`
**MITRE ATT&CK:** T1110.001 (Brute Force: Password Guessing), T1078 (Valid Accounts)

## Scenario

An alert fired: an unusual number of SSH failures against web-prod-01 in the last two hours. Buried in the noise is one source IP running a password-guessing tool — and it looks like it eventually got in. Find it.

## Approach

**Step 1 — Count failures by source.** Aggregate failed logins with `stats` so hundreds of events collapse into one row per source IP.

```spl
index=auth action=login_failure | stats count by src_ip
```

**Step 2 — Identify the attacker.** Sort the stats table so the heaviest source sits on top. A brute-force source stands out with 50+ failures against normal background noise.

```spl
index=auth action=login_failure | stats count by src_ip | sort -count
```

**Step 3 — Build the attacker timeline.** Pull *every* auth event from the attacking IP — successes and failures — to answer the only question that matters: did it get in?

```spl
index=auth src_ip=45.155.204.17
```

## Findings

- **Attacker: 45.155.204.17**, with **68 failed logins** cycling through high-value usernames: `root`, `admin`, `oracle`, `postgres`, `ubuntu`.
- The timeline ends with an **"Accepted password for root"** — a `login_success` for **root on web-prod-01**.
- This is not an attempt; it is a **confirmed account compromise**. The failure-to-success sequence from a single external source is the pattern that separates a noisy alert from an incident.

## Conclusion / response

Escalate as a confirmed compromise of the root account on web-prod-01: isolate the host, terminate the attacker's session, reset the root credential and audit authorized keys, block 45.155.204.17 at the edge, and review everything the root account touched after the successful login timestamp.
