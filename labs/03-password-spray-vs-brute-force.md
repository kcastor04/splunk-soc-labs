# Lab 3 — Password Spray vs. Brute Force

**Level:** Intermediate · **Time:** 15 min · **Index:** `auth`
**MITRE ATT&CK:** T1110.003 (Brute Force: Password Spraying)

## Scenario

A second suspicious source is failing logins against the VPN gateway, but it never hammers one account — it tries one or two common passwords against many different users. That's a password spray, and `dc()` (distinct count) is how you prove it.

## Approach

**Step 1 — Count distinct users per source.** For failed logins, compute `dc(user)` grouped by source IP. A brute force shows a high attempt count against few users; a spray shows the inverse.

```spl
index=auth action=login_failure | stats dc(user) as users_targeted by src_ip | sort -users_targeted
```

**Step 2 — List the targeted accounts.** Pull the failed-login events from the spraying IP to enumerate exactly which accounts were touched — that list drives the response.

```spl
index=auth action=login_failure src_ip=103.75.201.9 | table _time, user, src_ip
```

## Findings

- **Sprayer: 103.75.201.9**, failing logins against **vpn-gw-01**.
- **24 distinct accounts sprayed** with only one or two attempts each — the low-and-slow pattern that stays under per-account lockout thresholds.
- The target list mixes staff accounts with **service accounts like `svc_backup`** — the accounts you force-reset first, because service accounts often have older passwords and broader access.

## Conclusion / response

The tell is the ratio: attempts per account near 1, distinct accounts high. Response: force password resets on the 24 targeted accounts (service accounts first), review the VPN gateway for any success from 103.75.201.9, and alert on `dc(user)` thresholds per source rather than raw failure counts, which a spray is designed to evade.
