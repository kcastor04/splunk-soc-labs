# Lab 6 — Capstone: The Windows Account

**Level:** Advanced · **Time:** 20 min · **Index:** `windows`
**MITRE ATT&CK:** T1110 (Brute Force), T1078 (Valid Accounts), T1059.001 (PowerShell)

## Scenario

A helpdesk ticket says j.miller "keeps getting locked out" — but the pattern in the Windows Security logs looks worse than a forgotten password: a burst of 4625 failures from one workstation, then a successful logon and a privilege assignment. Work it like a real investigation.

## Approach

**Step 1 — Count logon failures by user.** EventCode 4625 is a failed logon. Count by user to see whether j.miller is an outlier or one of many noisy accounts.

```spl
index=windows EventCode=4625 | stats count by user | sort -count
```

**Step 2 — Check for a success after the failures.** Failures alone are a lockout story. A 4624 success from the same pattern is a compromise story. Search j.miller's successful logons directly.

```spl
index=windows EventCode=4624 user=j.miller
```

**Step 3 — Summarize the account's event mix.** Build the one-table incident summary: every EventCode recorded for the account, counted.

```spl
index=windows user=j.miller | stats count by EventCode | sort -count
```

## Findings

- **18 failed logons (4625)** for **j.miller** in about 30 minutes, sourced from workstation **WS-1042 (10.0.1.66)**.
- Immediately after the failures: a **successful logon (4624)**, then a **special-privileges assignment (4672)** — the account didn't just get in, it got in *with elevated rights*.
- The event mix also includes a **4688 process creation for powershell.exe** after the logon.

## Conclusion / response

The helpdesk framing ("user keeps getting locked out") does not survive the data: 18 failures → success → privilege assignment → PowerShell is a compromise sequence, not a forgotten password. Response: disable the j.miller account pending reset, isolate WS-1042, pull the full 4688 command line to see what PowerShell ran, and hunt the same failure-to-success pattern across all accounts, not just the one on the ticket.
