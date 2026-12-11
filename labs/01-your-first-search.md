# Lab 1 — Your First Search

**Level:** Beginner · **Time:** 10 min · **Index:** `auth`

## Scenario

You're on your first SOC shift. Your lead asks you to pull up the authentication logs and show her just the failed logins, trimmed down to the fields that matter. The auth index holds SSH events from three servers over the last 24 hours.

## Approach

**Step 1 — Search the auth index.** Start broad: return events from the auth index only, and confirm what sourcetype and hosts you're working with before filtering anything.

```spl
index=auth
```

**Step 2 — Filter to failed logins.** Narrow the search so every event returned is a failed login, using the `action` field instead of a keyword, so the filter survives changes in message wording.

```spl
index=auth action=login_failure
```

**Step 3 — Shape the output.** Use `table` to show only the fields an analyst actually reads during triage.

```spl
index=auth action=login_failure | table _time, src_ip, user, action
```

## Findings

- The `auth` index contains SSH login events from three servers: **web-prod-01**, **vpn-gw-01**, and **db-prod-01**.
- Filtering on the structured `action=login_failure` field isolates failures cleanly, and the `table` output reduces each event to time, source, user, and outcome.

## Takeaway

Every investigation in this repo starts the same way: pick the right index, filter on structured fields, and shape the output before drawing conclusions. Aggregation and hunting build on this shape.
