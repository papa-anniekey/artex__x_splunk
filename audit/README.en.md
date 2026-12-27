**English** | [日本語](README.md)

# auditd configuration (lab target / 10.1.1.211)

Linux Audit configuration for recording the processes launched on the server by ARTEX's attacks.
The resulting `/var/log/audit/audit.log` is ingested into Splunk as `index=redteam sourcetype=linux_audit`,
and is also included in the campaign #2 raw logs (`linux_audit.log` inside `redteam_run2_raw_logs.zip`).

| File | Deploy to | Description |
|---|---|---|
| `auditd.conf` | `/etc/audit/auditd.conf` | auditd main config (effective lines only). `log_format = ENRICHED` |
| `rules.d/50-redteam-lab.rules` | `/etc/audit/rules.d/50-redteam-lab.rules` | Process-execution (execve/execveat) audit rules |

## Intent of the audit rules

- **web_exec** — records commands launched by the web-app runtime user (DVWA `www-data` = uid 33, Juice Shop = uid 65532).
  Captures processes spawned inside the container via RCE / command injection.
- **user_exec** — records commands run by interactive, logged-in users (`auid>=1000`), including after `sudo`.

Both the b64 and b32 architectures are covered. Apply with `sudo augenrules --load` (or `auditctl -R`).
