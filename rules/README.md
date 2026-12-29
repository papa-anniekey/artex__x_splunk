# ARTEX detection rules

**48 individual files** for investigating web attacks and Linux process execution. Pick a rule and use it directly without extracting queries from the [original lab guide](../README.md). Each file links to its source.

| Format | Files | Quick start |
| --- | ---: | --- |
| [Sigma](sigma/) | 24 | Import the YAML into [Rulezet](https://rulezet.org/) or convert it for your SIEM. Map the fields to your logs. |
| [Splunk](splunk/) | 18 | Import into Rulezet as Splunk Security Content or paste the `search` value into Splunk. Adjust `index=redteam` as needed. |
| [Linux auditd](auditd/) | 6 | Check the architecture and user IDs before installing selected files in `/etc/audit/rules.d/`. |

**Try a rule** · Look for SQL injection in request URLs and bodies with [Sigma](sigma/web_attack_sql_injection.yml) or [Splunk](splunk/05_sqli.yml).

Test these experimental rules against your logs before enabling alerts.

<details>
<summary>Setup and Sigma correlations</summary>

## Sigma correlations

Import each base rule before its correlation. Both use a one-hour window per client IP.

| Base rule | Correlation |
| --- | --- |
| [Normalized account](sigma/web_synthetic_account_normalized.yml) | [3 or more synthetic accounts](sigma/web_correlation_multiple_synthetic_accounts.yml) |
| [User-Agent inventory](sigma/web_user_agent_inventory.yml) | [More than 50 User-Agents](sigma/web_correlation_user_agent_rotation.yml) |

For account counts, create one record per identity from `auth` and `jwt_user`. Store the identity in `acct` and keep `clientip` and the timestamp.

## Before deployment

- **Web logs** — Map fields to the [lab add-on](../splunk/TA-redteam_lab/). Choose either the combined attack search or the four individual signatures to avoid duplicate alerts.
- **Linux** — [Raw auditd rules](auditd/) collect events. Sigma filters those events using the lab’s x86 `SYSCALL` fields. Keep `arch` as a hexadecimal string and parse `syscall`, `uid` and `auid` as numbers.

</details>

<details>
<summary>MITRE ATT&CK coverage in Sigma</summary>

The tags identify hunting hypotheses. Confirm the behavior with related events before reporting a technique.

| Sigma files | Tactic and technique | Evidence to check |
| --- | --- | --- |
| `web_scanner_or_http_404` | Reconnaissance · [T1595 Active Scanning](https://attack.mitre.org/techniques/T1595/) | Look for repeated probes across paths. A single 404 is common. |
| `web_correlation_user_agent_rotation` | Stealth · [T1036.012 Browser Fingerprint](https://attack.mitre.org/techniques/T1036/012/) | Check for spoofed browser identities and rule out shared proxies. |
| `web_attack_*`, `linux_auditd_exec_uid_*` | Initial Access · [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) | Correlate suspicious requests with process launches under the lab web UIDs. Verify the application is exposed. |
| `web_jwt_unsigned_or_invalid` | Credential Access · [T1606 Forge Web Credentials](https://attack.mitre.org/techniques/T1606/) | Inspect token claims and signature validation results. |
| `web_ssrf_metadata_or_oast_host` | Credential Access · [T1552.005 Cloud Instance Metadata API](https://attack.mitre.org/techniques/T1552/005/) | Applies to metadata probes. OAST hostnames alone do not establish credential access. |
| `web_log_forgery` | Impact · [T1565.001 Stored Data Manipulation](https://attack.mitre.org/techniques/T1565/001/) | Verify whether injected fields changed stored logs. |

Parsing, account naming, account counts, user-agent inventory, HTTP errors, encoded line breaks, embedded timestamps and general login-user execution lack enough context for a specific technique.

</details>
