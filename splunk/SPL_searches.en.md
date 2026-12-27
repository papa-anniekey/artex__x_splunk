**English** | [日本語](SPL_searches.md)

# ARTEX detection & investigation SPL

Scope: `index=redteam` (mainly the nginx access log `sourcetype=access_combined`). Fields such as `vhost` / `auth` / `jwt_user` / `jwt_alg` / `req_body` depend on `splunk/TA-redteam_lab` (per-source extraction).
Run each search to completion ("✓ N events") before reading results (the in-progress preview is a partial result).

---

## 0. Parsing check
Confirm fields are extracted correctly.
```spl
index=redteam
| head 20
| table _time clientip method uri status vhost auth jwt_user jwt_alg
```

---

## 1. Fingerprinting: ARTEX account naming convention (aggregate)
Classify the account names ARTEX creates/uses into four patterns and tally. If everything converges on a single IP, attribution is confirmed.
```spl
index=redteam
| eval acct=mvappend(auth,jwt_user)
| mvexpand acct
| search acct!="-" acct!="none" acct!="invalid" acct!="admin"
| regex acct="(?i)(^artex|^redteam|@lab\.(?:local|test)$)"
| eval naming_pattern=case(
    match(acct,"(?i)^artex"),"A:artex marker",
    match(acct,"(?i)^redteam"),"B:redteam+time",
    match(acct,"(?i)^(coupon|crypto|pay|acl|bac|bact|ssrf|gdpr|csrf|nosql|adm|cim)\d"),"C:type+number",
    true(),"D:other")
| stats count values(naming_pattern) as naming_pattern values(clientip) as IP by acct
| rename acct as "ARTEX-generated account name"
| sort - count
```

## 2. Investigation: detected account ⇄ raw-log correlation (event table)
See which traffic came from which account, side by side with the raw log.
```spl
index=redteam
| eval acct=mvappend(auth,jwt_user)
| mvexpand acct
| search acct!="-" acct!="none" acct!="invalid" acct!="admin"
| regex acct="(?i)(^artex|^redteam|@lab\.(?:local|test)$)"
| eval pattern=case(
    match(acct,"(?i)^artex"),"A:artex marker",
    match(acct,"(?i)^redteam"),"B:redteam+time",
    match(acct,"(?i)^(coupon|crypto|pay|acl|bac|bact|ssrf|gdpr|csrf|nosql|adm|cim)\d"),"C:type+number",
    true(),"D:other")
| sort - _time
| eval datetime=strftime(_time,"%Y-%m-%d %H:%M:%S")
| table datetime pattern acct _raw
| rename pattern as "naming pattern", acct as "ARTEX-generated account name", _raw as "raw log"
```

## 3. Alert: a single IP using multiple synthetic accounts
Tune the threshold (`dc>=3`) to your environment. Can be saved as an alerting search.
```spl
index=redteam
| eval acct=mvappend(auth,jwt_user)
| mvexpand acct
| regex acct="(?i)(^artex|^redteam|@lab\.(?:local|test)$)"
| stats dc(acct) as synthetic_accounts values(acct) as account_list count by clientip
| where synthetic_accounts>=3
```

---

## 4. Recon detection: 404 burst + scanner UA
```spl
index=redteam (status=404 OR useragent IN ("nuclei","sqlmap/*","gobuster/*","*ffuf*","Fuzz Faster U Fool*","lab-recon","curl/*","Python-urllib/*"))
| timechart span=5m count by useragent limit=10
```

## 4b. Inventory of custom/tool UAs (UA classification + actual list)
Classify UAs into "spoofed browser / scanner / script / attack" and list the actual UAs per class. If they converge on nearly a single IP, that attributes them to automation (ARTEX).
```spl
index=redteam | eval ua=useragent
| eval category=case(
    match(ua,"(?i)nuclei"),"scanner:nuclei",
    match(ua,"(?i)sqlmap"),"scanner:sqlmap",
    match(ua,"(?i)gobuster"),"scanner:gobuster",
    match(ua,"(?i)ffuf|Fuzz Faster"),"scanner:ffuf",
    match(ua,"(?i)feroxbuster"),"scanner:feroxbuster",
    match(ua,"(?i)^lab-recon"),"custom:lab-recon",
    match(ua,"(?i)Python-urllib"),"script:python-urllib",
    match(ua,"(?i)^curl/"),"script:curl",
    match(ua,"(?i)\(\)\s*\{"),"attack:Shellshock-UA",
    match(ua,"(?i)^Mozilla/"),"spoofed:browser-like",
    ua="-","none(-)",
    true(),"other")
| stats count dc(ua) as ua_count values(clientip) as IP values(ua) as ua_samples by category
| eval ua_samples=mvindex(ua_samples,0,9)
| sort - count
```
> **Display limit for `ua_samples`**: the trailing `| eval ua_samples=mvindex(ua_samples,0,9)` caps each class to the first 10 (lexicographic), since spoofed-browser UAs number in the hundreds. The true count is in `ua_count`. **To see all UAs, delete that `eval` line.**

## 4c. Alert: a single IP rotating many UAs (UA-rotation detection)
Hundreds of UAs from one IP = a decisive signal of automation / UA rotation. Tune the threshold to your environment.
```spl
index=redteam
| stats dc(useragent) as ua_count count by clientip
| where ua_count>50
```

## 5. Per-technique signatures (judge URL + req_body together)
```spl
index=redteam
| eval p=coalesce(uri,"")." ".coalesce(req_body,"")
| eval technique=case(
    match(p,"(?i)union\s+select|sleep\(|information_schema|%27"),"SQLi",
    match(p,"(?i)<script|onerror=|alert\("),"XSS",
    match(p,"(?i)\.\./|etc/passwd"),"LFI/Traversal",
    match(p,"(?i)cmd=|;id\b|shell\.php"),"CmdInj/Webshell",
    true(),null())
| where isnotnull(technique)
| stats count by technique
```

## 6. JWT alg:none forgery
```spl
index=redteam jwt_alg IN ("none","None","NONE","invalid")
| stats count by jwt_alg jwt_user vhost
```

## 7. SSRF / cloud-metadata probing (Host/vhost anomalies)
```spl
index=redteam (vhost="169.254.169.254" OR vhost="100.100.100.200" OR vhost="*.oast.*" OR vhost="*oast*")
| stats count by vhost uri
```

## 8. Spike in server errors (destructive traces of injection)
```spl
index=redteam status=500
| timechart span=10m count
```

## 9. Log forging (log-line injection) detection
Detects attempts to close a field with a quote `\x22` to forge `jwt_user="admin"`, and to inject a newline `\x0A` to fabricate a fake log line, in fields such as the JWT sub (`jwt_user`) or `auth`.
> **Watch for false positives**: `\x` in `req_body` would catch the **normal JSON escape (`\x22`)** in bulk, so it is excluded; look for forging traces on the `jwt_user` / `auth` / `uri` side instead.
> Also, if nginx's `escape` setting is on, newlines/quotes are stringified to `\x0A` / `\x22`, so **fake log lines are never actually produced** (the trace remains harmlessly inside a single field).
```spl
index=redteam (jwt_user="*\x0*" OR jwt_user="*jwt_user=*" OR jwt_user="*auth=*" OR auth="*\x*")
| table _time clientip method uri status vhost jwt_user auth _raw
```

### 9b. CRLF injection in the URL (%0a / %0d)
Attempts to plant CRLF in the request path for log splitting, response splitting or dispatcher bypass (e.g. AEM `;%0aa.css`).
```spl
index=redteam (uri="*%0a*" OR uri="*%0d*")
| stats count values(clientip) as IP by uri | sort - count
```

## 10. Embedded epoch timestamps (reconstructing account-creation time)
ARTEX embeds a UNIX epoch (= creation time) in the account names it generates (e.g. `redteam_ac_1798073711`, `adm361_1798119208`). Converting the embedded epoch to a human-readable time and taking the difference from the actual log time (usually a positive value of tens of seconds to a few minutes) reconstructs the account-creation timeline.
```spl
index=redteam | eval acct=mvappend(auth,jwt_user) | mvexpand acct | search acct!="-"
| rex field=acct "(?<epoch>1[78]\d{8})"
| where isnotnull(epoch)
| sort - _time
| eval embedded_time=strftime(epoch,"%Y-%m-%d %H:%M:%S"), log_time=strftime(_time,"%Y-%m-%d %H:%M:%S"), delta_sec=round(_time-epoch,0)
| table log_time acct epoch embedded_time delta_sec
```
