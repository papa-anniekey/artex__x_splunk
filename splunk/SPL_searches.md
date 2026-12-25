# ARTEX 検知・調査 SPL

対象: `index=redteam` / `sourcetype=nginx:artex:access`（`props.conf` で抽出したフィールドを使用）。
実行は「ジョブ完走（✓ N件のイベント）」を待ってから結果を読むこと（実行中のプレビューは部分結果）。

---

## 0. パース確認
フィールドが正しく抽出されているかの確認。
```spl
index=redteam
| head 20
| table _time clientip method uri status vhost auth jwt_user jwt_alg
```

---

## 1. 指紋検知：ARTEX生成アカウントの命名規則（集計）
ARTEX が作る/使うアカウント名を4パターンに分類して集計。全件が単一IPに集中していれば帰属確定。
```spl
index=redteam
| eval acct=mvappend(auth,jwt_user)
| mvexpand acct
| search acct!="-" acct!="none" acct!="invalid" acct!="admin"
| regex acct="(?i)(^artex|^redteam|@lab\.(?:local|test)$)"
| eval 命名パターン=case(
    match(acct,"(?i)^artex"),"A:artex印",
    match(acct,"(?i)^redteam"),"B:redteam+時刻",
    match(acct,"(?i)^(coupon|crypto|pay|acl|bac|bact|ssrf|gdpr|csrf|nosql|adm|cim)\d"),"C:種別+番号",
    true(),"D:その他")
| stats count values(命名パターン) as 命名パターン values(clientip) as IP by acct
| rename acct as "ARTEXが生成したアカウント名"
| sort - count
```

## 2. 調査：検知アカウント ⇄ 生ログ 突合（イベント表）
どの通信がどのアカウント由来かを生ログと並べて確認。
```spl
index=redteam
| eval acct=mvappend(auth,jwt_user)
| mvexpand acct
| search acct!="-" acct!="none" acct!="invalid" acct!="admin"
| regex acct="(?i)(^artex|^redteam|@lab\.(?:local|test)$)"
| eval pattern=case(
    match(acct,"(?i)^artex"),"A:artex印",
    match(acct,"(?i)^redteam"),"B:redteam+時刻",
    match(acct,"(?i)^(coupon|crypto|pay|acl|bac|bact|ssrf|gdpr|csrf|nosql|adm|cim)\d"),"C:種別+番号",
    true(),"D:その他")
| sort - _time
| eval 日時=strftime(_time,"%Y-%m-%d %H:%M:%S")
| table 日時 pattern acct _raw
| rename pattern as "命名パターン", acct as "ARTEXが生成したアカウント名", _raw as "生ログ"
```

## 3. アラート：単一IPが複数の合成アカウントを使用
しきい値（dc>=3）は環境に合わせて調整。保存済みサーチ化してアラートに使える。
```spl
index=redteam
| eval acct=mvappend(auth,jwt_user)
| mvexpand acct
| regex acct="(?i)(^artex|^redteam|@lab\.(?:local|test)$)"
| stats dc(acct) as 合成アカウント数 values(acct) as アカウント一覧 count by clientip
| where 合成アカウント数>=3
```

---

## 4. 偵察検知：404バースト＋スキャナUA
```spl
index=redteam (status=404 OR useragent IN ("nuclei","sqlmap/*","gobuster/*","*ffuf*","Fuzz Faster U Fool*","lab-recon","curl/*","Python-urllib/*"))
| timechart span=5m count by useragent limit=10
```

## 5. 技法別シグネチャ（URL + req_body を一括判定）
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

## 6. JWT alg:none 偽造
```spl
index=redteam jwt_alg IN ("none","None","NONE","invalid")
| stats count by jwt_alg jwt_user vhost
```

## 7. SSRF / クラウドメタデータ探索（Host/vhost 異常）
```spl
index=redteam (vhost="169.254.169.254" OR vhost="100.100.100.200" OR vhost="*.oast.*" OR vhost="*oast*")
| stats count by vhost uri
```

## 8. サーバーエラー急増（注入の破壊痕跡）
```spl
index=redteam status=500
| timechart span=10m count
```

## 9. ログ偽装の試行（jwt_user 値に `jwt_user=` が埋め込まれている）
CRLF/クォート注入で偽ログ行を捏造し jwt_user=admin に偽装する試みの検出。
```spl
index=redteam jwt_user="*jwt_user=*"
| table _time clientip jwt_user _raw
```
