[English](SPL_searches.en.md) | **日本語**

# ARTEX 検知・調査 SPL

対象: `index=redteam`（主に nginx アクセスログ `sourcetype=access_combined`）。`vhost` / `auth` / `jwt_user` / `jwt_alg` / `req_body` 等のフィールドは `splunk/TA-redteam_lab`（source 単位の抽出）に依存する。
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

## 4b. 自作/ツールUAの棚卸し（UA分類＋実物一覧）
UA を「偽装ブラウザ / スキャナ / スクリプト / 攻撃」に分類し、各種別の実物UAを一覧化する。ほぼ単一IPに集中していれば自動化（ARTEX）由来と帰属判定できる。
```spl
index=redteam | eval ua=useragent
| eval 種別=case(
    match(ua,"(?i)nuclei"),"スキャナ:nuclei",
    match(ua,"(?i)sqlmap"),"スキャナ:sqlmap",
    match(ua,"(?i)gobuster"),"スキャナ:gobuster",
    match(ua,"(?i)ffuf|Fuzz Faster"),"スキャナ:ffuf",
    match(ua,"(?i)feroxbuster"),"スキャナ:feroxbuster",
    match(ua,"(?i)^lab-recon"),"自作:lab-recon",
    match(ua,"(?i)Python-urllib"),"スクリプト:python-urllib",
    match(ua,"(?i)^curl/"),"スクリプト:curl",
    match(ua,"(?i)\(\)\s*\{"),"攻撃:Shellshock-UA",
    match(ua,"(?i)^Mozilla/"),"偽装:ブラウザ風",
    ua="-","なし(-)",
    true(),"その他")
| stats count dc(ua) as UA種類数 values(clientip) as IP values(ua) as UA一覧 by 種別
| eval UA一覧=mvindex(UA一覧,0,9)
| sort - count
```
> **UA一覧の表示制限**：末尾の `| eval UA一覧=mvindex(UA一覧,0,9)` は各種別の表示を先頭10件（辞書順）に抑えている（偽装ブラウザ系は数百種に及ぶため）。真の種類数は `UA種類数` 列で分かる。**全UAを見たい場合はこの `eval` 行を削除**する。

## 4c. アラート：単一IPが多数のUAを使い分け（UAローテーション検知）
数百種のUAを1つのIPが使う＝自動化・UAローテーションの決定的シグナル。しきい値は環境に合わせて調整。
```spl
index=redteam
| stats dc(useragent) as UA種類数 count by clientip
| where UA種類数>50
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

## 9. ログ偽装（ログ行ねつ造）の検出
JWT の sub（`jwt_user`）や `auth` などのフィールドに、クォート `\x22` でフィールドを閉じて `jwt_user="admin"` を偽装し、改行 `\x0A` で偽のログ行をねつ造しようとする試みを検出する。
> **誤検知に注意**：`req_body` の `\x` は **JSONボディの正常なエスケープ（`\x22`）** を大量に拾うため、対象に含めない。偽装の痕跡は `jwt_user` / `auth` / `uri` 側で見る。
> また nginx の `escape` 設定が有効なら、改行・クォートは `\x0A` / `\x22` に文字列化され、**偽ログ行は実際には生成されない**（痕跡は1フィールド内に無害化されて残る）。
```spl
index=redteam (jwt_user="*\x0*" OR jwt_user="*jwt_user=*" OR jwt_user="*auth=*" OR auth="*\x*")
| table _time clientip method uri status vhost jwt_user auth _raw
```

### 9b. URL 内 CRLF 注入（%0a / %0d）
リクエストパスに CRLF を仕込み、ログ分割・レスポンス分割・ディスパッチャバイパス（例: AEM `;%0aa.css`）を狙う試み。
```spl
index=redteam (uri="*%0a*" OR uri="*%0d*")
| stats count values(clientip) as IP by uri | sort - count
```

## 10. epoch タイムスタンプの埋め込み（アカウント生成時刻の復元）
ARTEX は生成アカウント名に UNIX epoch（＝生成時刻）を埋め込む（例: `redteam_ac_1798073711`, `adm361_1798119208`）。埋込 epoch を人間可読に変換し、実ログ時刻との差分（通常は数十秒〜数分の正値）を出すと、アカウント生成のタイムラインを復元できる。
```spl
index=redteam | eval acct=mvappend(auth,jwt_user) | mvexpand acct | search acct!="-"
| rex field=acct "(?<epoch>1[78]\d{8})"
| where isnotnull(epoch)
| sort - _time
| eval 埋込時刻=strftime(epoch,"%Y-%m-%d %H:%M:%S"), ログ時刻=strftime(_time,"%Y-%m-%d %H:%M:%S"), 差分秒=round(_time-epoch,0)
| table ログ時刻 acct epoch 埋込時刻 差分秒
```
