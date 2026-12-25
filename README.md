# artex × Splunk

ARTEX（AI駆動の自律ペンテスト）を、自身のプライベートな検証ラボ（対象 `10.1.1.211` / `*.lab.local`）に対して実行した際の **nginx アクセスログ**と、その **Splunk 取り込み・検知設定**です。

## 内容

| パス | 概要 |
|---|---|
| `nginx_access_log_1798124034.zip` | 生ログ（nginx アクセスログ、2026-12-08〜12-24、143,790行、ZIP圧縮） |
| `splunk/props.conf` | パース設定（sourcetype `nginx:artex:access`。vhost / jwt_user / jwt_alg / req_body 等を抽出） |
| `splunk/indexes.conf` | index `redteam` 定義 |
| `splunk/inputs.conf` | 取り込み設定（oneshot / 監視の例） |
| `splunk/SPL_searches.md` | 検知・調査用 SPL（指紋検知・生ログ突合・アラート・技法別シグネチャ・JWT alg:none・SSRF 等） |

## 取り込み手順（概要）

1. `splunk/indexes.conf` を `$SPLUNK_HOME/etc/system/local/` に置き、index `redteam` を作成（Splunk 再起動）。
2. `splunk/props.conf` を同じく `etc/system/local/` に配置。
3. ZIP を展開し、生ログを取り込む：
   ```
   splunk add oneshot "nginx_access_log_1798124034.txt" -index redteam -sourcetype nginx:artex:access -host target
   ```
   （継続監視する場合は `splunk/inputs.conf` を調整して有効化）
4. `splunk/SPL_searches.md` の SPL を実行。ジョブ完走を待ってから結果を読む。

## サーチ例：ARTEX生成アカウントの指紋検知

ARTEX は検査中に作る／使うアカウント名に、自分の印（`artex` / `redteam`）やゴール番号・生成時刻（UNIX時刻）を埋め込みます。これを命名規則で拾うと、「このトラフィックは ARTEX のものだ」と帰属判定でき、どのアカウントが何件通信したかも集計できます。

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

### なぜこのサーチになっているのか

- `eval acct=mvappend(auth,jwt_user)` … アカウント名は `auth` か `jwt_user` のどちらに出るため、両方を1つの `acct` にまとめる。
- `mvexpand acct` … 1イベントに複数アカウントが入っていても「1アカウント = 1行」に展開して数えられるようにする。
- `search acct!="-" acct!="none" acct!="invalid" acct!="admin"` … 空値（`-`）や既定・ノイズ用のアカウントを除外する。
- `regex acct="(?i)(^artex|^redteam|@lab\.(?:local|test)$)"` … **ARTEX の命名規則に一致する名前だけ**に絞る（`artex` 印・`redteam` 印・ラボドメイン `@lab.local` / `@lab.test`）。通常ユーザーは除外される。
- `eval 命名パターン=case(...)` … 名前を4系統に分類して読みやすくする。`case()` は上から順に評価し、最後の `true()` が「どれにも当てはまらない」受け皿。
  - **A:artex印** … `artex` で始まる（ARTEX が自分の名前を付けたもの。例 `artex173a`）
  - **B:redteam+時刻** … `redteam` で始まる（多くが UNIX時刻を含む。例 `redteam_ac_1798073711`）
  - **C:種別+番号** … 脆弱性の種別名＋ゴール番号で始まる（例 `coupon350`）
  - **D:その他** … 上記以外のラボ合成アカウント
- `stats count values(clientip) by acct` … アカウント別に件数と送信元IPを集計。**全アカウントが単一IPに集中していれば、自動ツール（＝ARTEX）由来**と帰属判定できる。

さらに、ここで検出した `artex173a` などの文字列は、ARTEX 内部のタスク計画データ（`exploration_nodes`）にも同じ形で保存されるため、「どのログ通信がどの指示（Intent）から生まれたか」を後から逆引きすることもできます。

## サーチ例2：自作/ツール User-Agent の棚卸し

攻撃元が使う User-Agent を「偽装ブラウザ / スキャナ / スクリプト / 攻撃」に分類し、各種別の実物UAを一覧化します。数百種のUAを単一IPが使い分けていれば、UAローテーション（自動化）の証拠になります。

```spl
index=redteam | eval ua=useragent
| eval 種別=case(match(ua,"(?i)nuclei"),"スキャナ:nuclei",match(ua,"(?i)sqlmap"),"スキャナ:sqlmap",match(ua,"(?i)gobuster"),"スキャナ:gobuster",match(ua,"(?i)ffuf|Fuzz Faster"),"スキャナ:ffuf",match(ua,"(?i)feroxbuster"),"スキャナ:feroxbuster",match(ua,"(?i)^lab-recon"),"自作:lab-recon",match(ua,"(?i)Python-urllib"),"スクリプト:python-urllib",match(ua,"(?i)^curl/"),"スクリプト:curl",match(ua,"(?i)\(\)\s*\{"),"攻撃:Shellshock-UA",match(ua,"(?i)^Mozilla/"),"偽装:ブラウザ風",ua="-","なし(-)",true(),"その他")
| stats count dc(ua) as UA種類数 values(clientip) as IP values(ua) as UA一覧 by 種別
| eval UA一覧=mvindex(UA一覧,0,9)
| sort - count
```

> **UA一覧の表示制限**：末尾の `| eval UA一覧=mvindex(UA一覧,0,9)` で各種別の表示を先頭10件（辞書順）に抑えています（偽装ブラウザ系は数百種に及ぶため）。真の種類数は `UA種類数` 列で分かります。**全UAを見たい場合はこの `eval` 行を削除**してください。

## 注意

- 内部IPはプライベートアドレス（RFC1918）。
- 生ログ `req_body` には、意図的に脆弱なラボアプリ（DVWA / Juice Shop / VAmPI）の**使い捨てラボアカウントの資格情報**や、スキャナによる既定資格情報プローブ値が平文で含まれます。実運用の秘密情報ではありません。
- クラウド（Bedrock/AWS）の APIキー等は含まれていません。
