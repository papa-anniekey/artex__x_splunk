# artex × Splunk

ARTEX（AI駆動の自律ペンテスト）を、許可を得た社内ラボ（対象 `10.1.1.211` / `*.lab.local`）に対して実行した際の **nginx アクセスログ**と、その **Splunk 取り込み・検知設定**です。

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

## 注意

- 内部IPはプライベートアドレス（RFC1918）。
- 生ログ `req_body` には、意図的に脆弱なラボアプリ（DVWA / Juice Shop / VAmPI）の**使い捨てラボアカウントの資格情報**や、スキャナによる既定資格情報プローブ値が平文で含まれます。実運用の秘密情報ではありません。
- クラウド（Bedrock/AWS）の APIキー等は含まれていません。
