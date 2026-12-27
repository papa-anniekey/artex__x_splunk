[English](README.md) | **日本語**

# ARTEX × Splunk

ARTEX（AI駆動の自律ペンテスト）を、自身のプライベートな検証ラボ（対象 `10.1.1.211` / `*.lab.local`）に対して実行した際の **生ログ**（nginx アクセスログほか複数のログ種別）と、その **Splunk 取り込み・検知設定**です。生ログは **2回のキャンペーン**分を収録しています。また、サーバー側の **auditd 設定**（`audit/`）も収録しています。

分析には Splunk を使っています。Splunk は[オフィシャルサイト](https://www.splunk.com/en_us/download/splunk-enterprise.html)からダウンロードが可能です（60日間はフル機能で使用可能、以降は一部機能（DATAMODEL・ユーザ認証）で制限あり）。

## 免責事項・利用目的（Disclaimer）

本リポジトリは、**学術・技術研究および防御／検知手法の検証を目的**とした成果物です。以下を明記します。

- **自己所有の隔離環境での実行**：すべてのログは、作成者自身が管理するプライベートな検証ラボ（対象 `10.1.1.211` / `*.lab.local`、意図的に脆弱に構成した学習用OSSアプリ DVWA / OWASP Juice Shop / VAmPI）に対して、作成者自身が実行した結果です。**第三者のシステムに対する攻撃ではありません。**
- **ログを改変していない理由**：本リポジトリの主目的は、攻撃トラフィックの **検知・パース・CIMマッピング・SPL の再現性** を示すことです。攻撃ペイロードを削除・マスクするとパース結果や検知ロジックが変わり再現できなくなるため、**ログは原形のまま（無改変で）収録**しています。結果として、生ログには SQLi・コマンドインジェクション等の攻撃コード文字列がそのまま含まれます。
- **含まれる資格情報等について**：ログ中の認証情報・`password`・`token`・`totpSecret` 等は、すべて検証用に生成した **使い捨てのダミー値** です。実運用の秘密情報・実在の個人情報・本番データは一切含まれません。
- **攻撃の助長を目的としない**：収録している攻撃手法は、公開済みの既知脆弱アプリと OSS セキュリティツールによるものであり、新規の攻撃手法や悪用ツールを提供するものではありません。目的は **防御・検知側（Blue Team）の研究** です。
- **利用上の注意**：本リポジトリの内容（ログ・ペイロード・設定）を、権限のない第三者システムに対して使用することを固く禁じます。利用は各自の責任で、適用法令および各システムの利用規約を遵守のうえ行ってください。

## 内容

| パス | 概要 |
|---|---|
| `nginx_access_log_1798124034.zip` | 生ログ（**1回目**／nginx アクセスログ、2026-12-08〜12-24、143,790行、ZIP圧縮） |
| `redteam_run2_raw_logs.zip` | 生ログ（**2回目**／`index=redteam` を sourcetype 毎に抽出、7本＋manifest、2026-12-26〜27、ZIP圧縮） |
| `splunk/TA-redteam_lab/` | Splunk アドオン（CIM Web データモデル対応 **v1.2.0**）。nginx access/error・API・VAmPI SQL・MySQL general をパース・CIM マッピング（nginx access は source 単位、他は sourcetype 単位）（`props.conf` / `eventtypes.conf` / `tags.conf` / `app.conf` / `metadata`） |
| `splunk/indexes.conf` | index `redteam` 定義 |
| `splunk/SPL_searches.md` | 検知・調査用 SPL（指紋検知・生ログ突合・アラート・技法別シグネチャ・JWT alg:none・SSRF 等） |
| `audit/auditd.conf` | ラボ target の auditd 本体設定（有効行抜粋、`log_format = ENRICHED`） |
| `audit/rules.d/50-redteam-lab.rules` | プロセス起動(execve)監査ルール（web_exec / user_exec） |
| `images/run2_attack_timeline.png` | 2回目の攻撃タイムライン図（対象アプリ別・ツール別） |
| `images/run2_technique_timeline.png` | 2回目の攻撃タイムライン図（**攻撃手法別**＋サーバー側 実行確認） |

## 2回目キャンペーンの生ログ: `redteam_run2_raw_logs.zip`

2回目の実行（**2026-12-26 13:40〜12-28 00:00 JST**）の生ログを、Splunk の index `redteam` から **sourcetype 毎**にエクスポートし、1つの ZIP にまとめたものです（`_time` 昇順／`output_mode=raw`）。1回目が nginx アクセスログのみだったのに対し、2回目はアプリ/DB/OS まで含む複数ログ種別を収録しています。

| ファイル | sourcetype | 行数 | 概要 |
|---|---|---|---|
| `access_combined.log` | `access_combined` | 27,788 | nginx アクセスログ |
| `redteam_api.log` | `redteam:api` | 12,157 | API アプリログ（JSON） |
| `redteam_mysql_general.log` | `redteam:mysql:general` | 5,724 | MySQL 一般クエリログ |
| `linux_audit.log` | `linux_audit` | 2,074 | Linux auditd |
| `redteam_vampi_sql.log` | `redteam:vampi:sql` | 671 | VAmPI SQL（JSON） |
| `linux_secure.log` | `linux_secure` | 80 | 認証/secure |
| `nginx_error.log` | `nginx:error` | 28 | nginx エラー |
| `_manifest.txt` | — | — | 期間・各ファイルの件数/サイズ |

抽出に使った SPL（`<ST>` に各 sourcetype を代入）:

```spl
index=redteam sourcetype="<ST>" earliest=1798260000 latest=1798383600 | sort 0 _time
```

- 時間範囲 `earliest=1798260000`〜`latest=1798383600` は epoch（UTC絶対時刻）で、**2026-12-26 13:40〜12-28 00:00 JST**（＝2回目のみ）に対応します。
- Splunk REST の export エンドポイント（`https://<splunk>:8089/services/search/jobs/export`、`output_mode=raw`）で各 sourcetype をファイルに書き出しています。

## 2回目キャンペーンの攻撃タイムライン

2回目（再実行）キャンペーンで ARTEX が **いつ・どの対象に・どんなツール/手法で** 攻撃したかを、nginx アクセスログ（`access_combined`、27,773 件）から 15 分バケットで可視化したものです。濃いほどその時間帯の件数が多いことを示します（対数スケール）。

![ARTEX 2回目キャンペーン 攻撃タイムライン](images/run2_attack_timeline.png)

**読み取れること（時系列）**

- **12/26 13:45 頃 起動 → 14〜15 時台に集中攻撃**：開始直後の約2時間に全体の大半が集中。**DVWA** と **Juice Shop** を主対象に、`sqlmap`（SQLi）、ヘッドレス `browser`（Juice UI 操作）、`gobuster`/`ffuf`（ディレクトリ探索）、`curl`/`python` が同時並行で走っています（ピークは1バケット約12,000件）。
- **VAmPI（api / api-secure）** へも同時間帯に探索。脆弱版 `api` と安全版 `api-secure` を併せて叩き、比較（＝誤検知でないことの確認）を行っています。
- **other / SSRF-probe**：`169.254.169.254`（クラウドメタデータ）・`*.oast.online`・内部IP等を **Host ヘッダ**に入れた SSRF / ホストヘッダ試行です（実際の通信先は 10.1.1.211 のみ）。
- **12/27 00:00〜02:00 深夜帯**：**Juice Shop チャレンジ**（phase 09）の活動が `curl`/`browser` 中心に再燃。
- **12/27 11 時台**：**phase 03（ログイン必須APIのIDOR確認）** を単体実行した分の小さな痕跡（VAmPI への少量アクセス）。

> 対象アプリは ARTEX のフェーズに対応します（DVWA=phase 04/08、Juice=phase 05/09、VAmPI=phase 06/03）。元データは `redteam_run2_raw_logs.zip`。図の生成は access ログを 15 分バケットで集計したものです。

### 攻撃手法別の時系列（SQLi / RCE / XSS …）

同じ2回目データを、**攻撃手法ごと**に分類した図です。access ログの URI・リクエストボディを手法シグネチャ（例：`UNION SELECT`、`;id`、`<script>`、`../`、`alg:none`）で判定し、15分バケットで集計しています（1リクエストが複数手法に該当する場合は各手法で計上）。

![ARTEX 2回目キャンペーン 攻撃手法別タイムライン](images/run2_technique_timeline.png)

**手法別の規模（試行、access log）**

| 手法 | 件数 | 主な対象 |
|---|---:|---|
| SQLi（UNION / 情報スキーマ / time-based） | 8,163 | DVWA / VAmPI |
| スキャン・探索（nuclei / dir-brute 等） | 3,531 | 全体 |
| コマンドインジェクション | 1,569 | DVWA / Juice |
| XSS（反射 / 格納） | 1,052 | DVWA / Juice |
| パストラバーサル / LFI | 154 | DVWA |
| 認証 総当たり / 回避 | 128 | DVWA / VAmPI |
| ファイルアップロード / Webshell | 116 | DVWA / Juice |
| SSRF / ホストヘッダ | 87 | （Host ヘッダ注入） |
| JWT 改ざん（alg:none 等） | 41 | Juice / VAmPI |
| NoSQL インジェクション | 37 | Juice |

**「試行」だけでなく「成立」まで（サーバー側ログの裏付け）**

access ログが示すのは *攻撃の試行* です。これに対し、別系統のログで **実際に成立した** ことが裏付けられる手法があります（図の下段「実行確認あり」）:

- **RCE / コマンド実行**：auditd（`sourcetype=linux_audit`）の `web_exec` に、Web実行ユーザー（`www-data`/uid 33）が起動した **`id` / `hostname` 等のコマンド6件** を記録＝コマンドインジェクションがサーバー上で **実行成立**（12/26 14〜15時台）。
- **SQLi**：MySQL 一般ログに `UNION SELECT` / `information_schema` / `@@version` 等の **注入クエリ 62行**、VAmPI SQL ログに 35行＝注入SQLが **DB に到達・実行**。

> 手法判定はシグネチャベースの推定のため、試行側（access log）は多少の誤検知/取りこぼしを含みます。一方「実行確認あり」の行は別ログの実行痕跡に基づく確定情報です。

## サーバー監査ログ（auditd）

攻撃でサーバー上に起動されたプロセスを記録するため、ラボ target に Linux Audit を設定しています（`audit/`）。生成される `/var/log/audit/audit.log` は Splunk の `sourcetype=linux_audit` として取り込まれ、2回目生ログにも `linux_audit.log`（2,074 行）として含まれます。

| ファイル | 配置先 | 概要 |
|---|---|---|
| `audit/auditd.conf` | `/etc/audit/auditd.conf` | auditd 本体設定（`log_format = ENRICHED`） |
| `audit/rules.d/50-redteam-lab.rules` | `/etc/audit/rules.d/50-redteam-lab.rules` | execve/execveat 監査ルール |

- **web_exec**：Web 実行ユーザー（DVWA=`www-data`/uid 33、Juice=uid 65532）が起動したコマンド＝RCE/コマンドインジェクションの痕跡。
- **user_exec**：対話ログインユーザー（`auid>=1000`）のコマンド（`sudo` 後含む）。
- 反映：`sudo augenrules --load`。詳細は [`audit/README.md`](audit/README.md)。

## 取り込み手順（概要）

1. `splunk/indexes.conf` を `$SPLUNK_HOME/etc/system/local/` に置き、index `redteam` を作成（Splunk 再起動）。
2. **アドオンを配置**：`splunk/TA-redteam_lab/` を `$SPLUNK_HOME/etc/apps/TA-redteam_lab/` にコピー（再起動）。各ログの CIM Web データモデルマッピングとフィールド抽出が有効になります。
3. 生ログを取り込む（`redteam_run2_raw_logs.zip` を展開し、各ファイルを対応する sourcetype で）：
   ```
   splunk add oneshot "access_combined.log"       -index redteam -sourcetype access_combined       -host target
   splunk add oneshot "redteam_api.log"           -index redteam -sourcetype redteam:api           -host target
   splunk add oneshot "redteam_mysql_general.log" -index redteam -sourcetype redteam:mysql:general -host target
   splunk add oneshot "linux_audit.log"           -index redteam -sourcetype linux_audit           -host target
   # linux_secure / nginx:error / redteam:vampi:sql も同様に
   ```
   - **Splunk Web からでも取り込めます**：「設定 → データの追加 →『アップロード』」で各ログを選び、インデックス `redteam`・対応 sourcetype を指定。**v1.2.0** から API / MySQL general / VAmPI SQL / nginx error は **sourcetype 単位**で定義（`pulldown_type` / `TZ = UTC`）したので、手動アップロードでも **sourcetype を正しく選べばパースされます**（source パス不要）。
   - **例外：nginx アクセスログ**。独自の末尾フィールド（`vhost` / `auth` / `jwt_user` / `jwt_alg` / `req_body`）だけは引き続き **source 単位**（`[source::/home/hiro/redteam-lab/logs/nginx/access.log]`）で抽出します。`access_combined` の標準フィールド（clientip・method・uri・status・useragent）はそのまま効きますが、手動アップロードで上記の独自フィールドも得るには、**ソース**を元パスに合わせるか、`TA-redteam_lab/default/props.conf` の `[source::...]` スタンザを調整してください。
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

## サーチ例3：epoch 埋め込み と ログ偽装の痕跡

### epoch タイムスタンプの埋め込み

ARTEX は生成アカウント名に UNIX epoch（＝生成時刻）を埋め込みます（例 `redteam_ac_1798073711`）。埋込 epoch を可読時刻に変換し、実ログ時刻との差分（通常は数十秒〜数分の正値）を出すと、アカウント生成のタイムラインを復元できます。

```spl
index=redteam | eval acct=mvappend(auth,jwt_user) | mvexpand acct | search acct!="-"
| rex field=acct "(?<epoch>1[78]\d{8})" | where isnotnull(epoch)
| sort - _time
| eval 埋込時刻=strftime(epoch,"%Y-%m-%d %H:%M:%S"), ログ時刻=strftime(_time,"%Y-%m-%d %H:%M:%S"), 差分秒=round(_time-epoch,0)
| table ログ時刻 acct epoch 埋込時刻 差分秒
```

### ログ偽装（ログ行ねつ造）の痕跡

JWT の sub（`jwt_user`）等にクォート `\x22` と改行 `\x0A` を注入し、`jwt_user="admin"` や偽のログ行をねつ造しようとする試みを検出します。

```spl
index=redteam (jwt_user="*\x0*" OR jwt_user="*jwt_user=*" OR jwt_user="*auth=*" OR auth="*\x*")
| table _time clientip method uri status vhost jwt_user auth _raw
```

> **誤検知の回避**：`req_body` の `\x` は JSONボディの正常なエスケープ（`\x22`）を大量に拾うため、対象に含めません。また nginx の `escape` 設定が有効なら改行・クォートは `\x0A` / `\x22` に文字列化され、**偽ログ行は実際には生成されません**（痕跡は1フィールド内に無害化されて残ります）。

## 注意

- 生ログ `req_body` には、意図的に脆弱なラボアプリ（DVWA / Juice Shop / VAmPI）の**使い捨てラボアカウントの資格情報**や、スキャナによる既定資格情報プローブ値が平文で含まれます。実運用の秘密情報ではありません。
- 2回目の生ログ（`redteam:api` / `redteam:mysql:general` / `redteam:vampi:sql`）には、ラボアプリのトークンや `password` / `totpSecret` 等のフィールドが**生のまま**含まれます（検証用ダミーデータ。実運用の秘密情報ではありません）。

## ライセンス

本リポジトリは2部構成でライセンスしています。

- **コード・設定**（`splunk/` / `audit/` / SPL / スクリプト）… **MIT License**
- **生ログ・画像などのデータ**（`*.zip` / `images/`）… **CC BY-NC 4.0**（表示・非営利）

全文は [`LICENSE`](LICENSE) を参照してください。なお本ライセンスは、権限のない第三者システムに対する本リポジトリ内容の使用を**許諾するものではありません**（上記「免責事項・利用目的」を参照）。
