[English](README.en.md) | **日本語**

# auditd 設定（ラボ target / 10.1.1.211）

ARTEX の攻撃でサーバー上に起動されたプロセスを記録するための Linux Audit 設定です。
生成される `/var/log/audit/audit.log` は Splunk の `index=redteam sourcetype=linux_audit` に取り込まれ、
2回目キャンペーンの生ログ（`redteam_run2_raw_logs.zip` 内 `linux_audit.log`）にも含まれています。

| ファイル | 配置先 | 概要 |
|---|---|---|
| `auditd.conf` | `/etc/audit/auditd.conf` | auditd 本体設定（有効行のみ抜粋）。`log_format = ENRICHED` |
| `rules.d/50-redteam-lab.rules` | `/etc/audit/rules.d/50-redteam-lab.rules` | プロセス起動(execve/execveat)の監査ルール |

## 監査ルールの意図

- **web_exec**：Web アプリ実行ユーザー（DVWA の `www-data`=uid 33、Juice Shop=uid 65532）が
  起動したコマンドを記録。RCE/コマンドインジェクションでコンテナ内に生成されたプロセスを捕捉する。
- **user_exec**：対話ログイン済みユーザー（`auid>=1000`）が実行したコマンドを `sudo` 後も含めて記録。

b64/b32 両アーキテクチャを対象にしている。反映は `sudo augenrules --load`（または `auditctl -R`）。
