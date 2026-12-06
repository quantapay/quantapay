# Oracle Cloud (OCI Always Free) デプロイ手順書

`pqpayd` は外部依存ゼロの静的バイナリのため、**OCI Always Free の Ampere A1 (ARM64 / 最大 4 OCPU・24 GB RAM 永年無料)** で最小リソース・追加課金なし（\$0）で常時稼働できます。

---

## ステップ 1: OCI Always Free VM の作成

1. OCI コンソール → **コンピュート → インスタンス → インスタンスの作成**
2. **イメージ**: `Canonical Ubuntu 24.04`（または `22.04`）
3. **シェイプ**: `Ampere` → **`VM.Standard.A1.Flex`**（Always Free 対象）
   - 単体ノード・3ノード構成なら **2 OCPU / 12 GB RAM**（余裕を持って 4 OCPU / 24 GB まで無料）
   - ※ Ampere の在庫が空きのないリージョンでは AMD `VM.Standard.E2.1.Micro`（1 OCPU / 1 GB RAM）でも `pqpayd-linux-amd64` がそのまま動作します。
4. **SSH キー**: ご自身の公開鍵を登録して作成。

---

## ステップ 2: OCI VCN ファイアウォール（セキュリティ・リスト）解放

1. 作成したインスタンス詳細 → **サブネット** → **デフォルト・セキュリティ・リスト** → **イングレス・ルールの追加**
2. 以下の 2 つのルールを追加：
   - **P2P 通信 (PQ TLS 1.3)**: ソース `0.0.0.0/0`、プロトコル `TCP`、宛先ポート `9000`
   - **Web エクスプローラー / JSON-RPC**: ソース `0.0.0.0/0`（または自宅 IP `/32` 推奨）、プロトコル `TCP`、宛先ポート `8080`

> **重要（OCI 特有のハマりどころ）**: OCI の Ubuntu イメージは OS 内部の `iptables` にデフォルトの `REJECT` ルールが入っています。下記の `setup-oci.sh` が自動で `iptables` の穴あけ＋永続化まで行います。

---

## ステップ 3: 静的バイナリのビルド & 転送（ローカル側）

```bash
cd ~/Projects/pqpay
make build-oci
# 生成されるバイナリ:
#   dist/pqpayd-linux-arm64  (OCI Ampere A1 用)
#   dist/pqpayd-linux-amd64  (OCI AMD Micro / AWS / GCP 用)
```

OCI インスタンスへ転送：
```bash
export OCI_IP=<OCIのパブリックIP>
scp dist/pqpayd-linux-arm64 ubuntu@${OCI_IP}:/tmp/pqpayd
scp deploy/oci/setup-oci.sh deploy/oci/pqpayd.service ubuntu@${OCI_IP}:/tmp/
```

---

## ステップ 4: OCI 上で 1 コマンドセットアップ（systemd 常駐）

```bash
ssh ubuntu@${OCI_IP}
chmod +x /tmp/pqpayd /tmp/setup-oci.sh
sudo bash /tmp/setup-oci.sh /tmp/pqpayd
```

これだけで以下が自動完了します：
- 非 root ユーザー `pqpay` 作成・`/var/lib/pqpay` 永続化ディレクトリ作成（`0700`）
- ランダムな管理用 `PQPAY_API_TOKEN` を `/etc/pqpay/pqpayd.env` に生成
- `iptables` で TCP `9000` / `8080` を解放
- `systemd` サービス登録＆自動起動（VM 再起動時も自動復旧）

ログとウォレットアドレスの確認：
```bash
sudo journalctl -u pqpayd -f
```

ブラウザで **`http://<OCI_IP>:8080`** を開くと、**内蔵 Web エクスプローラー & ZK ウォレット** が表示されます。送金・ガバナンス提案を行う際は、画面右上の `API Token` 欄に `sudo grep PQPAY_API_TOKEN /etc/pqpay/pqpayd.env` で確認したトークンを入力してください。

---

## ステップ 5: Zcash 方式 20% Epoch-0 Founder ストリーム先の設定

1. ローカルまたは OCI 上で、ご自身のコールドウォレット用アドレスを発行：
   ```bash
   curl -s -X POST -H "Authorization: Bearer <TOKEN>" http://<OCI_IP>:8080/api/wallet/new
   ```
   （※表示される `seed_hex` を安全なオフライン環境に保管してください）
2. `/etc/pqpay/pqpayd.env` の `PQPAY_FOUNDER_ADDR=` に取得した `pqzk1...` アドレスを記入して再起動：
   ```bash
   sudo systemctl restart pqpayd
   ```

---

## 複数 VM でマルチノード分散テストネットを組む場合

- **Node 1 (Validator)**: `/etc/pqpay/pqpayd.env` はデフォルトのまま（`PQPAY_EXTRA_FLAGS=--validator`）
- **Node 2 / Node 3 (Follower または別リージョン)**: `/etc/pqpay/pqpayd.env` を編集：
  ```bash
  PQPAY_PEERS=<NODE1_IP>:9000
  PQPAY_EXTRA_FLAGS=
  ```
  `sudo systemctl restart pqpayd` すると、自動的に **PQ TLS 1.3 (`X25519MLKEM768`)** でハンドシェイクし、過去のブロックを同期してリアルタイム追従します。

---

## Docker Compose で 1 台の OCI Ampere VM に 3 ノード立てる場合

```bash
# OCI VM 上で Docker 導入後、リポジトリをコピーして実行:
PQPAY_API_TOKEN="your-strong-secret" docker compose -f deploy/oci/docker-compose.yml up -d --build
# Node1 UI: http://<OCI_IP>:8080  /  Node2 UI: :8081  /  Node3 UI: :8082
```

## HTTPS 化（任意・Caddy 推奨）

ドメインをお持ちの場合、OCI VM に Caddy を入れて TCP `80`/`443` を解放すれば自動 Let's Encrypt HTTPS 化できます：
```caddyfile
testnet.yourdomain.com {
    reverse_proxy 127.0.0.1:8080
}
```
