# Sovra

Sovra 是一個隱私優先的協作通訊平台：成員在討論串裡討論，agent 把確認過的結論做出來。

- **端對端完全加密**：伺服器沒有金鑰，讀不到任何訊息、附件或備份內容。
- **一個帳號、多個角色**：工作與私人身分完全分開，好友、群組、金鑰各自獨立。
- **使用者自帶 agent**：Claude Code、Codex、本機模型都能接；明文只在使用者或群組成員自己的機器上解密。
- **討論串到執行**：結論卡經人確認後變成任務合約，由群組指定的執行器開 issue、PR、跑 CI，不可逆動作一律經人核准。

## 狀態

設計階段。目前 repo 只有設計文件與 Rust workspace 骨架（介面與型別，尚無實作）。

## 文件

- [架構](docs/ARCHITECTURE.md)
- [架構決策紀錄（ADR）](docs/adr/)
- [架構審查（2026-12-13）](docs/review/2026-12-13-interrogate.md)
- [給 agent 的規則](AGENTS.md)

## 技術棧

- 後端：Rust（axum、tokio），SQLite（WAL）
- 群組加密：MLS（RFC 9420，OpenMLS；瀏覽器端編譯成 WASM）
- 前端：Web（PWA），Cloudflare Pages
- 附件暫存：Cloudflare R2

## 啟動開發伺服器

指定監聽位址與兩個獨立的 SQLite 檔案。首次啟動會初始化兩個檔案並啟用 WAL。資料庫的上層目錄必須已存在。

```sh
SOVRA_LISTEN_ADDR=127.0.0.1:8080 \
SOVRA_METADATA_DB=./metadata.sqlite3 \
SOVRA_QUEUE_DB=./queue.sqlite3 \
cargo run -p sovra-server
```

### 建置與執行依賴

passkey 驗證使用 OpenSSL。建置需要 OpenSSL 開發套件與 `pkg-config`（Debian／Ubuntu：`libssl-dev`、`pkg-config`），執行環境需要 `libssl3`。

### passkey 路由

同時設定 `SOVRA_WEBAUTHN_RP_ID` 與 `SOVRA_WEBAUTHN_ORIGIN` 才會啟用。登入使用可被發現的 passkey，不需輸入代號。登入後可在設定頁新增、列出與移除 passkey，每個帳號最多 10 把且至少保留一把。端點見 [裝置目錄與 passkey](docs/device-directory.md)。

升級到中繼資料庫 v9 會保留既有帳號、passkey 與裝置。升級失敗時資料維持原本的版本。升級成功後舊版伺服器無法開啟該資料庫，請先停止伺服器並備份中繼資料庫再升級。備份保留少於 7 天。

註冊、登入與 passkey 管理各有依來源 IP 與全域的速率限制，超過時回 429 與 `Retry-After`。限制與狀態存在單一程序的記憶體中，重啟後歸零。

預設以 TCP 連線位址辨識來源。放在反向代理或 Cloudflare 後面時，所有使用者會算成同一個來源，需設定 `SOVRA_CLIENT_IP_HEADER`（Cloudflare 用 `cf-connecting-ip`）。伺服器會直接相信這個標頭，只有在用戶端無法繞過代理連到伺服器、且代理會覆寫該標頭時才可設定。

以 `curl -i http://127.0.0.1:8080/healthz` 檢查服務是否回傳 HTTP 200。Unix 開發伺服器會在佇列資料庫旁建立 `queue.sqlite3.cold` 存放超量密文。重啟需要保留兩者。佇列資料庫與冷儲存目錄都不納入備份。其他平台會保留超量密文在原佇列，等待冷儲存 adapter。

### gateway

設定 passkey 路由時一併開啟 `GET /gateway`（WebSocket）。連線、挑戰、訊框格式與 client 重連退避規格見 [docs/gateway.md](docs/gateway.md)。

### 使用 R2 冷儲存

安裝支援 TLS 的 curl 8.3 或更新版本，並用服務的祕密管理機制一起提供以下變數。

| 變數 | 設定 |
| --- | --- |
| `SOVRA_R2_ACCOUNT_ID` | Cloudflare 帳戶 ID |
| `SOVRA_R2_BUCKET` | 專用私有 bucket 名稱 |
| `SOVRA_R2_ACCESS_KEY_ID`、`SOVRA_R2_SECRET_ACCESS_KEY` | 有該 bucket 讀寫權限的 R2 憑證 |
| `SOVRA_R2_OBJECT_KEY` | 獨立產生的 32 位元組隨機值，以 64 個十六進位字元表示 |

首次啟用 R2 時指定全新的 `SOVRA_QUEUE_DB`。既有佇列會保留原本的儲存後端。重啟時保留佇列檔及原本的帳戶、bucket 與命名金鑰。R2 存取憑證可以輪替。佇列旁的 `.cold.lock` 是作用中的維護程序鎖，執行期間須保留。

收件完成後，伺服器會把 R2 密文替換成零位元組標記，防止逾時的條件式上傳把密文寫回。標記會保留不透明的物件名稱並占用物件數。bucket 保持私有並停用自動到期，避免刪到待收密文或清除標記。
