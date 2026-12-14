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

以 `curl -i http://127.0.0.1:8080/healthz` 檢查服務是否回傳 HTTP 200。Unix 開發伺服器會在佇列資料庫旁建立 `queue.sqlite3.cold` 存放超量密文。重啟需要保留兩者。佇列資料庫與冷儲存目錄都不納入備份。其他平台會保留超量密文在原佇列，等待冷儲存 adapter。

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
