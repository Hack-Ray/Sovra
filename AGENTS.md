# AGENTS.md

給在這個 repo 工作的 agent（Claude Code、Codex 等）。先讀 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) 與 [docs/adr/](docs/adr/)。

## 不可違反的原則（Invariants）

1. 伺服器端程式碼絕不持有、產生或記錄任何解密金鑰；不得出現解密訊息、附件或備份內容的路徑。
2. log、metrics、錯誤訊息不得包含密文內容或明文；只記 ID、大小、時間。
3. 佇列資料庫不做備份、不接 Litestream；中繼資料資料庫備份保留少於 7 天。
4. 密文送達所有裝置才刪；只有裝置停用（90 天未上線）才清除其資料。不得靜默丟棄訊息，超量時回明確錯誤或移到冷儲存。
5. commit／Welcome 不受一般佇列容量上限影響。
6. sequencer 每個群組每個 epoch 只接受一個 commit。
7. 每個外部副作用（issue、PR、部署）都要有冪等鍵 `task_id + 步驟`。
8. 新裝置必須由既有裝置簽署核准，伺服器不得自行加入裝置或替換 KeyPackage。
9. 不可逆動作（正式部署、寄信、付款、刪資料、migration）一律需要人核准。

違反任一條的變更不得合併，即使測試全過。

## 開發流程

- 依 engineering-workflow：SPEC → CHALLENGE → BUILD → BREAK → VERIFY → DELIVER；加密、佇列、sequencer、權限相關變更一律走 Strict。
- 用 pstack（poteto-mode）。對抗式審查用 interrogate；架構變更先 architect。
- 決策改變時新增或更新 ADR，不要只改程式。
- 最小完整變更；未執行的測試不得標 PASS。

## 指令

```sh
cargo check --workspace
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace -- -D warnings
```

## 結構

```
crates/
  sovra-protocol   共用型別：ID、Epoch、信封、任務合約
  sovra-queue      佇列抽象：每群組有序紀錄 + 每裝置游標
  sovra-sequencer  每群組 epoch compare-and-set
  sovra-server     單一伺服器執行檔（gateway + router + 上述模組）
  sovra-bridge     使用者端 bridge／執行器 CLI
```

目前只有介面與型別；實作依 ARCHITECTURE.md 第 13 節分期進行。
