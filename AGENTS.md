# AGENTS.md

給在這個 repo 工作的 agent（Claude Code、Codex 等）。先讀 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) 與 [docs/adr/](docs/adr/)。

## 不可違反的原則（Invariants）

1. 伺服器端程式碼絕不持有、產生或記錄任何解密金鑰；不得出現解密訊息、附件或備份內容的路徑。
2. log、metrics、錯誤訊息不得包含密文內容或明文；只記 ID、大小、時間。
3. 佇列資料庫不做備份、不接 Litestream；中繼資料資料庫備份保留少於 7 天。
4. 密文由所有仍需收件的裝置確認後才刪。裝置停用（90 天未上線）或經使用者核准撤銷時，只清除該裝置的待收紀錄。不得靜默丟棄訊息，超量時回明確錯誤或移到冷儲存。
5. commit／Welcome 不受一般佇列容量上限影響。
6. sequencer 每個群組每個 epoch 只接受一個 commit。
7. 每個外部副作用（issue、PR、部署）都要有冪等鍵 `task_id + 步驟`。
8. 新裝置必須由既有裝置簽署核准，伺服器不得自行加入裝置或替換 KeyPackage。
9. 不可逆動作（正式部署、寄信、付款、刪資料、migration）一律需要人核准。

違反任一條的變更不得合併，即使測試全過。

## 設計原則（ADR-0011）

- **Ports & Adapters**：domain crate 只依賴 `sovra-protocol` 與 `sovra-ports`；IO 與第三方服務一律寫成 adapter，只在 `sovra-server`／`sovra-bridge` 組裝。domain crate 的 Cargo.toml 不得出現 tokio、axum、rusqlite、HTTP client 等 IO 套件。
- **高內聚、低耦合**：一個 crate 只負責一件事；跨 crate 只透過 ports 的 trait 溝通，不直接引用其他 crate 的內部型別。
- **擴充點**：已知會有第二種實作的地方（傳輸、冷儲存、推播、agent、憑證、備份、時間）一律經 port；新功能加 adapter，不改 domain。沒有第二種實作也不需替身的地方不要建 port。
- **BDD**：先在 `features/` 寫 Gherkin 情境（繁體中文），再實作；PR 必須讓對應情境通過。domain 情境用 in-memory adapter 與假時鐘執行。

## 認領 issue 的規則

- 只做標了 `ready` 的 issue；標了 `blocked` 或相依 issue 尚未關閉的不要做。
- 標了 `in-review` 的 issue 已經有 PR 在審查或修正，不要重新開始。
- 標題以 `[FIX]` 開頭的 issue 是修正既有 PR：推到 issue 指定的既有分支，不要開新 PR；完成後在原 PR 留言逐項說明。
- 一次只做一個 issue，一個 issue 對應一個 PR；PR 說明寫 `Closes #N`，並列出跑過的驗證指令與結果。
- 開始做時在 issue 留言「開始處理」，避免重複認領。
- 完成並合併後，把相依於它、且其他相依也都已關閉的 issue 從 `blocked` 改成 `ready`。
- 規格不清或與 ADR 衝突時，不要自行猜測：在 issue 留言提問並停止。

## 開發流程

- 依 engineering-workflow：SPEC → CHALLENGE → BUILD → BREAK → VERIFY → DELIVER；加密、佇列、sequencer、權限相關變更一律走 Strict。
- 用 pstack（poteto-mode）。對抗式審查用 interrogate；架構變更先 architect。
- 決策改變時新增或更新 ADR，不要只改程式。
- 最小完整變更；未執行的測試不得標 PASS。

## 指令

```sh
cargo check --workspace
cargo test --workspace
cargo test -p sovra-bdd --test bdd --locked
cargo fmt --all -- --check
cargo clippy --workspace -- -D warnings
```

`cargo test --workspace` 會執行 Rust 測試與 BDD。只跑 BDD 時，使用 `cargo test -p sovra-bdd --test bdd --locked`。CI 會將 BDD 結果列為獨立步驟。Runner 會列出 sequencer、離線佇列與裝置目錄中以 `@pending` 標記的情境，其餘都會執行。Pending 情境不列入通過數。移除 `@pending` 時，須一併補齊對應步驟定義。

`features/ci.feature` 與 `features/server_startup.feature` 保留為驗收規格。這兩個檔案尚未接入 BDD runner。新增可執行的 feature 時，在 `tests/bdd/tests/bdd/main.rs` 登錄檔名，並補齊步驟定義。

前端在 `web/` 使用 Node.js 24。安裝 Chromium 後，Playwright 會自行編譯前端並啟動預覽伺服器。

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --locked --version 0.2.130
cd web
npm ci
npm run lint
npm run check
npm test
npx playwright install chromium
npm run test:e2e
npm run build
```

本機先執行 `npm run build:wasm`，再用 `npm run dev` 測試加密流程。`features/web_crypto.feature` 與 `features/web_crypto_recovery.feature` 的驗收由 `web/tests/e2e/crypto.spec.ts` 執行。

## 結構

```
crates/
  sovra-protocol   共用型別：ID、Epoch、信封、任務合約
  sovra-ports      擴充點 trait：Transport、ColdStorage、PushProvider、LeaseStore、Clock、AgentAdapter、CredentialProvider、BackupTarget
  sovra-queue      佇列抽象：每群組有序紀錄 + 每裝置游標
  sovra-sequencer  每群組 epoch compare-and-set
  sovra-server     單一伺服器執行檔（gateway + router + 上述模組）
  sovra-bridge     使用者端 bridge／執行器 CLI
features/          BDD 情境（Gherkin，繁體中文）
tests/bdd/         cucumber-rs 測試與測試替身
web/               Svelte 前端、PWA 與 Vitest／Playwright 驗收
```

目前只有介面與型別；實作依 ARCHITECTURE.md 第 13 節分期進行。
