# ADR-0011：以 Ports & Adapters 預留擴充點，以 BDD 定義行為

- 狀態：採用（2026-12-13）

## 背景
作者要求架構設計時盡早在可抽象化的位置抽象化，提供未來新功能的接口，維持高內聚、低耦合，並以 BDD 為目標。已知會有第二種實作的地方：傳輸（WebSocket → WebTransport）、冷儲存（R2／本機）、推播（Web Push → 原生推播）、agent（Claude Code、Codex、Ollama）、憑證（GitHub App → 其他平台）、備份目的地（本機、Google Drive）、時間（測試需要假時鐘）。

## 決定

### 分層與相依方向
```
sovra-protocol   型別（無 IO）
      ↑
sovra-ports      擴充點 trait（無 IO）
      ↑
domain crates    sovra-queue、sovra-sequencer…（純邏輯，只依賴 ports）
      ↑
adapter crates   ws、webtransport、sqlite、r2、webpush、github-app…
      ↑
binaries         sovra-server、sovra-bridge（composition root，唯一組裝 adapter 的地方）
```
- 內層 crate 不得依賴外層；由 Cargo 相依關係強制（domain crate 的 Cargo.toml 不得出現 adapter 或 IO 套件）。
- 每個 crate 只負責一件事（高內聚）；跨 crate 只透過 ports 溝通（低耦合）。

### 什麼時候建立 port
只在「已規劃第二種實作」或「測試需要替身」的地方建立 port（YAGNI）。目前的 ports：`Transport`／`Connection`、`ColdStorage`、`PushProvider`、`LeaseStore`、`Clock`、`AgentAdapter`、`CredentialProvider`、`BackupTarget`。queue 與 sequencer 自己的 trait 留在各自 crate。

### BDD
- 每個使用者可見行為與每條 invariant 先寫成 Gherkin 情境，放在 `features/`，再實作。
- issue 的驗收條件以 Given／When／Then 撰寫；PR 必須讓對應情境通過。
- 步驟定義使用 cucumber-rs；domain 層的情境用 in-memory adapter 與假時鐘跑，不碰網路或磁碟。
- 對應 engineering-workflow：CHALLENGE 階段產出情境，BUILD 前固定。

### 瀏覽器聊天預覽

- 聊天狀態由本機 store 管理，包含訊息傳送狀態、重送、回覆與收回。頻道主列表保留討論串起始訊息及回覆數。
- 瀏覽器 `ChatTransport` 以信封、送達序號、確認與游標續傳描述傳輸。在接入 WebSocket 和 MLS 前，記憶體 adapter 只處理本機產生的不透明測試資料，訊息文字留在該分頁的 store。

## 後果
- 新增傳輸、推播或 agent 時只寫 adapter，不改 domain。
- 多一層間接；以「只在擴充點建 port」控制複雜度。

## 補充（#7，gateway）

- `Connection` 拆成 `Inbound` 與 `Outbound`，讓慢速的寫入不會擋住讀取。認證在連線內以訊框完成，`Transport::accept` 不再帶裝置。
- `sovra-gateway` 是 domain crate，依賴 `sovra-protocol`、`sovra-ports`，以及只含 trait 與型別的 `sovra-queue`、`sovra-sequencer`。裝置狀態與 passkey 工作階段以 gateway 自己的 trait（`Devices`、`Accounts`）表示，因為情境需要替身。簽章驗證依 ADR-0005 直接使用 `ed25519-dalek`。
- 非同步驅動程式在 `sovra-server`，只依賴 `Transport`。WebSocket 是第一個 adapter。
