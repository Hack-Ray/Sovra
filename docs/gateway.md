# Gateway：收送、確認與斷線續傳

Gateway 把連線綁定到一台已核准的裝置，將寄出的信封交給 sequencer 與佇列，再依各裝置游標遞送群組紀錄。決策見 [ADR-0002](adr/0002-offline-queue-until-delivered.md)、[ADR-0005](adr/0005-device-approval-and-key-verification.md)、[ADR-0008](adr/0008-client-storage-and-backup.md) 與 [ADR-0011](adr/0011-ports-adapters-and-bdd.md)。驗收情境在 `features/gateway.feature`。

## 分層

| 位置 | 內容 |
| --- | --- |
| `sovra-ports::server` | `Frame`、`Transport`／`Connection`（拆成 `Inbound` 與 `Outbound`） |
| `sovra-gateway` | domain：挑戰驗證、收送、確認、續傳、送出緩衝規則、每秒連線上限。不做 IO |
| `sovra-server::gateway` | 驅動程式：接受連線、計時、寫入工作。只依賴 `Transport`，不引用 WebSocket 型別 |
| `sovra-server::gateway::websocket` | 第一個傳輸 adapter，路由 `GET /gateway` |
| `sovra-server::gateway::directory` | 由 SQLite 裝置目錄讀取裝置狀態，由 passkey 工作階段取得帳號 |

所有 domain 呼叫在同一個 `Gateway` 上依序執行。SQLite 存取在 blocking 執行緒進行。伺服器設定 WebAuthn 時才開啟 gateway，因為連線需要 passkey 工作階段。

## 連線與裝置挑戰

1. 伺服器先檢查每秒新連線上限（預設全域每秒 100 條）。超過時送 `refused`（`busy`）並關閉。
2. 伺服器送出 `challenge`，內含 32 位元組的作業系統亂數。
3. 裝置在 30 秒內回 `authenticate`，帶 passkey 工作階段 `session`、裝置 ID `device`，以及以裝置目錄登記的 Ed25519 簽章金鑰對下列位元組的簽章：

   ```
   "sovra/gateway-connect/v1" ‖ nonce（32 位元組）‖ device（16 位元組大端序）
   ```

4. 伺服器以裝置目錄最新的已提交紀錄驗證：裝置仍有效、屬於工作階段的帳號，簽章以 `verify_strict` 通過。成功時回 `ready`，同一裝置較舊的連線以 `refused`（`replaced`）關閉。

挑戰只存在該條連線，驗證時即消耗。重播先前連線的簽章、逾時、簽章錯誤、未知或已撤銷的裝置、其他帳號或失效的工作階段、通過後再回一次 `authenticate`，都回相同的 `refused`（`unauthorized`），不透露裝置是否存在。挑戰、簽章與工作階段不寫入 log 或錯誤訊息。這三種型別的 `Debug` 只輸出 `<redacted>`，信封的 `Debug` 只輸出密文長度。

## 收送與確認

通過挑戰後，每個訊框都先讀取該裝置在中繼資料庫的最新狀態。撤銷或停用的裝置以 `refused`（`unauthorized`）關閉，送出緩衝內尚未寫出的訊框一併丟棄。撤銷到佇列清理之間，佇列仍保留該裝置的游標與待收密文，但不會交付，也無法推進游標。撤銷當下主動中斷既有連線由 #55 處理。在那之前，已撤銷裝置的連線會在下一個訊框或下一次遞送時關閉。

| 訊框（裝置 → 伺服器） | 處理 |
| --- | --- |
| `send` | 一般訊息。寄件者必須是通過挑戰的裝置，否則以 `invalid` 關閉。sequencer 確認寄件者在名單且仍登錄後寫入佇列，回 `accepted`。同一個訊息 ID 重送時回原序號，不再寫入或遞送 |
| `commit` | commit 信封與明文成員標頭 `add`、`remove`。先查佇列的去重紀錄：已接受的重送直接回原序號，不再交給 sequencer。其餘交給 sequencer 做 epoch compare-and-set，衝突回 `conflict`。接受後寫入佇列，再釋放被移除裝置的待收資料，並把新增裝置的游標設在這個 commit 之後 |
| `resume` | 從游標開始遞送該群組，之後也即時遞送。每條連線需對每個群組各送一次 |
| `ack` | 推進自己的游標，並補送下一批。只作用在通過挑戰的裝置，同帳號的其他裝置無法代為確認 |

寄件者不會收到自己的信封，寄件結果以 `accepted` 確認。非群組成員的 `resume` 或 `ack` 回 `not_member`，連線保持開啟。`rejected` 表示信封未保存，原因為 `not_a_member`、`message_id_conflict`、`invalid_commit` 或 `unavailable`。

## 遞送

`deliver` 帶序號 `seq`、信封與 `epoch_bound`。遞送一律從佇列讀取，依序號遞增，不跳號。

- **epoch 上限**：`epoch_bound` 是遞送時 sequencer 已接受的最新 epoch。commit 的接受與寫入佇列和這次讀取在同一序列中進行，因此上限涵蓋佇列內此序號以前的所有紀錄。誠實寄件者的信封不會超過它。
- **依種類分流**：`kind` 為 `handshake` 的遞送交給 `applyCommit`，`application` 交給 `receiveMessage`（`web/src/messages/browser.ts` 的 `receiveDelivery`）。commit 的操作 ID 使用 `commit:v1:` 前綴，worker 只允許 `applyCommit` 使用這個前綴。
- **收件判定**：一般訊息宣稱的 epoch 比本機群組新時，若本機已達 `epoch_bound`，存為不可讀紀錄後確認；未達上限則保留待重試。上限只影響重試或不可讀的判定，不計入操作結果的摘要。

## 流量控制與慢速 client

| 設定 | 預設 | 說明 |
| --- | --- | --- |
| `Limits::batch` | 64 則 | 每次補送的上限，由 `resume`、`ack` 或新訊息觸發 |
| `Limits::batch_bytes` | 1 MiB | 每次補送的密文位元組上限，第一則一定送出 |
| `Limits::max_unacked` | 1,024 則 | 尚未確認的遞送上限，達到後等 `ack` |
| `Settings::outbox_frames` | 256 個訊框 | 每條連線的送出緩衝 |
| `Settings::outbox_bytes` | 4 MiB | 每條連線送出緩衝的約略位元組數 |
| WebSocket 單則訊息 | 1 MiB | JSON 中位元組陣列約放大四倍 |

送出緩衝要能容納一整批補送，因此正常讀取的 client 不會讓緩衝溢出。client 停止讀取時，新訊息仍會即時推入緩衝。超過任一上限時，伺服器丟棄緩衝內容並直接關閉連線，不另送拒絕訊框。游標只在 `ack` 時推進，所以重連後 `resume` 會從游標補齊，不會漏訊息。

## client 重連退避

連線中斷、收到 `busy` 或 `unavailable`、HTTP 503 時，client 以指數退避加完全隨機延遲重連：

```
attempt 從 0 起算
delay = random(0, min(60 秒, 1 秒 × 2^attempt))
```

- 連線維持 60 秒以上才把 `attempt` 歸零。
- `replaced` 表示同一裝置已有較新的連線，不自動重連。
- `unauthorized` 時先檢查 passkey 工作階段與裝置狀態。工作階段失效就重新登入，裝置已撤銷就停止重連。
- `invalid` 代表 client 有錯誤。仍依同一退避重連，並回報錯誤。
- 重連後對每個群組重新送 `resume`，並重送尚未收到 `accepted` 的信封（沿用原訊息 ID）。

## 線上格式（WebSocket）

每個訊框是一則 JSON 文字訊息，`type` 標示種類。ID 為標準連字號 UUID 字串，序號與 epoch 為十進位字串，位元組欄位為數字陣列。二進位訊息或無法解析的 JSON 會關閉連線：通過挑戰前回 `refused`（`unauthorized`），之後回 `refused`（`invalid`）。

```json
{"type":"authenticate","session":"<uuid>","device":"<uuid>","signature":[64 個位元組]}
{"type":"send","envelope":{"id":"<uuid>","group":"<uuid>","sender":"<uuid>","kind":"application","epoch":"3","ciphertext":[...]}}
{"type":"commit","envelope":{...,"kind":"handshake"},"add":["<uuid>"],"remove":[]}
{"type":"resume","group":"<uuid>"}
{"type":"ack","group":"<uuid>","upto":"42"}
{"type":"challenge","nonce":[32 個位元組]}
{"type":"ready"}
{"type":"accepted","id":"<uuid>","seq":"42"}
{"type":"rejected","id":"<uuid>","reason":"not_a_member"}
{"type":"conflict","id":"<uuid>","current":"4"}
{"type":"deliver","seq":"42","epoch_bound":"4","envelope":{...}}
{"type":"not_member","group":"<uuid>"}
{"type":"refused","reason":"unauthorized"}
```

## log

gateway 只記固定訊息：連線超過速率、挑戰被拒、連線通過、伺服器關閉連線。不記裝置、帳號、工作階段、挑戰、簽章或信封內容（AGENTS.md 原則 2）。

## 已知限制

- 伺服器在 commit 已被 sequencer 接受、尚未寫入佇列時當機，會留下沒有 commit 紀錄的 epoch。兩者在不同資料庫檔，無法放進同一筆交易。這種情況下重送會得到 `conflict`，需要改用重新加入流程。
- commit 被接受後，佇列的成員調整若失敗不會回報給寄件者。被移除的裝置可能多保留待收資料，直到之後清理。
- Welcome 的遞送與群組建立還沒有線上訊框。
- 裝置狀態每次都重播該角色的簽章紀錄。角色裝置數多時要改成快取或只查撤銷狀態。
