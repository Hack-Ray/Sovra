# Gateway：收送、確認與斷線續傳

Gateway 把連線綁定到一台已核准的裝置，將寄出的信封交給 sequencer 與佇列，再依各裝置游標遞送群組紀錄。決策見 [ADR-0002](adr/0002-offline-queue-until-delivered.md)、[ADR-0005](adr/0005-device-approval-and-key-verification.md)、[ADR-0008](adr/0008-client-storage-and-backup.md) 與 [ADR-0011](adr/0011-ports-adapters-and-bdd.md)。驗收情境在 `features/gateway.feature`，停用與通知的情境在 `features/device_deactivation.feature`。

## 分層

| 位置 | 內容 |
| --- | --- |
| `sovra-ports::server` | `Frame`、`Transport`／`Connection`（拆成 `Inbound` 與 `Outbound`） |
| `sovra-gateway` | domain：挑戰驗證、收送、確認、續傳、送出緩衝規則、每秒連線上限。不做 IO |
| `sovra-server::gateway` | 驅動程式：接受連線、計時、寫入工作。只依賴 `Transport`，不引用 WebSocket 型別 |
| `sovra-server::gateway::websocket` | 第一個傳輸 adapter，路由 `GET /gateway` |
| `sovra-server::gateway::directory` | 由 SQLite 中繼資料庫讀取裝置狀態、記錄最後上線時間、讀取待送通知，由 passkey 工作階段取得帳號 |

所有 domain 呼叫在同一個 `Gateway` 上依序執行。SQLite 存取在 blocking 執行緒進行。伺服器設定 WebAuthn 時才開啟 gateway，因為連線需要 passkey 工作階段。

## 連線與裝置挑戰

1. 伺服器先檢查每秒新連線上限（預設全域每秒 100 條）。超過時送 `refused`（`busy`）並關閉。
2. 伺服器送出 `challenge`，內含 32 位元組的作業系統亂數。
3. 裝置在 30 秒內回 `authenticate`，帶 passkey 工作階段 `session`、裝置 ID `device`，以及以裝置目錄登記的 Ed25519 簽章金鑰對下列位元組的簽章：

   ```
   "sovra/gateway-connect/v1" ‖ nonce（32 位元組）‖ device（16 位元組大端序）
   ```

4. 伺服器以裝置目錄最新的已提交紀錄驗證：裝置仍有效、屬於工作階段的帳號，簽章以 `verify_strict` 通過。成功時回 `ready`，同一裝置較舊的連線以 `refused`（`replaced`）關閉。

挑戰只存在該條連線，驗證時即消耗。重播先前連線的簽章、逾時、簽章錯誤、未知或已撤銷的裝置、其他帳號或失效的工作階段、通過後再回一次 `authenticate`，都回相同的 `refused`（`unauthorized`），不透露裝置是否存在。已停用的裝置通過工作階段與簽章驗證後，才會收到 `refused`（`deactivated`）。挑戰、簽章與工作階段不寫入 log 或錯誤訊息。這三種型別的 `Debug` 只輸出 `<redacted>`，信封的 `Debug` 只輸出密文長度。

## 收送與確認

通過挑戰後，每個訊框都先讀取該裝置在中繼資料庫的最新狀態。撤銷的裝置以 `refused`（`unauthorized`）關閉，停用的裝置以 `refused`（`deactivated`）關閉，送出緩衝內尚未寫出的訊框一併丟棄。撤銷到佇列清理之間，佇列仍保留該裝置的游標與待收密文，但不會交付，也無法推進游標。撤銷當下主動中斷既有連線由 #55 處理。在那之前，已撤銷裝置的連線會在下一個訊框或下一次遞送時關閉。

| 訊框（裝置 → 伺服器） | 處理 |
| --- | --- |
| `send` | 一般訊息。寄件者必須是通過挑戰的裝置，否則以 `invalid` 關閉。sequencer 確認寄件者在名單且仍登錄後寫入佇列，回 `accepted`。同一個訊息 ID 重送時回原序號，不再寫入或遞送 |
| `commit` | commit 信封與明文成員標頭 `add`、`remove`。先查佇列的去重紀錄：已接受的重送直接回原序號，不再交給 sequencer。其餘交給 sequencer 做 epoch compare-and-set，衝突回 `conflict`。接受後以 `Queue::append_commit` 在佇列資料庫的同一筆交易寫入 commit 並調整成員：被移除的裝置釋放該群組的待收資料，新增的裝置游標設在這個 commit 之後（已停用的裝置略過）。寫入失敗時回 `rejected`（`unavailable`），不回 `accepted`；同一則 commit 重送時直接重試寫入，不再交給 sequencer |
| `resume` | 從游標開始遞送該群組，之後也即時遞送。每條連線需對每個群組各送一次 |
| `ack_notice` | 原樣帶回收到的通知，表示已處理。提醒與清除通知確認後不再送出 |
| `ack` | 推進自己的游標，並補送下一批。只作用在通過挑戰的裝置，同帳號的其他裝置無法代為確認 |

寄件者不會收到自己的信封，寄件結果以 `accepted` 確認。非群組成員的 `resume` 或 `ack` 回 `not_member`，連線保持開啟。`rejected` 表示信封未保存，原因為 `not_a_member`、`message_id_conflict`、`invalid_commit` 或 `unavailable`。

## 通知

伺服器在 `ready` 之後立即送出待處理的通知，最多 `Limits::max_notices` 則，順序為 `backlog_cleared`、`inactive_device`、`removal_needed`。這一批早於任何遞送。超過上限的通知等 client 確認後才補送，遞送不會等待，所以待處理的 `backlog_cleared` 超過上限時，其中一部分可能晚於該群組的訊息。client 收到無法解密的訊息時，不能因為還沒收到通知就認定沒有清除。連線期間每小時的檢查後補送新的通知。通知保存在中繼資料庫，離線的裝置在下次連線時收到。

| `kind` | 收件者 | 內容 | 何時結束 |
| --- | --- | --- | --- |
| `inactive_device` | 同角色其他有效裝置 | `device` 已離線 `day` 天（60、80 或 89），最早在 `deactivate_at`（Unix 秒）停用 | 收件裝置確認，或該裝置回來 |
| `removal_needed` | 群組其他成員 | `device` 已停用，成員須提交移除它的 commit | 移除的 commit 被接受。`ack_notice` 只讓這條連線不再占用通知上限，重新連線時仍會收到 |
| `backlog_cleared` | 離線滿 90 天後回來的最後一台有效裝置 | 群組 `group` 到序號 `upto` 為止的待收紀錄已清除。`rejoin` 為 true 時其中有 commit，須重新加入該群組 | 收件裝置確認 |

- client 要先保存通知或完成處理再送 `ack_notice`。通知至少送達一次，client 以內容去重。
- `backlog_cleared` 之後的訊息照常遞送，`rejoin` 為 true 時要等重新加入後才能解密。佇列清理尚未完成時，client 仍可能收到 `upto` 以前的訊息，可以照常處理。清理完成前的確認不會讓通知消失，下次連線會再送。
- 每條連線最多有 `Limits::max_notices` 則未確認的通知，確認後補送其餘通知。
- 多個成員會同時收到 `removal_needed`。client 應隨機延遲後再提交，收到 `conflict` 時先同步，再判斷是否仍需移除。

## 遞送

`deliver` 帶序號 `seq`、信封與 `epoch_bound`。遞送一律從佇列讀取，依序號遞增，不跳號。

- **epoch 上限**：`epoch_bound` 是群組紀錄寫到該序號時 sequencer 已接受的 epoch：該序號以前（含）的 commit 都已計入，之後的都未計入。gateway 以遞送當下的 epoch，減去佇列中排在該序號之後的交握數，再減去已接受但尚未寫入佇列的 commit 數求得（`Queue::handshakes_after`），不改佇列 schema。誠實寄件者在該序號的信封不會超過它。例如 epoch 0 時的訊息排在序號 1、之後被接受的 commit 排在序號 2，序號 1 的上限是 0，序號 2 的上限是 1。理由與剪除時的行為見 ADR-0008 補充。
- **依種類分流**：`kind` 為 `handshake` 的遞送交給 `applyCommit`，`application` 交給 `receiveMessage`（`web/src/messages/browser.ts` 的 `receiveDelivery`）。commit 的操作 ID 使用 `commit:v1:` 前綴，worker 只允許 `applyCommit` 使用這個前綴。
- **收件判定**：一般訊息宣稱的 epoch 比本機群組新時，若本機已達 `epoch_bound`，存為不可讀紀錄後確認；未達上限則保留待重試。上限只影響重試或不可讀的判定，不計入操作結果的摘要。

## 流量控制與慢速 client

| 設定 | 預設 | 說明 |
| --- | --- | --- |
| `Limits::batch` | 64 則 | 每次補送時每個群組的上限，由 `resume`、`ack` 或新訊息觸發 |
| `Limits::batch_bytes` | 1 MiB | 每次補送時每個群組的密文位元組上限，第一則一定送出 |
| `Limits::max_unacked` | 256 則 | 每條連線尚未確認的遞送上限（未確認視窗），所有群組共用，達到後等 `ack` |
| `Limits::max_unacked_bytes` | 4 MiB | 未確認視窗的密文位元組上限，所有群組共用；視窗為空時一定送出一則 |
| `Limits::stall_secs` | 60 秒 | 視窗已滿、仍有訊息等待，且這段時間沒有任何 `ack`，視為停滯 |
| `Limits::max_notices` | 16 則 | 每條連線尚未確認的通知上限 |
| `Settings::reply_frames` | 64 個訊框 | 送出緩衝中留給回應（`accepted`、`rejected` 等）的空間 |
| `Settings::sweep_interval` | 1 秒 | 檢查停滯視窗的間隔 |
| WebSocket 單則訊息 | 1 MiB | JSON 中位元組陣列約放大四倍 |

每條連線的送出緩衝容量由未確認視窗導出（`outbox_capacity`）：訊框數為 `max_unacked + max_notices + reply_frames`，位元組數為 `max_unacked_bytes` 加一則最大信封，再加每個訊框的固定額外量。遞送一律受這條連線的未確認視窗限制，不論續傳幾個群組，遞送本身都不會讓緩衝溢出。

視窗有空位時，各群組輪流補送：每輪每個群組送一則，直到視窗滿或沒有待送訊息；每次補送都從上次先服務的群組的下一個開始。某個群組積了大量訊息時，其他群組仍會穿插送出。頻寬受限但持續確認的 client 只會等待，不會被斷線。

client 停止讀取或停止確認時，視窗會填滿，新訊息留在佇列。視窗持續滿載、仍有訊息等待，且 `stall_secs` 內沒有任何 `ack`，伺服器就丟棄送出緩衝並直接關閉連線，不另送拒絕訊框。每次 `ack` 都會重設計時。client 不讀取回應、讓回應超過 `reply_frames` 時，也會因緩衝溢出被關閉。游標只在 `ack` 時推進，所以重連後 `resume` 會從游標補齊，不會漏訊息。

## client 重連退避

連線中斷、收到 `busy` 或 `unavailable`、HTTP 503 時，client 以指數退避加完全隨機延遲重連：

```
attempt 從 0 起算
delay = random(0, min(60 秒, 1 秒 × 2^attempt))
```

- 連線維持 60 秒以上才把 `attempt` 歸零。
- `replaced` 表示同一裝置已有較新的連線，不自動重連。
- `unauthorized` 時先檢查 passkey 工作階段與裝置狀態。工作階段失效就重新登入，裝置已撤銷就停止重連。
- `deactivated` 時停止重連，顯示「此裝置已停用，請由其他裝置核准或從備份還原」。停用無法復原，要以新的裝置 ID 與金鑰加入。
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
{"type":"notice","notice":{"kind":"inactive_device","device":"<uuid>","day":60,"deactivate_at":"1807776000"}}
{"type":"notice","notice":{"kind":"removal_needed","group":"<uuid>","device":"<uuid>"}}
{"type":"notice","notice":{"kind":"backlog_cleared","group":"<uuid>","upto":"42","rejoin":true}}
{"type":"ack_notice","notice":{"kind":"backlog_cleared","group":"<uuid>","upto":"42","rejoin":true}}
{"type":"refused","reason":"unauthorized"}
```

## Web Push

推播為選用功能，需要啟用 passkey gateway，主機須提供支援 HTTPS 的 curl 7.84 以上。設定 `SOVRA_VAPID_PRIVATE_KEY`（32 位元組 P-256 簽章私鑰）、`SOVRA_VAPID_PUBLIC_KEY`（65 位元組未壓縮公鑰），兩者皆以無填充 base64url 編碼。`SOVRA_VAPID_SUBJECT` 使用 mailto 聯絡地址。三者皆未設定時不啟用，缺漏或金鑰不符時啟動失敗。簽章金鑰只用來向推播服務驗證身分。

通過裝置挑戰後，可傳送下列訊框。裝置由連線決定，設定或確認成功時收到 `push_saved`，拒絕時收到 `refused`，可繼續使用同一條連線。

- `subscribe` 的 `endpoint` 會取代目前訂閱，也會把同一端點從原裝置移到目前裝置。提醒保留在原裝置。僅接受 fcm.googleapis.com、updates.push.services.mozilla.com、web.push.apple.com 的 HTTPS 網址。無需上傳瀏覽器加密金鑰。
- `unsubscribe` 刪除本裝置的訂閱。推播服務回傳 404 或 410 也會移除失效的訂閱。
- `schedule` 的 `at` 為 Unix 秒數的十進位字串，`ciphertext` 為用戶端加密後的位元組陣列（1 到 65,536 位元組）。同裝置、時間與密文的重送只保存一筆。

- `fetch_reminder` 回 `push_reminder`，包含一筆到期提醒的十進位字串 `id` 和 `ciphertext`。沒有到期提醒時兩欄皆為 `null`。
- `ack_reminder` 帶 `id`，用戶端保存提醒後才送出。未確認前可重取，確認只移除該裝置的該筆提醒。

伺服器每秒檢查離線裝置尚待接收的訊息與到期提醒。每個裝置十秒內最多一次空白 POST，TTL 為 24 小時。時窗結束後只要還有未涵蓋的待收項目，就補送一次。失敗先退避再重試，並遵守推播服務的 `Retry-After`。裝置停用時清除該裝置的訂閱及提醒。訂閱、提醒與通知位置保存在不備份的佇列資料庫（版本 5），推播不移動訊息確認游標。

## log

gateway 只記固定訊息：連線超過速率、挑戰被拒、連線通過、伺服器關閉連線。不記裝置、帳號、工作階段、挑戰、簽章或信封內容（AGENTS.md 原則 2）。

## 已知限制

- sequencer 與佇列在不同資料庫檔，commit 的 epoch 推進與寫入佇列無法放進同一筆交易。sequencer 接受後寫入佇列失敗時（例如佇列資料庫暫時無法寫入），gateway 回 `rejected`（`unavailable`），並在記憶體保留這則 commit（上限 1,024 則）。寄件者以同一訊息 ID 重送時會重試寫入，不再交給 sequencer。若伺服器在重送前重啟、這筆保留被淘汰，或寄件者不再重送，該 epoch 就沒有 commit 紀錄：群組其他成員收不到這個 commit，之後在新 epoch 的訊息也無法解密，重送只會得到 `conflict`，需要改用重新加入流程。寫入佇列持續失敗時，群組也會停在同樣的狀態。
- Welcome 的遞送與群組建立還沒有線上訊框。
- 半開的連線（對方斷網但 TCP 未關閉）在伺服器察覺之前仍算上線，會延後停用。伺服器目前不主動送 ping。
- 裝置狀態每次都重播該角色的簽章紀錄。角色裝置數多時要改成快取或只查撤銷狀態。
