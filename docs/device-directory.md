# 裝置目錄核心

伺服器在中繼資料庫 v4 初始化 SQLite 裝置目錄，v5 加入 passkey 憑證，v7 支援同帳號多把 passkey，v8 加入待移除的 leaf，v9 加入最後上線時間、停用狀態與待送通知。裝置登錄與撤銷會同步更新 sequencer registry。

## 核准證據與客戶端驗證

伺服器以作業系統亂數配置角色 ID。初始裝置為該角色與序號簽署持有證明。之後的新裝置須另有同角色有效裝置的核准。兩個用途各有自己的簽章前綴，並綁定角色、序號、裝置識別與公鑰。核准同時綁定核准者。已使用的裝置識別不會重用，包含已撤銷者。同角色不能重用簽章公鑰。

核心保存完整的裝置事件紀錄。客戶端以已透過安全碼或 QR 驗證的根裝置啟動 `VerifiedDeviceLog`，驗證核准、持有與撤銷證據。新核准與撤銷使用 v2 簽章，綁定前一筆紀錄的 SHA-256 鏈雜湊。任一同角色有效裝置均可簽署撤銷。客戶端以原有格式及權限規則驗證 v1 歷史，進入鏈結格式後拒絕 v1 事件。

客戶端須保留已接受的紀錄，更新時才能拒絕較短或分岔的紀錄。簽署前用 `VerifiedDeviceLog::next_log_position` 取得下一筆的序號與雜湊。首次讀取仍須可信檢查點或未來的 key transparency。核准與撤銷均以 Ed25519 嚴格驗簽。撤銷不會觸發帳號重設。

## 停用

裝置 90 天未上線時由伺服器停用，角色的最後一台有效裝置除外（ADR-0002）。`sovra_directory::activity::review` 是純規則，輸入同一角色的有效裝置與時間，輸出提醒、停用或清除待收紀錄。SQLite 目錄在讀取這些裝置的同一筆寫入交易套用結果。時間來源以 `SqliteDirectory::with_clock` 注入。

停用不寫入簽章紀錄，`/directory/log` 也不標示停用。停用的裝置不能核准或撤銷其他裝置，也不能上傳、輪替或提供 KeyPackage，回應與其他拒絕相同（403）。

## KeyPackage 與身分界線

每份 KeyPackage 由裝置簽署，簽章涵蓋角色、裝置、套件 ID、內容與套件種類。一般套件只取用一次，已使用的 ID 不可重播。目錄按 ID 由小到大取用一般套件，略過不在 MLS 有效期內的套件。沒有有效的一般套件時，才提供有效的保留套件。撤銷裝置後，目錄停止提供其套件。

裝置可簽署輪替紀錄，綁定舊與新套件 ID、新套件內容雜湊及前一筆紀錄雜湊。目錄同時更新保留套件及裝置紀錄。客戶端取用後以 `VerifiedDeviceLog::verify_key_package` 驗證裝置與簽章。第一次上傳的保留套件沿用原有的裝置簽章驗證。客戶端接受輪替紀錄後，只接受與最新輪替證據相符的保留套件。

呼叫端須由已驗證的 session 提供請求帳號。目錄在取用前檢查請求者角色的帳號歸屬，以及目標裝置是否屬於指定角色且仍有效。公開裝置紀錄與目錄的除錯輸出不含帳號映射。拒絕操作統一回報錯誤。

收件端還須用 `sovra_directory_mls::verify_package` 驗證已核准的簽章公鑰與 MLS leaf 公鑰相同，並檢查 BasicCredential 內 16 位元組大端序的裝置 ID、有效期與保留套件標記。詳見 ADR-0005。

同角色的有效裝置須簽署核准新裝置，單憑 passkey 登入無法核准。另一條途徑是事先產生的一次性登入碼（由 #72 實作）。兩者皆無時無法救回原角色，不提供身分重設、2FA 或其他復原證明。登出只結束工作階段，保留裝置與本機金鑰，重新登入沿用原裝置及 passkey。已撤銷的裝置不能恢復。

## SQLite 持久化

帳號歸屬保存在中繼資料庫內的角色資料表，公開裝置證據只包含裝置事件。每次變更在同一筆 SQLite 寫入交易內重播相關角色的簽章紀錄並更新狀態。裝置 ID 索引包含已撤銷的裝置。取用一般 KeyPackage 後清除庫存內容，保留其 ID 以拒絕重播。OpenMLS 對尚未生效與已過期的套件回報相同的有效期錯誤。略過時保留原紀錄，避免提前作廢尚未生效的套件。兩者的 ID 均不可重用。保留套件的輪替紀錄、舊套件退役與新套件寫入同一交易。關聯的佇列資料庫保留原有 schema。

## Passkey 註冊與登入

設定 `SOVRA_WEBAUTHN_RP_ID` 與 `SOVRA_WEBAUTHN_ORIGIN` 才會開啟端點。來源須與客戶端實際使用的網址一致，例如 RP ID 為 `chat.example.com`，來源為 `https://chat.example.com`。重啟時保留這兩項設定。HTTP 來源只供 `localhost` 開發。Axum 監聽明文 TCP，非本機環境須由同來源的 HTTPS 入口終止 TLS。

| 端點 | 請求 | 結果 |
| --- | --- | --- |
| `POST /auth/register/start` | 無 | `flow` 與瀏覽器使用的 `options` |
| `POST /auth/register/finish` | `flow` 與 `credential` | 新帳號的公開登入代號 `login` |
| `POST /auth/login/start` | 空物件，或瀏覽器保留的 `login` | `flow` 與瀏覽器使用的 `options` |
| `POST /auth/login/finish` | `flow` 與 `credential` | 工作階段 `token` 與剩餘秒數 `expires_in` |
| `GET /auth/session` | `Authorization: Bearer <token>` | 有效時為 HTTP 204 |
| `DELETE /auth/session` | `Authorization: Bearer <token>` | 只結束當前工作階段，成功回 204 |
| `GET /auth/passkeys` | `Authorization: Bearer <token>` | `passkeys` 陣列，每筆含 `id, created_at, current` |
| `POST /auth/passkeys/start` | `Authorization: Bearer <token>` | `flow` 與瀏覽器使用的 `options`，達上限時回 409 |
| `POST /auth/passkeys/finish` | `Authorization: Bearer <token>`、`flow` 與 `credential` | 成功回 201，驗證失敗回 400，達上限時回 409 |
| `DELETE /auth/passkeys/{id}` | `Authorization: Bearer <token>` | 成功回 204，不屬於此帳號或不存在回 404，最後一把回 409 |

公開登入代號由伺服器隨機產生。它也是 WebAuthn 的公開 user handle，與資料庫的內部帳號 ID 獨立。登入時驗證器會回傳它，客戶端不需保留。註冊只可建立新帳號，憑證只會綁定成功驗證的註冊工作階段。`created_at` 是 Unix 秒數，升級前的 passkey 為 `null`。`id` 是隨機的管理用代號，與 credential ID 無關。工作階段失效時，管理端點一律回 401。登入後的憑證計數器與備份狀態以條件式寫入保存。

挑戰由伺服器保留兩分鐘且只能使用一次。工作階段保留十五分鐘，伺服器只持有憑證雜湊。兩者在服務重啟時失效。註冊、登入與新增 passkey 各有獨立的進行中挑戰上限與速率限制。移除 passkey 會結束以它開啟的工作階段。

用 `cargo test -p sovra-bdd --test bdd --locked` 執行裝置目錄與 passkey 情境。測試使用軟體驗證器。實際使用時，passkey 私鑰留在使用者的驗證器。

## 裝置目錄 HTTP 介面

以下皆為 `POST`，必須帶有效工作階段的 `Authorization: Bearer <token>`。請求採 JSON，最大 64 KiB。角色、裝置和套件 ID 在 JSON 以標準連字號 UUID 字串表示，對應同一個大端序 u128。公鑰、簽章和套件內容都是位元組陣列。成功寫入回 204。所有回應均設為 `no-store`。

| 路徑 | 欄位 | 行為 |
| --- | --- | --- |
| `/directory/prepare` | 空物件 | 回傳 `persona`，兩分鐘內僅原工作階段可用一次 |
| `/directory/register` | `persona, device, signing_key, possession` | 第一台裝置對序號 1 簽署持有證明。只能初始化剛配置的角色 |
| `/directory/enroll` | `registration` 為 register 的欄位，另帶 `log_seq, approver, approval` | 新裝置簽署該序號的持有證明，既有裝置簽署 v2 核准 |
| `/directory/revoke` | `persona, device, revoker, log_seq, signature` | 撤銷指定裝置，使用 v2 撤銷證明 |
| `/directory/log` | `persona` | 公開事件陣列，含 `event, version, device, log_seq` 及各事件的驗證證據 |
| `/directory/upload` | `persona, device, id, last_resort, bytes, signature` | 上傳一般或首次保留套件 |
| `/directory/rotate` | `upload` 為 upload 的欄位，另帶 `old_id, log_seq, signature` | 簽署替換證明，原子更新保留套件 |
| `/directory/take` | 請求者角色 `requester` 及目標 `persona, device` | 回傳 `id, last_resort, bytes, signature`，無套件回 204 |

若沒有可用的一般套件，保留套件也已過期或不存在，`/directory/take` 回 HTTP 204，回應內容為空。裝置可用 `/directory/rotate` 簽署輪替已過期的保留套件。上傳和輪替仍拒絕不在有效期內的新套件。

共用的目錄額度每分鐘每來源 120 次、每帳號 60 次、全域 600 次，持續補充。來源規則沿用 passkey，IPv6 取 /64。超量回 429 及 `Retry-After`。無效工作階段回 401，無效 JSON 回 400，目錄拒絕統一回 403。稽核只記時間、固定路徑、狀態碼，成功取用請求另記已驗證的請求者角色 ID，不記帳號、工作階段、金鑰或內容。
