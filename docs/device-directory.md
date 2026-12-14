# 裝置目錄核心

伺服器在中繼資料庫 v4 初始化 SQLite 裝置目錄，v5 加入 passkey 憑證。裝置目錄的 HTTP 端點、sequencer registry 接線與身分重設待接入。

## 核准證據與客戶端驗證

伺服器以作業系統亂數配置角色 ID。初始裝置為該角色與序號簽署持有證明。之後的新裝置須另有同角色有效裝置的核准。兩個用途各有自己的簽章前綴，並綁定角色、序號、裝置識別與公鑰。核准同時綁定核准者。已使用的裝置識別不會重用，包含已撤銷者。同角色不能重用簽章公鑰。

核心保存完整的裝置事件紀錄。客戶端以已透過安全碼或 QR 驗證的根裝置啟動 `VerifiedDeviceLog`，驗證核准、持有與撤銷證據。新核准與撤銷使用 v2 簽章，綁定前一筆紀錄的 SHA-256 鏈雜湊。任一同角色有效裝置均可簽署撤銷。客戶端以原有格式及權限規則驗證 v1 歷史，進入鏈結格式後拒絕 v1 事件。

客戶端須保留已接受的紀錄，更新時才能拒絕較短或分岔的紀錄。簽署前用 `VerifiedDeviceLog::next_log_position` 取得下一筆的序號與雜湊。首次讀取仍須可信檢查點或未來的 key transparency。核准與撤銷均以 Ed25519 嚴格驗簽。撤銷不會觸發帳號重設。

## KeyPackage 與身分界線

每份 KeyPackage 由裝置簽署，簽章涵蓋角色、裝置、套件 ID、內容與套件種類。一般套件只取用一次，已使用的 ID 不可重播。一般套件耗盡後，目錄會回傳目前的保留套件。撤銷裝置後，目錄停止提供其套件。

裝置可簽署輪替紀錄，綁定舊與新套件 ID、新套件內容雜湊及前一筆紀錄雜湊。目錄同時更新保留套件及裝置紀錄。客戶端取用後以 `VerifiedDeviceLog::verify_key_package` 驗證裝置與簽章。第一次上傳的保留套件沿用原有的裝置簽章驗證。客戶端接受輪替紀錄後，只接受與最新輪替證據相符的保留套件。

呼叫端須由已驗證的 session 提供請求帳號。目錄在取用前檢查請求者角色的帳號歸屬，以及目標裝置是否屬於指定角色且仍有效。公開裝置紀錄與目錄的除錯輸出不含帳號映射。拒絕操作統一回報錯誤。

正式接入前需實作限流與稽核，並驗證 MLS 套件格式與 leaf credential 綁定。身分重設須有復原證明、撤銷舊憑證，以及向相關聯絡人與群組通知金鑰變更的流程。

## SQLite 持久化

帳號歸屬保存在中繼資料庫內的角色資料表，公開裝置證據只包含裝置事件。每次變更在同一筆 SQLite 寫入交易內重播相關角色的簽章紀錄並更新狀態。裝置 ID 索引包含已撤銷的裝置。取用一般 KeyPackage 後清除庫存內容，保留其 ID 以拒絕重播。保留套件的輪替紀錄、舊套件退役與新套件寫入同一交易。關聯的佇列資料庫保留原有 schema。

## Passkey 註冊與登入

設定 `SOVRA_WEBAUTHN_RP_ID` 與 `SOVRA_WEBAUTHN_ORIGIN` 才會開啟端點。來源須與客戶端實際使用的網址一致，例如 RP ID 為 `chat.example.com`，來源為 `https://chat.example.com`。重啟時保留這兩項設定。HTTP 來源只供 `localhost` 開發。Axum 監聽明文 TCP，非本機環境須由同來源的 HTTPS 入口終止 TLS。

| 端點 | 請求 | 結果 |
| --- | --- | --- |
| `POST /auth/register/start` | 無 | `flow` 與瀏覽器使用的 `options` |
| `POST /auth/register/finish` | `flow` 與 `credential` | 新帳號的公開登入代號 `login` |
| `POST /auth/login/start` | `login` | `flow` 與瀏覽器使用的 `options` |
| `POST /auth/login/finish` | `flow` 與 `credential` | 工作階段 `token` 與剩餘秒數 `expires_in` |
| `GET /auth/session` | `Authorization: Bearer <token>` | 有效時為 HTTP 204 |

公開登入代號由伺服器隨機產生。它也是 WebAuthn 的公開 user handle，與資料庫的內部帳號 ID 獨立。客戶端需保留此代號供登入。註冊只可建立新帳號，憑證只會綁定成功驗證的註冊工作階段。登入後的憑證計數器與備份狀態以條件式寫入保存。

挑戰由伺服器保留兩分鐘且只能使用一次。工作階段保留十五分鐘，伺服器只持有憑證雜湊。兩者在服務重啟時失效。註冊與登入各有獨立的進行中挑戰上限。對外公開服務前仍需在 HTTPS 入口設置請求限流。

用 `cargo test -p sovra-bdd --test bdd --locked` 執行裝置目錄與 passkey 情境。測試使用軟體驗證器。實際使用時，passkey 私鑰留在使用者的驗證器。
