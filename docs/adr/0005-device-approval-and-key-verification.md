# ADR-0005：新裝置核准與金鑰驗證

- 狀態：採用（2026-12-13）

## 背景
公鑰目錄在伺服器上。若伺服器（或接管帳號的人）能自行加入裝置或換 KeyPackage，就能讀到內容。

## 決定
- 新裝置必須由同角色的既有裝置簽署核准（或掃 QR）。
- 沒有既有裝置時走身分重設，所有聯絡人與群組都看到金鑰變更。
- 每個角色提供安全碼／QR 驗證；金鑰變更對相關成員可見。
- 之後加入 key transparency 記錄。

## 補充（2026-12-13，PR #22 審查後）

伺服器端檢查只能防誠實伺服器的錯誤，防不了惡意或被入侵的伺服器。因此：

- **裝置紀錄必須帶核准證據**：每筆裝置紀錄保存並對外提供 `{approver_device_id, approval_sig, possession_sig, log_seq}`。client 取得裝置清單時，自行從已用安全碼／QR 驗證過的根金鑰沿鏈驗證；鏈不完整的裝置一律不信任。這是 append-only 的「角色裝置紀錄」，之後可接 key transparency。
- **防重放**：核准訊息必須綁定伺服器發出的一次性 challenge，或該角色裝置紀錄的遞增序號 `log_seq`；裝置 ID 永不重用。
- **撤銷**：裝置有 active／revoked 狀態，只有 active 的裝置能核准新裝置；撤銷也寫入裝置紀錄。
- **簽章用途分離**：核准簽章與持有證明使用不同的前綴（例如 `sovra/device-approve/v1`、`sovra/device-possess/v1`）；新裝置的金鑰不得與同角色任何既有裝置相同。
- **角色 ID 由伺服器隨機產生**；先驗證簽章再檢查重複，對外錯誤統一，不透露角色是否存在。
- **KeyPackage**：取用時要帶請求者身分，供限流與稽核；每台裝置保留一個 last-resort KeyPackage。KeyPackage 的簽章金鑰之後必須與 MLS leaf credential 綁定。
- **persona↔account 對應**不得出現在 `Debug` 或 log 輸出。
- **簽章驗證不做成 port**：直接使用 `ed25519-dalek`（`verify_strict`），避免出現「永遠回傳通過」的測試替身。
