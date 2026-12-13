# pstack interrogate 架構審查結論（2026-12-13）

審查者：A = Opus、C = Sonnet、D = Haiku（B = Fable 因額度不足未執行）。以下為主審判斷後的建議。2026-12-13 作者決定第 1–16 項全部採用，已納入 docs/ARCHITECTURE.md 與 docs/adr/。第 5 項另以 ADR-0002（送達才刪、90 天停用）取代原本的 7 天規則。

## 必須處理（Act on）
1. 執行器認領有競態、無冪等（A/C/D）：改由伺服器對不透明 task_id 做 compare-and-set 租約（含心跳與到期），所有外部動作用 task_id + 步驟當冪等鍵（例如 PR 分支名），重試前先記錄外部 ID。
2. 公鑰目錄可被伺服器換鑰匙（MITM）（A/D）：新裝置必須由既有裝置簽署核准；每個角色提供安全碼／QR 驗證；金鑰變更對群組所有成員可見；之後再加 key transparency。
3. Prompt injection 可一路走到自動合併與 CI 密鑰（A/C/D）：拆成「無憑證的規劃 agent」與「只接受人確認之結構化合約的執行 agent」；agent 開的 PR 跑 CI 時不帶密鑰；改到 CI、workflow、相依套件、權限、DB migration 一律人審；自動合併改成每個 repo 明確開啟。
4. 服務帳號憑證放在成員電腦、權限交集只靠 client 自律（A/C/D）：憑證改放群組控制的 broker 或 GitHub App，依每個任務簽發短效、窄權限 token；任務合約由下指令者用 MLS 憑證簽章，執行器依 GroupContext 裡的角色表驗證；GitHub 端開分支保護。簽章動作寫入雜湊鏈稽核紀錄，複製給所有成員。
5. 離線超過 7 天或佇列爆量會遺失 MLS commit，裝置永久失聯（A/C/D）：commit／Welcome 另存、依 epoch 索引、不受 7 天與容量上限；client 偵測 epoch 缺口後自動請求重新加入。
6. commit 排序需要每群組單一序列器（A/C/D）：伺服器以 epoch compare-and-set 每 epoch 只接受一個 commit，其餘回 409 讓 client 重同步；擴充時序列器依群組分區。
7. 瀏覽器儲存會被清除、service worker 與分頁同時改寫 MLS 狀態（A/C）：呼叫 navigator.storage.persist()；用 Web Locks／SharedWorker 讓單一擁有者處理 MLS 狀態；加密備份改為預設開啟、上手時引導設定。
8. 中繼資料承諾與實際不符（A/C/D）：寫出伺服器看得到的中繼資料清單與保存期限；群組名單改由伺服器以不透明群組 ID 保存（反正已外洩，且可擋假收件清單灌爆佇列）；確認表改成每裝置游標；評估把付款身分與角色身分脫鉤。
9. Litestream 會把佇列密文備份出去（A）：佇列放在不複製的獨立 DB；中繼資料 DB 的備份保留期限短於 7 天。
10. 群組內容經成員的外部 LLM 外流（A/C/D）：群組預設禁止外部 agent；明文一離開裝置就在討論串顯示標記；agent 憑證宣告輸出去向（本機／使用者 API／第三方雲）；介面坦承這是社會約定，不是強制。
11. bridge 持有角色全部金鑰（A/D）：每個 agent 是自己的 MLS 成員，只加入被授權的群組；每個角色各跑一個 bridge。
12. 任務合約引用的訊息新加入的執行器讀不到（A）：合約自帶確認後的結論卡與引用摘錄，由確認者簽章。
13. 備份問題（C/D）：Web 版拿掉 iCloud（沒有 Web API）；每個角色各自備份金鑰；加入刪除墓碑與壓縮。
14. 第 1 期太大、瀏覽器 MLS 實作未定（C/D）：明定 OpenMLS 編譯成 WASM；第 1 期縮成文字訊息 + 一對一/小群組 MLS + 多裝置 + 推播，附件與完整備份往後。
15. 內部試用不要跑在 Mac（A/C）：Mac 只當開發機，公司團隊試用用 Lightsail 5 美元方案。
16. 群組上限以 MLS 成員（leaf）計，不以人數計，另設每群組執行器上限（C/D）。

## 值得考慮（Consider）
- Web 版由伺服器提供 JS，營運方可推送惡意程式碼（C/D）：先在文件明寫信任假設；之後提供簽章、可重現的 bundle 或瀏覽器擴充／原生殼。
- WebRTC 會暴露 IP、對稱 NAT 需要 TURN（D）：預設走 R2，P2P 做為選項。
- 擴充路線要寫出觸發指標（C/D）：佇列寫入延遲、連線數、p99 送達時間；現在先做佇列抽象，含每收件者序號與 client 端去重。

## 記錄但不處理（Noted）
- R2 操作次數費用、Litestream RPO 秒級：量小，先觀察。
- 1M 規模不應主導早期設計：同意，現階段只保留介面。
