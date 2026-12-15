# ADR-0008：client 端儲存與加密備份

- 狀態：採用（2026-12-13）

## 決定
- 呼叫 `navigator.storage.persist()`，並偵測儲存被清除。
- MLS 狀態只有一個擁有者（Web Locks 或 SharedWorker）。
- 加密備份預設開啟；存放於本機或使用者自己的 Google Drive（Web 版不支援 iCloud）。
- 每個角色各自的備份金鑰；檔名用不透明 ID；支援刪除墓碑與壓縮。
- 還原或新增的裝置一律是新的 MLS leaf。

## 瀏覽器 MLS 狀態

每個裝置設定檔的 Dedicated Worker 以 Web Lock 保證同時間只有一個持有者。其他分頁經由同源 BroadcastChannel 轉交請求。持有者先將 MLS 狀態以 AES-GCM 加密並提交至 IndexedDB，再回覆操作結果。操作逾時後，呼叫端須確認狀態再決定是否重試。

目前每個設定檔支援一個 MLS 群組。瀏覽器完整清除網站資料後，快照與金鑰均需依賴後續的備份與裝置還原流程。這個儲存邊界假設同源程式碼可信。
