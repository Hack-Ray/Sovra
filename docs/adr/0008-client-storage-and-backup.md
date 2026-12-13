# ADR-0008：client 端儲存與加密備份

- 狀態：採用（2026-12-13）

## 決定
- 呼叫 `navigator.storage.persist()`，並偵測儲存被清除。
- MLS 狀態只有一個擁有者（Web Locks 或 SharedWorker）。
- 加密備份預設開啟；存放於本機或使用者自己的 Google Drive（Web 版不支援 iCloud）。
- 每個角色各自的備份金鑰；檔名用不透明 ID；支援刪除墓碑與壓縮。
- 還原或新增的裝置一律是新的 MLS leaf。
