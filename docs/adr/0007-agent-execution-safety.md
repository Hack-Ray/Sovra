# ADR-0007：agent 執行的安全模型

- 狀態：採用（2026-12-13）

## 背景
審查指出：群組訊息可能是 prompt injection；服務帳號憑證若放在成員電腦，權限檢查只靠 client 自律；多台執行器可能重複執行同一任務。

## 決定
- 規劃 agent 不持有任何憑證；執行 agent 只接受經人確認、由確認者簽章的任務合約。
- 任務合約自帶結論卡與引用摘錄，記錄簽署時的 epoch；執行器依 GroupContext 角色表驗證簽署者。
- 憑證放在群組控制的 task broker，依合約簽發短效、窄權限的 GitHub App token。
- 執行器以不透明 task_id 向伺服器認領租約（compare-and-set、心跳、到期）。
- 外部動作以 `task_id + 步驟` 為冪等鍵，重試前先查外部 ID。
- agent PR 的 CI 不帶密鑰；改到 CI、相依套件、權限、migration 一律人審；自動合併由各 repo 明確開啟；GitHub 開分支保護。
- 簽章動作寫入雜湊鏈稽核紀錄，複製給所有成員。
- 每個 agent 是自己的 MLS leaf，只加入被授權的群組；每個角色一個 bridge。
- 群組預設禁止外部（第三方雲）agent；明文離開裝置時顯示標記，並說明這是成員約定。
