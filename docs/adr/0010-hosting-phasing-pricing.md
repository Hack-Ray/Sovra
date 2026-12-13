# ADR-0010：部署、分期與收費

- 狀態：採用（2026-12-13）

## 決定
- 開發用 Mac + Cloudflare Tunnel；內部試用起改用 Lightsail，Mac 不承載使用者。
- 單一 Rust 執行檔，模組依 gateway／router／sequencer／queue／directory 切開；依觸發指標再拆服務。
- 分期：核心聊天 → 討論串（含備份、附件）→ 自帶 agent → 多 agent 工作流 → 多角色 → 遠端 MCP 與團隊方案。
- 收費：團隊方案按人頭為主；個人免費，個人付費項目與數位商品為輔。
- 第一批使用者：作者公司團隊（先取得主管同意，不放客戶資料）；在 Threads 公開開發。

## 待辦
- Web 版 JS 信任問題：之後提供簽章、可重現的 bundle 或瀏覽器擴充／原生殼。
