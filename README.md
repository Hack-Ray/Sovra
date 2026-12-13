# Sovra

Sovra 是一個隱私優先的協作通訊平台：成員在討論串裡討論，agent 把確認過的結論做出來。

- **端對端完全加密**：伺服器沒有金鑰，讀不到任何訊息、附件或備份內容。
- **一個帳號、多個角色**：工作與私人身分完全分開，好友、群組、金鑰各自獨立。
- **使用者自帶 agent**：Claude Code、Codex、本機模型都能接；明文只在使用者或群組成員自己的機器上解密。
- **討論串到執行**：結論卡經人確認後變成任務合約，由群組指定的執行器開 issue、PR、跑 CI，不可逆動作一律經人核准。

## 狀態

設計階段。目前 repo 只有設計文件與 Rust workspace 骨架（介面與型別，尚無實作）。

## 文件

- [架構](docs/ARCHITECTURE.md)
- [架構決策紀錄（ADR）](docs/adr/)
- [架構審查（2026-12-13）](docs/review/2026-12-13-interrogate.md)
- [給 agent 的規則](AGENTS.md)

## 技術棧

- 後端：Rust（axum、tokio），SQLite（WAL）
- 群組加密：MLS（RFC 9420，OpenMLS；瀏覽器端編譯成 WASM）
- 前端：Web（PWA），Cloudflare Pages
- 附件暫存：Cloudflare R2
