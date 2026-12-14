# Sovra 畫面設計

前端（`web/`）實作畫面時，以這個資料夾為準。

| 路徑 | 內容 |
|---|---|
| `screens/` | 15 組畫面的截圖，每組有 PC／手機 × 淺色／深色，共 64 張（webp）。 |
| `source/` | 同一份設計的 HTML 原始檔（`*.dc.html`），可直接看版面、間距與元件結構。`support.js` 不在這裡，原始檔只當參考，不會在瀏覽器執行。 |
| `tokens.css` | 從原始檔抽出的顏色 token：淺色在 `:root`，深色在 `.dk`。 |

## 畫面清單

| 編號 | 畫面 | 檔名前綴 |
|---|---|---|
| 01 | 登入／註冊（passkey）與建立第一個身分 | `01-login`、`S01-Login` |
| 02 | 新裝置核准與加密備份 | `02-device-approval-backup`、`S02-Device` |
| 02b | 我的裝置與 90 天停用提醒 | `02b-my-devices-90day`、`S02b-Devices` |
| 03 | 切換身分 | `03-persona-switch`、`S03-Persona` |
| 04 | 對話列表 | `04-chat-list`、`S04-ChatList` |
| 05 | 一對一對話 | `05-direct-message`、`S05-DM` |
| 06 | 頻道與討論串 | `06-channels-threads`、`S06-Channels` |
| 07 | 討論串中的 agent 工作階段 | `07-thread-agent-session`、`S07-Thread` |
| 08 | 結論卡片 | `08-conclusion-card`、`S08-Conclusion` |
| 09 | 工作看板 | `09-task-board`、`S09-Tasks` |
| 10 | 核准請求 | `10-approval-request`、`S10-Approval` |
| 11 | 群組設定 | `11-group-settings`、`S11-GroupSettings` |
| 12 | Agent 連線 | `12-agent-connections`、`S12-Agents` |
| 13 | 安全碼驗證 | `13-safety-number`、`S13-Safety` |
| 14 | 通知與外觀 | `14-notifications-appearance`、`S14-Notify` |
| 15 | 團隊與付費 | `15-team-billing`、`S15-Billing` |

## 實作規則

- 字型用 Inter + Noto Sans TC，**必須自架**。原始檔裡的 Google Fonts 連結只供預覽用，前端不可向任何第三方發請求（包括字型、CDN、分析工具），否則第三方會得知使用者 IP 與使用時間。
- 深色模式跟隨系統設定（`prefers-color-scheme`），使用者也可以在「通知與外觀」裡手動切換。
- 文字對比至少達 WCAG AA；所有操作都要能只用鍵盤完成。
- 手機版以 390px 寬為基準，PC 版以 1440px 寬為基準。
