# WebTransport 技術驗證（#12）

這是選用的第二條連線路徑。WebSocket 與 WebTransport 共用同一個 gateway、裝置挑戰、速率限制、佇列和游標。現有聊天預覽仍使用其本機 adapter。

## 啟用

在有 WebAuthn 的測試站為同一個 HTTPS 來源提供 TCP 上的 WSS 和 UDP 上的 HTTP/3。將 WSS 的 `/gateway` 反向代理到原有 HTTP listener。額外設定如下。

| 環境變數 | 內容 |
| --- | --- |
| `SOVRA_WEBTRANSPORT_ADDR` | 伺服器的 UDP socket 位址，例如 `127.0.0.1:8443`。未設定時僅開 WebSocket |
| `SOVRA_WEBTRANSPORT_CERT` | 站台 TLS 憑證鏈 PEM 檔案路徑 |
| `SOVRA_WEBTRANSPORT_KEY` | 站台 TLS 私鑰 PEM 檔案路徑，僅由服務帳號讀取 |

使用瀏覽器信任的站台憑證。HTTP/3 的 `:authority` 與 `origin` 必須符合 `SOVRA_WEBAUTHN_ORIGIN`，例如 `https://chat.example.org`。若公開 UDP 443 映射至本機 8443，來源仍使用公開網址。TLS 身分只用於連線，訊息內容仍由裝置端處理。

## 線上格式與限制

Quinn 負責 QUIC，`wtransport-proto` 處理 SETTINGS、QPACK 和 CONNECT。先把 `webtransport-h3` 映射為套件接受的 `webtransport`，再驗證 CONNECT、HTTPS、來源和路徑。此次僅驗證兩個 token，未涵蓋 draft-15 所有協商細節。

每條 QUIC 連線一個 session。伺服器開一條可靠的雙向 stream 傳送挑戰。每個訊框用四個位元組的大端序長度接 UTF-8 JSON，用戶端送入上限 1 MiB，伺服器送出的遞送訊框額外保留 256 位元組給中繼資料。JSON 與 [WebSocket](gateway.md) 相同。伺服器限制 QUIC stream 數、流量視窗及 datagram 緩衝，並每十秒維持閒置連線。附件 stream、datagram 應用及 HTTP/3 通用路由仍待驗證。

## 瀏覽器端

在能載入 `web/src/transport/gateway.mjs` 的測試頁使用 `connectGateway()`。等待 WebTransport 和第一條 stream 共 2.5 秒。失敗即開始連 WSS，只記錄 `unsupported`、`handshake_failed` 或 `timeout`。WSS 建連時間取決於網路。

`runGateway({ origin, authenticate, groups, pending, onFrame, signal })` 處理重連。呼叫端的 `authenticate(nonce)` 產生新的裝置驗證訊框，`groups()` 列出待續傳群組，`pending()` 提供保留原 ID 的未確認送件。呼叫端用 `onFrame(frame, send)` 接收訊框，完成本地保存才發 ack，收到 accepted 才移除待送件。以 AbortSignal 結束。裝置被替換或驗證失敗時停止自動重試。

## 重現驗證

- `cargo test -p sovra-server both_tokens_exchange_frames_across_udp_rebinding --locked` 在 localhost 用兩種 token 交握，換 UDP socket 前後都收送訊框。
- `cargo test -p sovra-bdd --test bdd --locked` 需要 Node.js 24。四個情境以瀏覽器 API 替身執行實際的 JS adapter。另跑 `node web/tests/transport/fallback.mjs failed` 驗證立即退回。
- 在受控測試站分別開放 UDP、讓 UDP 無回應與切換網路。逐次只記錄瀏覽器版本、連線類型、耗時、是否收到挑戰與退回原因。切網後以確認過的游標查核後續序號。使用直連及已授權的 Cloudflare 測試來源分開統計。代理支援需以實際的 WebTransport 成功連線判定。
