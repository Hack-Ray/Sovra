# ADR-0013：保留 Cloudflare 代理，擱置 WebTransport

- 狀態：採用（2026-12-21，維護者 Ray 決定）

## 背景
#12 驗證以 WebTransport（HTTP/3）作為第二個 `Transport` adapter，好處是手機切換網路時不斷線，以及附件與訊息分開傳輸。部署上，伺服器前面放 Cloudflare（ARCHITECTURE.md 第 12 節）。

Cloudflare 官方文件說明，HTTP/3 只用於使用者與 Cloudflare 之間，[到來源伺服器的 HTTP/3 連線尚未支援](https://developers.cloudflare.com/speed/optimization/protocol/http3/)。WebTransport 需要從瀏覽器直達伺服器的 HTTP/3 連線，因此無法經由 Cloudflare 代理使用。這是依官方文件的推論，沒有實測。

## 決定
- 保留 Cloudflare 代理，聊天的即時連線使用 WebSocket。
- 擱置 WebTransport，不合併 PR #86。分支 `codex/issue-12` 保留，供日後參考。
- 使用者與 Cloudflare 之間仍可開啟 HTTP/3，供網頁與 API 使用，伺服器不需修改。
- `Transport` port 不變，日後仍可新增 adapter 而不改 domain。

## 理由
- 改為 DNS-only 或使用不經代理的子網域，都會公開來源 IP，並失去 Cloudflare 的 DDoS 防護。
- 斷線後不漏訊息由 gateway 的確認與續傳負責，不依賴傳輸方式。
- 附件規劃經 R2 傳輸（ADR-0003），不走這條連線。

## 後果
- 切換網路時，WebSocket 會中斷並重新連線。
- Cloudflare 會關閉閒置的連線，也可能因重啟伺服器而中斷連線（[官方說明](https://developers.cloudflare.com/network/websockets/)）。正式部署前須確認連線有心跳，且用戶端會自動重連。

## 重新評估的條件
符合任一項時重新評估：
- Cloudflare 支援將 WebTransport 轉送到來源伺服器。
- 實際使用資料顯示，切換網路造成的重連明顯影響使用者。
- 決定讓即時連線不經 Cloudflare，並已有替代的 DDoS 防護。

重啟時，以 PR #86 的分支與審查意見為起點，並補做 #12 未完成的 Safari（iOS／macOS）實測。
