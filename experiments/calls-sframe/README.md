# 本機 SFrame 通話實驗

只用合成畫面和音訊，在一個頁面內模擬 2 到 20 個端點。測試伺服器只在 loopback 提供靜態資源。金鑰與影音都不經過 HTTP。沒有正式通話入口、外部服務或憑證。

- 兩人用 WebRTC 直接連線。以 ICE 選出的 host candidate pair、解碼的音訊與影像及四個 Encoded Transform 計數驗收。Playwright 在獨立瀏覽器使用假裝置及測試權限，讓只有 loopback 的 Chromium 也能收集 candidate。空的 RTP 填充不交給解密器。
- 三人以上每人向本機 SFU 建立一條 WebRTC 連線。每位送出 Opus 及同源 VP8 的三種解析度。使用三個獨立 transceiver，讓瀏覽器 SFU 同時取得所有編碼。尚未測試單一 m-line 的原生 RID 協商。
- SFU worker 在解碼前擷取加密框架，只取得路由表、來源及層編號，透過同一連線的有序 DataChannel 將框架送回訂閱者。測試在接收端擷取原樣轉送的 SFrame，分別將密文和通過驗證的資料交給 VP8 解碼器。只有後者可以解出畫面。這是應用層擷取，沒有抓取網卡封包。
- `sovra-ports` 的 `MediaRelay` 將訂閱轉換成目標軌道。實驗的本機 adapter 產生轉送遮罩，Cloudflare adapter 離線產生來源與 [preferredRid](https://developers.cloudflare.com/realtime/sfu/features/simulcast/) 選擇，尚未建立雲端 session 或串接 TURN。
- 來源 0 是說話者，每人另有一個可見格子。排除自己及重複來源後平分預算。各來源預留 32 kbps 音訊，影片選 160、460 或 960 kbps。端點 1 的總預算從 3000 降至 500 kbps 時，兩個來源各收低畫質。測試檢查影像寬度、轉送的音訊連號與 Opus 解碼進度。此處控制的是選層預算，沒有在網路層限速或量測實際聽感。

## 金鑰邊界

端點使用 `sframe` 2.0.0 的 AES-GCM-128／SHA-256。每個 epoch 的 `fixtureExporter` 用新隨機種子模擬 MLS exporter 的 label、context 與長度介面。每次建 sender 都加入新的 128-bit 隨機值，避免同世代同 KID 重設計數器時沿用金鑰。測試要求兩次首框不同，並交叉驗證錯誤金鑰會遭拒。

五人和二十人的實驗在最後一人離開時，先關閉所有舊連線，再讓剩餘端點以全新世代重連。離開者的測試替身保留舊 exporter，知道新 context 和相同 KID，仍須無法解開新影音。測試頁面負責組裝所有端點，沒有實作 MLS 成員驗證、金鑰配送、防重播或無縫換鑰。正式系統不可直接使用這個測試金鑰來源。

## 重跑實驗

從 repository 根目錄執行以下指令。需要 Rust、Node.js 與 npm。

```sh
cd experiments/calls-sframe
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
cargo test --locked
RUSTFLAGS='--cfg getrandom_backend="wasm_js"' cargo build --release --locked --target wasm32-unknown-unknown
wasm-bindgen --target web --out-dir browser/pkg target/wasm32-unknown-unknown/release/sovra_calls_sframe_experiment.wasm
npm --prefix browser ci
npm --prefix browser exec -- playwright install chromium
npm --prefix browser test -- --protocol-only
npm --prefix browser test
```

已有 Chromium 時可設定 `SOVRA_TEST_CHROMIUM=/path/to/chromium`。完整的 `npm --prefix browser test` 直接以 Playwright 驗收 `features/calls.feature`，依序檢查 WASM、重建 sender、拒絕第 21 人、兩人直連、5 → 4 人與 20 → 19 人會議。`--protocol-only` 只執行 WASM 與 sender 隔離。Rust 測試另涵蓋篡改、舊金鑰在正確 KID 的驗證失敗、拓撲邊界與兩種訂閱格式。瀏覽器情境沿用獨立測試，不在 workspace 的 cucumber-rs 計數內。

## 如何讀取量測

在所有來源與回傳通道就緒後開始計時，至降層後至少 20 個音訊框架解碼完成。每位上傳與 SFU 入站以 SFrame 大小計，出站另含每框 6 bytes 路由與連號。單位為 kbps，不含網路封裝、重傳或信令。`encryptionUs` 是各取樣軌道前 20 框呼叫 WASM 加密的平均耗時，包含呼叫開銷與計時誤差。所有端點共用一個瀏覽器，不能由此推算實機 SFU 或手機的 CPU、記憶體或完整通話效能。
