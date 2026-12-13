# SFrame WASM 基礎實驗

這個獨立實驗驗證瀏覽器中的 SFrame WASM 框架加解密，並附上以合成音訊與畫面測試 WebRTC Encoded Transform 的腳本。加解密使用 `sframe` 2.0.0 的 AES-GCM-128／SHA-256 套件，Rust 編譯為 WASM。測試程式只在 loopback 提供靜態資源。兩個 `RTCPeerConnection` 在同一個頁面交換 SDP，沒有 STUN、TURN 或 SFU。

每次執行會為各送出軌道產生獨立的 32-byte 測試金鑰，audio 與 video 各用一個 KID。每個 sender transform 擁有自己的單調計數器。計數器耗盡時 SFrame 拒絕再加密。正式環境需要由 MLS exporter 導出每個送出上下文的金鑰，並在重建 sender 前確保同一組 base key 和 KID 不會重用計數器。本機測試不提供正式的金鑰交換、防重播或參與者身分驗證。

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

已有可執行的 Chromium 可用 `SOVRA_TEST_CHROMIUM=/path/to/chromium`。`npm --prefix browser test -- --protocol-only` 執行 `features/calls.feature` 的「瀏覽器 WASM 驗證 SFrame 框架」情境。這個 Node 測試直接驗證瀏覽器中的 WASM，沒有經過 cucumber-rs。

省略 `--protocol-only` 時，腳本要求兩端選到 host ICE candidates、音訊樣本與影像畫格成功解碼，以及四個 transform 均處理過框架。該情境目前仍為 pending。

## 驗證範圍

- Rust 測試涵蓋正反向加解密、篡改拒絕、各軌道的計數器與金鑰隔離，並驗證固定測試資料換用新金鑰後，舊金鑰在「KID 不變」與「接收者已知道新 KID」兩種條件下都無法通過 AEAD 驗證。兩個條件都使用框架的正確 KID 查到舊金鑰，並確認正確的新金鑰可以解密。這組測試只驗證固定金鑰的加解密行為，會議成員離開與 MLS 換鑰仍待驗證。
- 實測 Chromium 158.0.8127.0 可載入 WASM，以正確金鑰還原測試資料並拒絕錯誤金鑰。連續加密同一輸入會產生不同框架。
- 同一環境的 WebRTC 瀏覽器測試在 sender ICE gathering 逾時。環境只有 loopback，獨立的 WebRTC 資料通道探針也沒有取得 candidate。兩人音視訊直連仍待在可取得 ICE host candidate 的環境驗證。五人／二十人 SFU、封包擷取、simulcast、500 kbps 下的音訊表現與會議成員離開觸發的 MLS 換鑰仍待驗證。
- Safari、iOS、Firefox、企業網路 TURN、自架與託管 SFU 的 CPU／頻寬／費用尚未量測。這批結果不足以決定預設 `MediaRelay` adapter。
