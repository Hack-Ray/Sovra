# OpenMLS 瀏覽器驗證

兩個裝置在瀏覽器的 SharedWorker 中建立 MLS 群組，透過 loopback 中繼交換 KeyPackage、Welcome、加密訊息和更新 commit。同一瀏覽器設定檔下的分頁共用 worker，裝置操作依序執行。中繼以二進位封包轉交，應用訊息的加解密與私鑰均留在瀏覽器。

## 建置和執行

在此目錄使用 Rust stable、Python 3、Playwright 與 Chromium。wasm-bindgen CLI 的版本須與 Cargo.lock 一致，目前為 0.2.130。

```shell
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
cargo build --release --target wasm32-unknown-unknown --locked
wasm-bindgen --target web --out-dir web/pkg --out-name mls \
  target/wasm32-unknown-unknown/release/sovra_openmls_wasm.wasm
python -m pip install playwright==1.62.0
python -m playwright install chromium
python browser_test.py
```

若要指定已有的 Chromium 執行檔，設定 `CHROMIUM_EXECUTABLE`。測試未設定此變數時會使用 Playwright 安裝的 Chromium。

也可執行 `python relay.py`，在不同瀏覽器設定檔分別開啟 `http://127.0.0.1:8765/?device=alice` 與 `http://127.0.0.1:8765/?device=bob`。先在 Bob 發布 KeyPackage，再由 Alice 建立群組，最後由 Bob 加入。可來回收送訊息，並從 Alice 發出更新 commit，再由 Bob 套用。

## 驗證結果

在 Linux headless Chromium 158.0.8127.0 上，40 次雙向傳訊通過。兩端套用一次更新 commit 後仍可傳訊，同一裝置兩分頁同時發訊也都能解密。接收端拒絕重播封包。測試比對了中繼收到的應用封包，確認測試明文未出現在封包內容中。

| 指標 | 本次量測 |
| --- | --- |
| WASM 大小 | 1,259,001 bytes |
| gzip 大小 | 400,456 bytes |
| WASM 初始化 | 19.4 ms、21.9 ms |
| 加密中位數 | 0.3 ms |
| 解密中位數 | 0.4 ms |

初始化時間包含 loopback 載入與實例化。加解密時間不含中繼請求，取自 40 次短訊息傳輸。這些數值僅代表本次本機測試。

## 驗證範圍

- 已驗證 Linux Chromium。Safari 仍待實機驗證。
- 中繼是 loopback 測試替身。正式 gateway、裝置與 KeyPackage 信任驗證、ACK、重送與斷線續傳尚未接入。中繼未提供存取控制，僅供本機測試。
- MLS 狀態保存在 SharedWorker 記憶體內。頁面會請求 `navigator.storage.persist()`，原型尚未將 MLS 狀態寫入持久儲存。worker 終止後需重新建群。
