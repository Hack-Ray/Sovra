# language: zh-TW
功能: 通話媒體在端點加密

  # 從 experiments/calls-sframe 執行 npm --prefix browser test -- --protocol-only
  場景: 瀏覽器 WASM 驗證 SFrame 框架
    假如瀏覽器載入 SFrame WASM
    當同一軌道連續加密相同測試資料
    那麼兩次加密結果不同
    而且正確金鑰可以還原測試資料
    而且錯誤金鑰無法解密框架

  @pending
  場景: 兩人直接通話
    假如兩個瀏覽器端點使用本機測試音視訊
    當端點透過 WebRTC 編碼轉換以 SFrame 加密和解密資料
    那麼接收端成功解碼影音
    而且兩個端點的連線不經 SFU

  @pending
  場景: 五人視訊的 SFU 只接觸加密框架
    假如五個端點透過 SFU 通話
    當擷取 SFU 轉送的編碼框架
    那麼 SFU 無法將框架解碼成畫面

  @pending
  場景: 低頻寬時優先保留聲音
    假如接收者的可用頻寬降到 500 kbps
    當 SFU 選擇轉送的 simulcast 層
    那麼接收者收到低畫質影片且音訊不中斷

  @pending
  場景: 成員離開後無法解密新的框架
    假如會議成員離開
    當其餘成員輪換會議金鑰
    那麼離開的成員無法解密輪換後的影音
