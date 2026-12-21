# language: zh-TW
功能: 優先使用 WebTransport，連線失敗時退回 WebSocket
  場景: 網路允許 UDP 443
    假如 網路允許 UDP 443
    當 用戶端連線至 gateway
    那麼 用戶端以 WebTransport 雙向收送訊框

  場景: 網路封鎖 UDP
    假如 UDP 被阻擋而 WebTransport 交握沒有回應
    當 用戶端連線至 gateway
    那麼 用戶端在 3 秒內改用 WebSocket 並能雙向收送訊框
    而且 退回紀錄只有逾時原因

  場景: 連線中切換網路
    假如 用戶端已透過 WebTransport 收到並確認第一則訊息
    當 用戶端切換網路導致連線中斷，期間有第二則訊息送達
    那麼 用戶端重連後從已確認的游標續傳並收到第二則訊息

  場景: WebSocket 退回可接收完整待確認視窗
    假如 瀏覽器的串流沒有非同步迭代器且 WebTransport 無法連線
    當 用戶端連線至 gateway
    那麼 用戶端以一條 WebSocket 連線接收 256 則積壓訊息與回應
