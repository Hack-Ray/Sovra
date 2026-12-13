# language: zh-TW
功能: 每個群組每個 epoch 只接受一個 commit
  為了讓所有成員的群組狀態一致
  伺服器的 sequencer 對每個群組的 epoch 做 compare-and-set

  場景: 同一個 epoch 的第二個 commit 被拒絕
    假如 群組 "G" 目前在 epoch 0
    當 裝置 "A" 送出在 epoch 0 做的 commit
    而且 裝置 "B" 送出在 epoch 0 做的 commit
    那麼 裝置 "A" 的 commit 被接受，群組進入 epoch 1
    而且 裝置 "B" 收到衝突回應，內容是目前 epoch 為 1

  場景: 不存在的群組
    當 裝置 "A" 對群組 "X" 送出 commit
    那麼 回應為「群組不存在」
