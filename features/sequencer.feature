# language: zh-TW
功能: 每個群組每個 epoch 只接受一個 commit
  接受 commit 時一併更新群組名單，寄件時由伺服器查詢收件裝置

  場景大綱: 同一個 epoch 的第二個 commit 被拒絕
    假如使用 <後端> sequencer
    而且群組 "G" 目前在 epoch 0
    當裝置 "A" 送出在 epoch 0 做的 commit
    而且裝置 "B" 送出在 epoch 0 做的 commit
    那麼裝置 "A" 的 commit 被接受，群組進入 epoch 1
    而且裝置 "B" 收到衝突回應，內容是目前 epoch 為 1
    當裝置 "B" 送出在 epoch 1 做的 commit
    那麼裝置 "B" 的 commit 被接受，群組進入 epoch 2

    例子:
      | 後端   |
      | 記憶體 |
      | SQLite |

  場景: 兩個 SQLite 連線同時提交同一個 epoch
    假如兩個 SQLite 連線共用同一個 epoch 0 群組
    當兩個連線各送出一筆在 epoch 0 建立的 commit
    那麼只有一筆 commit 成功，另一筆看到目前 epoch 為 1

  場景大綱: 不存在的群組
    假如使用 <後端> sequencer
    當裝置 "A" 對群組 "X" 送出 commit
    那麼回應為「群組不存在」

    例子:
      | 後端   |
      | 記憶體 |
      | SQLite |

  場景大綱: 接受 commit 後只有群組成員可以寄件
    假如使用 <後端> sequencer
    而且群組 "G" 目前在 epoch 0
    當裝置 "A" 送出移除 "B" 並加入 "C" 的 commit
    那麼裝置 "A" 的 commit 被接受，群組進入 epoch 1
    而且裝置 "B" 無法寄件
    而且裝置 "C" 的收件名單只有 "A"

    例子:
      | 後端   |
      | 記憶體 |
      | SQLite |

  場景大綱: 超過群組名單上限不會推進 epoch
    假如使用 <後端> sequencer
    而且群組 "G" 目前在 epoch 0
    當裝置 "A" 送出增加第三個成員的 commit
    那麼該 commit 超過群組名單上限
    當裝置 "B" 送出在 epoch 0 做的 commit
    那麼裝置 "B" 的 commit 被接受，群組進入 epoch 1

    例子:
      | 後端   |
      | 記憶體 |
      | SQLite |


  場景大綱: 未註冊裝置不能透過 commit 加入
    假如使用 <後端> sequencer
    而且群組 "G" 目前在 epoch 0
    當裝置 "A" 送出移除 "B" 並加入 "Z" 的 commit
    那麼裝置 "A" 的 commit 因為新裝置尚未註冊而被拒
    而且裝置 "B" 的收件名單只有 "A"
    當裝置 "B" 送出在 epoch 0 做的 commit
    那麼裝置 "B" 的 commit 被接受，群組進入 epoch 1

    例子:
      | 後端   |
      | 記憶體 |
      | SQLite |

  場景: 經目錄核准的裝置可以加入群組，撤銷後不能再加入
    假如 伺服器的裝置目錄有一台根裝置和一台已核准的裝置
    那麼 兩台裝置可以一起建立群組
    當 撤銷已核准的裝置
    那麼 新的群組無法再加入該裝置

  場景: leaf 登錄失敗時不保存裝置紀錄
    假如 新裝置的識別在 leaf 登錄表已被占用
    當 根裝置核准該新裝置
    那麼 目錄拒絕且裝置紀錄維持原狀

  場景: 撤銷的裝置不能對既有群組送出 commit
    假如 伺服器的裝置目錄有一台根裝置和一台已核准的裝置
    那麼 兩台裝置可以一起建立群組
    當 撤銷已核准的裝置
    那麼 該裝置對既有群組送出的 commit 被拒絕且 epoch 不變

  場景: 其他成員仍可移除撤銷的裝置
    假如 伺服器的裝置目錄有一台根裝置和一台已核准的裝置
    那麼 兩台裝置可以一起建立群組
    當 撤銷已核准的裝置
    那麼 根裝置可以送出移除該裝置的 commit
