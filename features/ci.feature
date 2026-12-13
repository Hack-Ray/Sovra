# language: zh-TW
功能: Pull request 的 Rust workspace 檢查

  場景: Pull request 執行 CI
    假如有人向 Sovra 提出 pull request
    當 GitHub Actions 執行 CI
    那麼應檢查整個 workspace 的 Rust 格式、Clippy 與測試
    而且任一檢查失敗時 CI 應標示失敗

  場景: CI 以唯讀權限執行
    假如 GitHub Actions 啟動 pull request 的 CI
    那麼工作流程的儲存庫權限應為 contents: read
    而且工作流程不應引用 repository secrets
