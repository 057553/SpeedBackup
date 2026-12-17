# 架構與資料格式

[返回首頁](../README.md) · [使用指南](USER_GUIDE.md) · [設定參考](CONFIGURATION.md) · [常見問題](FAQ.md) · [架構說明](ARCHITECTURE.md)

## 介面與後端語言

介面與通知採用 Java 轉換，Rust 後端使用內建詞庫。兩者沿用 OpenCC 的 `s2twp` 和 `tw2sp` 設定，詞庫版本見 `third_party/opencc-phrases/upstream.json`。切換語言不需要改寫腳本，既有日誌、路徑、帳密及使用者設定值保留原文。建置時會檢查詞組索引及轉換測試資料。

## 後端職責

Rust 負責設定檔的字面值解析、舊欄位遷移與原子保存、遠端地址追蹤與帳密重填協調，以及診斷 tar 的鎖定和原子更新。Dex 負責 Android 通知的文字、進度校正、節流與通知分類。APK 透過 speednative 啟動控制台。controller.rs 管理備份、還原、遠端傳輸、工作租約與結束清理。既有 conf、帳密重試／返回、地址記憶及單一診斷包的操作方式不變。

## 遠端帳密與診斷

WebDAV 回傳 401 或 SMB 明確認證拒絕時，前台操作會開啟帳號、密碼重填頁。按「儲存並重試」更新該連線的備份設定，再重試連線預檢；按「返回」停止本次操作。權限、路徑與網路錯誤分開處理，不會自動重播上傳或刪除。背景模式需回到設定修正帳密。

同一工作服務階段共用一份 `speed_debug_session_*.tar`，包內使用單一根目錄及連續日誌，不再為每次操作保留獨立 run 子目錄。快照與重試避免重複併入，JSON 保留最新有效內容及歷史索引。關閉 APK 後接回仍屬同一階段；結束服務後重新啟動才建立新包。每次安全收尾原子更新歸檔，失敗保留原歸檔與待合併日誌。

## 功能特色

| 功能 | 說明 |
|------|------|
| 應用數據備份 | 備份應用資料、APK、Split APK、user / user_de / data / OBB 等資料 |
| 應用恢復 | 支援批量與單 App 恢復，核對檔案與 AppState；受系統限制的項目會分開顯示 |
| Play 安裝者身分 | 目標使用者的 Play 商店可用且通過檢查時優先使用其身分安裝；否則使用普通安裝，不保證 Play 授權或認證 |
| 應用列表 | Dex 提供新鮮完整已安裝集合，Rust 一次合併、清理、排序與驗證，保留註解及既有已安裝系統 App |
| SSAID 備份與恢復 | 支援備份與恢復 Android SSAID，協助保留依賴此識別碼的應用狀態，不保證免登入 |
| 權限與 AppOps | 支援運行時權限、AppOps、特殊存取、電池策略等狀態備份與恢復 |
| AppState metadata bundle | 新版 metadata 統一彙總為根層 `app_details_bundle.tar.zst`，遠端同步與下載以 bundle 為準 |
| 本地舊 JSON 恢復相容 | 本地既有舊備份的 `app_details.json` 可在恢復時轉換為新版 AppState restore record |
| Split APK | 支援多 split APK 備份與恢復 |
| OBB 數據包 | 可選備份外部 OBB 數據，如大型遊戲資料包 |
| Wi-Fi 備份 | 支援 Wi-Fi 設定備份與恢復 |
| 自定義資料夾 | 可備份與恢復 DCIM、Download、Music 等任意自定義目錄 |
| 壓縮方式 | 支援 `zstd` 壓縮與 `tar` 僅打包 |
| 增量備份 | 多維度比對版本、資料大小、權限、SSAID、AppState，無變化則跳過 |
| 全量 fast-skip | 本地 / WebDAV / SMB 全部無變化時可整批折疊跳過，不進逐 App 主流程 |
| 遠端備份 | 支援 WebDAV / SMB 備份、下載、恢復、列表與健康檢查 |
| 流式備份／恢復 | 不先暫存完整資料壓縮包；仍需 metadata、日誌與恢復後資料的空間 |
| 遠端已卸載應用清理 | 比對本機已安裝套件與遠端備份，列出候選並確認後刪除；資訊不足不直接判為可刪除 |
| 統一備份統計 | 彙總逐項、每個 App 與整輪結果，分開核對預估與實際大小；跳過不計本輪實際量，APK 僅重打包才計入 |
| 恢復檔案核對 | 依備份包清單核對落地檔案、目錄、大小與連結；不包含逐檔內容雜湊及完整 SELinux／ACL 驗證 |
| 事件等待與進程穩定檢查 | 使用 `eventwait` / `procwait` 輔助遠端串流等待、備份前穩定等待與恢復守護收尾 |
| 遠端預掃 | 遠端備份前批量取得遠端列表與 metadata 狀態，降低主循環網路開銷 |
| 遠端 metadata 健康檢查 | 遠端 `app_details_bundle.tar.zst` 缺失、損壞或內容不完整會明確提示，不靜默忽略 |
| 遠端串流測速 | 依目前設定進行 SMB／WebDAV 5 GiB 上傳及下載，不在手機建立大型測速檔 |
| SMB 掃描 | 自動掃描區網 SMB 主機與 share，免手動找 IP |
| WebDAV 相容 | 支援逐層建目錄、PUT/MOVE/STAT/GET 校驗、404 非致命判斷等 WebDAV 相容處理 |
| 日誌與 debug 包 | 集中生成 speed_debug 診斷包，成功封存後保留最新 10 份（使用中封存檔暫不刪除）；本地入口旁不再建立 log 鏡像 |
| 後台執行 | 支援後台執行模式，log 持續刷新 |
| 狀態通知 | 支援備份 / 恢復進度與結果通知 |
| 多用戶支援 | 支援 user 0、999 等多用戶環境，可指定或自動選擇用戶 |
| 設定檔自動修補 | 升級時可轉換舊版 conf，並補齊備份設定缺少的欄位，不需手動重寫 |
| 自動更新 | App 從 GitHub Releases 查詢新版，以 Android DownloadManager 下載 APK，核對套件、版本及簽章後，等待後端完成收尾再安裝。新版首次啟動時從已安裝 APK 部署內嵌工具。 |
| 完整性檢查 | 發版時核對內嵌工具的 SHA-256。手機從簽名 APK 部署工具。備份與還原另有壓縮包、遠端大小及還原清單檢查。 |
| 啟動自我檢測 | 由 Rust 控制器檢查執行環境與必要能力 |
| 單一原生工具 | 八個 Rust 工具整合為 `speednative`，啟動後建立原名稱軟連結 |

## 目錄結構

完整發行包解壓後的主要檔案如下；原始碼包的目錄配置不同。

```text
SpeedBackup/
├── tools/
│   ├── speednative         # Rust 控制台、工作協調及原生工具
│   ├── zstd                # 壓縮
│   ├── tar                 # 封存
│   ├── smbclient           # SMB 傳輸
│   ├── classes.dex         # Android 系統操作與遠端傳輸
│   └── soc.json            # 處理器資料庫
└── backup_settings.json    # 初始設定
```

啟動時會在 `/data/.speedbackup/tools/` 釋放工具，並把 `cgfreezer`、`eventwait`、`filewatch`、`netwatch`、`procwait`、`speedscan`、`uidexec`、`unixsock` 建立為指向 `speednative` 的軟連結。原有呼叫名稱保留，不必自行在手機共享儲存空間建立連結。

內嵌工具由 APK 統一部署及更新。

舊備份可能包含 `backup.sh`、`recover.sh` 或 `upload.sh`。目前由 App 呼叫本機工具執行操作，遠端目錄只需保存備份資料及中繼資料。

## APK 安裝策略與恢復安全

- 目標 Android 使用者的 Play 商店存在、啟用且身分可確認時，優先使用 Play 安裝者身分，不依 JSON 原始 installer 分流。資料目錄或靜默安裝權限不足時不切換 Play UID；沒有可用 Play 身分則使用普通 PM 安裝。
- Play 混合 session 由每 App 一次的 Rust 協調器執行：以 Play UID 建立／提交，root 寫入 APK。系統 PM 仍有子程序成本；不是 Java 安裝器，也不是整批常駐安裝 worker。
- 不再需要 `!play`；舊恢復清單前綴只作相容性處理。JSON 安裝來源欄位仍可用於診斷，不是本次選擇路徑的依據。此功能不保證 `packageSource=STORE`、Play 授權、免登入或完整性認證。
- 保留路徑、owner、UID/GID、檔案描述符、逾時與 commit guard 檢查。提交結果不明會回報狀態 75，封鎖本輪同使用者／套件重試及其資料／AppState 恢復；只有明確失敗才可依既有政策回退。重新開啟 SpeedBackup 前先確認前次 session 結果。
- 提交期間可能暫時停用 Android BackupManager 的全域自動還原，再依日誌恢復；同一窗口內其他來源的安裝也可能受影響，並非單一 App 隔離開關。
- 內部資料依目前套件 UID／seInfo 修復 ownership 與 SELinux；外部 data／obb 另走 Android 儲存政策。終端宿主與無法安全停止的 App 仍受保護；從 Termux 自身執行時不恢復其宿主資料。
- 直接串流恢復會改動目標資料，沒有整批回滾；失敗可能已有部分內容寫入。請保留獨立備份，勿把「來源預檢通過」當成恢復一定成功。

## AppState metadata bundle

新版 AppState metadata 以備份根目錄的 `app_details_bundle.tar.zst` 為主，不再把遠端逐 App `app_details.json` 作為上傳／遠端下載 的 metadata 同步主路徑。

### 產生與上傳

遠端備份流程會彙總根層 `app_details_bundle.tar.zst`。使用「單獨上傳當前備份」時，腳本會先掃描本地備份目錄內的：

```text
<App目錄>/app_details.json
```

並重新彙總成：

```text
app_details_bundle.tar.zst
```

然後再上傳到遠端根層。「單獨上傳當前備份」的清單會過濾逐 App `app_details.json`，metadata 只同步 bundle。

### 下載與解包

遠端非串流恢復的下載階段會要求遠端根層存在：

```text
app_details_bundle.tar.zst
```

下載成功後，後端會在本地備份根目錄同級解包，恢復成：

```text
<App目錄>/app_details.json
```

如果遠端缺少 `app_details_bundle.tar.zst`，遠端下載會中止；不再 fallback 到遠端逐 App `app_details.json`。

## 本地舊版 JSON 恢復相容

本地既有舊備份仍可在恢復時讀取逐 App `app_details.json`。若舊 JSON 沒有新版 `app_state` 欄位，但仍保留：

```text
permissions
battery_settings
Ssaid
installer / install_diagnostics
apk_version
PackageName
user / user_de / data Size
```

後端會在恢復時嘗試轉換為新版 AppState restore record，等效於：

```text
sourceFormat=legacy-app-details-migrated
recordType=snapshot
schemaVersion=2
```

舊 JSON 已有的 SSAID、權限、AppOps、電池策略會盡量恢復；安裝來源紀錄保留作診斷，APK 依現行 Play 優先策略安裝。舊 JSON 本來沒有的新欄位則無法憑空補出。

> 注意：此相容僅針對本地既有舊備份恢復。新版上傳／遠端下載 的遠端同步流程採 `app_details_bundle.tar.zst` bundle-only，不再使用遠端逐 App `app_details.json` 作為 metadata 主路徑。

## AppState / Dex 功能

`classes.dex` 透過 Android Framework 執行系統操作。目前主要負責：

- AppState snapshot / restore / verify
- SSAID 備份與恢復輔助
- 運行時權限、AppOps、特殊存取、電池策略狀態處理
- 安裝來源診斷、目標使用者的 Play 身分及安裝條件查詢
- 批次取得 App 名稱、包名、版本、split 資訊與安裝後狀態
- WebDAV 連線、相對路徑檢查與傳輸服務
- SMB 主機與 share 掃描輔助
- 通知批量更新
- 權限 / AppOps / 特殊存取中文語意輸出
- 查詢預設桌面、輸入法、電話、簡訊、瀏覽器與助理
- 查詢儲存空間與媒體路徑
- 內建設備型號資料庫，release 內不再需要外置 `tools/Device_List`

Rust 原生工具負責應用列表、JSON、備份計畫、統計、受保護的檔案操作及每 App 安裝 session 協調；Dex 負責 Android 狀態、儲存政策及相關傳輸能力。檔案列舉改由原生程式處理。AppState／SSAID 的恢復與驗證由 Dex 直接產生分類摘要，供後端判定結果。

啟動時由 Rust 控制器檢查工具能力。CI 直接比對 Rust 宣告與能力合約，裝置測試另驗證 Dex 回執。

**自檢通過不等於完成一輪真實備份與恢復。** `partial` 可能表示有警告或核驗不完整，請看原因；受廠商限制、資料不符與執行失敗也不能視為同一種結果。
