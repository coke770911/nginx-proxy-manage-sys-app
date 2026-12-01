# Nginx HA Proxy Manager

目前版本：**v1.1.9**

反向代理伺服器節點管理系統（控制層）。管理員於網頁維護「網域 → 後端」規則與憑證，按下「一鍵同步部署」後，後端以 SSH/SFTP 平行推送到兩台 Ubuntu（26.04 / 24.04）Nginx，**兩台 `nginx -t` 都通過才 reload，任一失敗自動回滾**。

## 主要功能

```
          ① 查詢網域（例 portal.example.edu.tw）
使用者 ─────────────────────────────→ DNS 伺服器
   ↑    ② 回覆 A 記錄 = F5 VIP            │
   └─────────────────────────────────────┘
   │
   │ ③ HTTPS 連線到 F5 VIP
   ▼
  F5 ──→ Nginx 節點 ×2 ──HTTP──→ 後端伺服器（可多台負載平衡）
          │ ④ SSL 卸載
          │ ⑤ IP 限制（全域黑名單 → 網域只允許 / 拒絕清單）
          │ ⑥ WAF（ModSecurity + OWASP CRS）
          ↑
  本系統：集中管理規則、憑證、WAF 與 IP 限制，一鍵同步部署
```

- 所有經本系統代理的網域，DNS A 記錄都指向同一個 F5 VIP；F5 與 Nginx 再依 SNI / Host 分辨網域。網域改由本系統代理時，把 A 記錄從原本的後端 IP 改成 F5 VIP 即可（改之前先做「切換前檢查」）。
- 完整系統說明（架構、功能、安裝、操作、安全設計、問題排查）見 [`docs/系統說明書.md`](docs/系統說明書.md)，已去除敏感資訊。

| 功能 | 重點 |
|---|---|
| 反向代理與 SSL 卸載 | 網域對應後端、TLS 1.2/1.3、HTTP/2、強制 HTTPS、維護中頁面 |
| SSL 憑證集中管理 | PEM / PFX 上傳、自動驗證與排憑證鏈、到期提醒 |
| 負載平衡 | 多台後端、權重、備援、Cookie 固定 |
| WAF 網站防火牆 | 偵測 / 阻擋、排除規則、依網域查看事件 |
| **IP 存取控制** | **全域黑名單、網域只允許 / 拒絕清單、IP 群組、WAF Log 一鍵封鎖** |

### 1. 反向代理與 SSL 卸載

- 每個「來源網域」對應一組後端主機，由兩台 Nginx 節點代理；後端不需安裝憑證，只要提供 HTTP。
- HTTPS 加解密在 Nginx 節點完成（SSL Offloading）：TLS 1.2 / 1.3、HTTP/2、Session Cache，關閉 Session Ticket。
- 可設定強制 HTTPS（HTTP 301 轉址）、WebSocket、上傳大小上限，並帶入 `X-Forwarded-For` / `X-Forwarded-Proto` / `X-Real-IP` 等標頭，後端可得知原始協定與來源。
- 規則可一鍵切換「維護中頁面」（HTTP 503），也可從節點測試後端是否連得上。
- 一條規則可加上**網域別名**（例 `www.xxx`、舊網域），共用同一組後端與設定。
- 支援 CSV 批次匯入 / 匯出、網域或 IP 搜尋。

### 2. SSL 憑證集中管理

- 憑證只在本系統上傳一次，部署時自動推送到所有節點，不必逐台登入更換。
- 支援 PEM（憑證 + 私鑰）與 PFX 上傳；自動驗證公私鑰是否相符、排好完整憑證鏈（Fullchain），並解析涵蓋網域（SAN）與到期日。
- 清單顯示剩餘天數，60 / 30 / 14 天內分別以藍 / 橘 / 紅標示；續約時直接更新同一張憑證，所有綁定的網域一起換新。
- 新增規則或 CSV 匯入時可自動挑選涵蓋該網域、到期日最晚的憑證；仍被規則使用的憑證無法刪除。
- 私鑰不寫入操作紀錄，也不會出現在 API 回應中。

### 3. 負載平衡

- 一條規則可設定多台後端，寫入 Nginx `upstream`；每台可設權重、備援（平時不分流）或暫時停用。
- 分配方式：輪流、最少連線、依 Cookie 固定（適用需要 Session 的系統）。
- 後端故障自動排除（連續 3 次失敗暫停 10 秒），請求失敗時自動改送下一台。
- 前端由 F5 分流到兩台 Nginx 節點，形成「F5 → 雙 Nginx → 多台後端」兩層高可用架構。

### 4. WAF 網站防火牆

- 節點上的 ModSecurity v3 + OWASP 核心規則集（CRS），在 Nginx 解開 SSL 後檢查請求，擋 SQL 注入、XSS、路徑穿越、掃描器等攻擊。
- 每個網域可設 關閉 / 僅偵測 / 阻擋，並可排除誤判的規則 ID；全域設定嚴格程度與阻擋門檻，都在管理介面完成、一鍵部署。
- WAF 事件可在管理介面依節點、依網域查看（`waf-<網域>.log`），列出命中的規則代碼與真實來源 IP，方便找出誤判。
- 節點卡片顯示 OS、nginx、ModSecurity、OWASP CRS 版本與模組安裝狀態。

### 5. IP 存取控制

- **全域黑名單**：清單內的 IP / 網段連任何網域都回 403。
- **網域層級**：每個網域可設 不限制 / 只允許清單 / 拒絕清單（例：後台只開放校內網段）。
- 支援 IPv4 / IPv6 與 CIDR；被擋時回 403 頁面並顯示對方 IP，不會進 WAF、也不會送到後端。
- **IP 群組**：把常用網段取名（例 `@校內網段`），網域清單與黑名單直接引用，改一次全部生效。
- **WAF Log 一鍵封鎖**：在 WAF 事件每行行首按「封鎖」，把來源 IP（或 /24 網段）加入全域黑名單或該網域的拒絕清單。
- 判斷在 WAF 與轉送之前，以 F5 傳來的真實來源 IP 比對；`/f5-health-check` 一律放行，不影響 F5 健康檢查。

詳細設定請見下方「負載平衡」「網域規則匯入 / 匯出」「WAF 網站防火牆」「IP 存取控制」等章節。

## 目錄結構

```
├─ CLAUDE.md                    代理規則（版號、README、安全規範）
├─ VERSION                      版號唯一來源（由 npm run release 維護）
├─ scripts/                     version.js 版號規則、release.js 發佈腳本
├─ .githooks/                   pre-commit（檢查 README）、pre-push（檢查版號 tag）
├─ ecosystem.config.js          PM2 設定檔（單一執行個體，Log 輸出到 logs/）
├─ database/schema.sql          SQL Server DDL（8 張資料表，可重複執行並自動轉換舊資料）+ 兩台節點範例資料
├─ backend/                     Node.js + Express + Sequelize(mssql) + JWT
│  ├─ public/                   前端編譯產物（frontend npm run build 自動輸出，不進版控）
│  └─ src/
│     ├─ app.js                 進入點（JWT 驗證、靜態檔、健康檢查排程，單一 port）
│     ├─ config/ db/ models/    設定、連線、8 張資料表 Model
│     ├─ routes/authRoutes.js   登入 API、JWT 驗證中介層、登入失敗鎖定
│     ├─ routes/proxyRoutes.js  REST API + SSE 即時 Log + 操作紀錄查詢
│     ├─ routes/accountRoutes.js 帳號管理 API
│     └─ services/
│        ├─ portalAuth.js       校內 portal 認證 REST API：帳密驗證、姓名 / 單位查詢（userDataConnect）
│        ├─ captchaService.js   登入圖片驗證碼（四碼數字 PNG，一次性、3 分鐘到期）
│        ├─ applicant.js        網域名稱申請單欄位（整理與格式驗證）
│        ├─ nodeOpsService.js   節點遠端重開機、更新套件（背景執行、讀取進度）
│        ├─ accountService.js   可登入名單（資料庫帳號 + .env 特權帳號）
│        ├─ auditService.js     系統操作紀錄寫入（不含密碼 / 私鑰）
│        ├─ certService.js      憑證解析 / 公私鑰比對 / PFX 轉檔
│        ├─ nginxTemplate.js    .conf 生成器（upstream 負載平衡、欄位白名單驗證、503 維護頁、502 / 504 / 404 柴犬頁）
│        ├─ sshSession.js       SSH+SFTP 連線封裝（可驗證主機金鑰）
│        ├─ deployService.js    雙機兩階段部署與回滾引擎
│        ├─ backendProbe.js     從節點測試後端連線（TCP + HTTP 狀態碼）
│        ├─ cutoverCheck.js     切換前檢查：模擬 DNS 改指 F5 VIP 後的連線結果（唯讀）
│        ├─ nodeLogService.js   讀取節點 Nginx access / error Log（唯讀、白名單）
│        ├─ wafService.js       WAF 設定產生（ModSecurity 主規則檔、各網域開關）與白名單驗證、節點模組檢查
│        ├─ wafSettingsService.js WAF 全域設定讀寫（WafSettings）
│        ├─ ipAccessService.js  IP 存取控制：位址 / 網段驗證與正規化、geo 對照表與 server 判斷產生
│        ├─ ipAccessSettingsService.js 全域 IP 黑名單讀寫（IpAccessSettings）
│        ├─ ipGroupService.js   IP 群組（IpGroups）：新增 / 修改 / 刪除、引用檢查、部署時展開
│        ├─ ruleImport.js       網域規則 CSV 匯入解析、格式檢查、重複比對與匯出
│        └─ healthService.js    節點燈號（SSH + nginx active）與 CPU / RAM / 硬碟使用率
├─ frontend/                    Vue 3 + Vite + Element Plus（views/Login.vue、views/Dashboard.vue、theme.js 淺色／深色主題）
├─ docs/                        系統說明書（去識別化，可對外提供）、節點建置操作手冊、WAF 防護操作手冊
└─ .claude/skills/              Claude 技能：deploy-nginx-node（建節點）、nginx-node-ops（節點維運）、nginx-waf（WAF 安裝與維運）
```

## 快速開始

```bash
# 1. 建資料庫（SSMS 或 sqlcmd 執行）
sqlcmd -S <host> -U sa -i database/schema.sql   # 可重複執行；舊版升級時再跑一次即可補上新資料表

# 2. 設定（Windows：copy backend\.env.example backend\.env）
cp backend/.env.example backend/.env
#    必填：DB_*、JWT_SECRET、ADMIN_ACCOUNTS、AUTH_API_URL、AUTH_API_KEY、SSH_KEY_PATH

# 3. 安裝、編譯前端、啟動（皆在專案根目錄執行）
npm run install:all                  # 安裝 backend 與 frontend 相依套件
npm run build                        # 前端編譯，輸出到 backend/public
npm start                            # 啟動後端：http://localhost:3000（前端與 API 同一個 port）
```

- 系統**只有後端一個 port**（`PORT`，預設 3000）：前端編譯結果放在 `backend/public`，由 Express 直接提供，不再使用 Vite 開發伺服器。
- 修改前端時可在 `frontend` 執行 `npm run watch`，存檔即自動重新編譯到 `backend/public`，重新整理瀏覽器即可。
- 控制層主機需安裝 openssl（PFX 轉檔用）。

## 正式環境部署（Windows Server 2022 + PM2）

**需要安裝**

| 項目 | 用途 / 說明 |
|---|---|
| Node.js LTS（22 或 24，x64） | 執行後端；最低需求 18.17 |
| PM2：`npm i -g pm2` | 常駐、異常自動重啟、Log |
| pm2-installer 或 NSSM | `pm2 startup` 不支援 Windows，需用這類工具把 PM2 註冊成 Windows 服務，開機自動啟動 |
| OpenSSL | 上傳 PFX 憑證時拆解用，`openssl` 必須在**系統** PATH（Win64 OpenSSL，或 Git for Windows 內附的 `C:\Program Files\Git\usr\bin`） |
| pm2-logrotate（建議）：`pm2 install pm2-logrotate` | 自動切割 Log |

不需要 Visual Studio Build Tools 或 Python（`ssh2` 的 `cpu-features` 為選用原生模組，編譯失敗不影響功能），也不需要 SQL Server 驅動程式（`tedious` 為純 JavaScript）。

**啟動**

```bash
npm run install:all
npm run build
pm2 start ecosystem.config.js
pm2 save          # 記住程序清單，服務重啟後自動還原
```

常用指令：`pm2 status`、`pm2 logs nginx-ha-proxy-manager`、`pm2 restart nginx-ha-proxy-manager`（修改 `.env` 或更新程式後執行）。Log 檔在專案的 `logs/out.log`、`logs/error.log`。

**注意事項**

- **只能跑 1 個執行個體**（`ecosystem.config.js` 已設定 fork 模式，請勿改成 cluster）：部署鎖、登入失敗鎖定、SSE 即時 Log、節點資源數據都存在記憶體。
- **服務帳號權限**：以服務執行時（pm2-installer 預設 Local Service），`openssl` 要在系統 PATH；`SSH_KEY_PATH` 私鑰檔與 `backend\.env` 要讓服務帳號讀得到，並以 NTFS 權限限制只有系統管理員與服務帳號可讀（例如私鑰放 `C:\ProgramData\nginx-ha-manager\keys\`）。
- **HTTPS**：建議以 IIS + URL Rewrite + ARR 套上憑證後轉給 `localhost:9050`（`TRUST_PROXY` 維持 `loopback`）；部署即時 Log 使用 SSE，需在 IIS 關閉回應緩衝（`responseBufferLimit="0"`），否則 Log 會在部署結束才一次出現。不使用 IIS 時，需在 Windows 防火牆開放 `PORT` 輸入連線。
- **對外連線**：需能連到 SQL Server（1433）、兩台 Nginx 節點（SSH 22）與校內 portal 認證服務（HTTPS 443；本機對外 IP 須在認證服務的 IP 白名單內）。
- 連續啟動失敗 10 次（例如 `.env` 設定錯誤、資料庫連不上）PM2 會停止重啟，請用 `pm2 logs` 查看原因。

## 登入與權限（portal 認證 REST API + JWT）

登入條件需**同時**滿足：

1. 帳號在**可登入名單**內：`backend/.env` 的 `ADMIN_ACCOUNTS`（特權帳號，逗號分隔、不分大小寫）**加上**「帳號管理」分頁中新增且啟用的帳號。
2. 帳號密碼通過 `AUTH_API_URL` 指定的校內 portal 認證 REST API 驗證（本系統不保存任何密碼）：後端以 `POST` 送出 `{ Account, Password }`，Header 帶 `X-Auth-Key: <AUTH_API_KEY>`，回應 `Ok === true` 才算成功。

登入成功後，後端再以同一端點呼叫 `userDataConnect`（`{ Action: "userDataConnect", Account }`）取得**姓名與單位**，回傳前端並顯示於右上角（滑鼠移上可看完整單位）；查無資料（`NOT_FOUND`）或查詢失敗不影響登入，改顯示認證回應的 `DisplayName` 或帳號。姓名與單位一併放入 JWT，`GET /api/auth/me` 會回傳 `{ username, name, departments }`。

**帳號管理「姓名 / 單位」自動更新**：格式為「姓名 / 單位1、單位2」（上限 100 字）。
- 每次登入成功自動更新該帳號的「姓名 / 單位」：優先用 `userDataConnect`，查不到（例如認證服務回 `METHOD_NOT_ALLOWED`）時改用**帳密驗證 REST API 回應本身帶的姓名與單位**（相容 `DisplayName` / `Name`、`Department` / `Dept` / `Unit` 等欄位）；兩者都沒有時保留原內容，不會清空。認證回應的 `DisplayName` 為「單位 單位 姓名職稱」時，會拆成「姓名職稱 / 單位」（例：`王小明職員 / 圖書資訊處 校務系統組`），與欄位標題順序一致。登入時伺服器 log 會印出認證回應的欄位名稱（不含值）以利對照。
- 新增帳號時「姓名 / 單位」留空，會自動查詢帶入。
- 帳號管理工具列「同步姓名 / 單位」（需認證服務開放 `userDataConnect`；未開放時只能靠各帳號登入時更新）：逐一查詢所有帳號（含 .env 特權帳號，只需帳號、不需密碼）並更新，結果記入操作紀錄（`POST /api/accounts/sync-profiles`）。
- .env 特權帳號沒有資料表列，查到的姓名 / 單位只暫存在記憶體，後端重啟後待下次登入或同步再補上。
- 認證服務若限制呼叫來源，請在允許的主機（正式機）上操作；不允許時一律保留原值。

登入成功後後端簽發 JWT（HS256，`JWT_SECRET` 簽章，有效時間 `JWT_EXPIRES_IN`），前端存於 `sessionStorage`，之後所有 API 以 `Authorization: Bearer <token>` 驗證；SSE 即時 Log 因 EventSource 無法帶標頭，改以 `?token=` 傳遞。每次請求都會重新比對可登入名單：在「帳號管理」停用或刪除帳號後，該帳號下一次操作即失去權限；從 `ADMIN_ACCOUNTS` 移除則需重啟後端。部署紀錄的「操作者」會記錄登入帳號。

| 設定 | 說明 |
|---|---|
| `ADMIN_ACCOUNTS` | 特權帳號，例：`admin01,netops`；至少填一個，才能第一次登入並到「帳號管理」新增其他人 |
| `JWT_SECRET` | 至少 32 字元，未設定則後端拒絕啟動；更換後所有人需重新登入 |
| `JWT_EXPIRES_IN` | Token 有效時間，例：`30m`、`8h` |
| `LOGIN_MAX_FAILURES` / `LOGIN_LOCK_MINUTES` | 同一 IP + 帳號連續失敗次數上限與鎖定分鐘數 |
| `LOGIN_CAPTCHA` | 登入圖片驗證碼（四碼數字），預設 `true` |
| `LOGIN_FAIL_MIN_MS` | 登入失敗回應最短時間（毫秒，0–10000，預設 1500），另加隨機 0–300 ms |
| `AUTH_API_URL` | 認證服務 REST / JSON 端點（帳密驗證與 `userDataConnect` 共用），須為 http(s) 網址 |
| `AUTH_API_KEY` | 認證服務 API 金鑰（以 `X-Auth-Key` 標頭送出），向認證服務管理者索取；**只放在 `backend/.env`**，不寫入程式、文件或前端，也不會寫入 Log |
| `AUTH_API_TIMEOUT_MS` | 呼叫逾時毫秒數，1000–60000，預設 10000 |
| `AUTH_API_TLS_VERIFY` | 認證服務使用自簽憑證時設 `false`（預設 `true`） |
| `TRUST_PROXY` | 前方有反向代理時調整（預設 `loopback`），避免偽造 X-Forwarded-For 繞過登入鎖定 |

### 防帳號列舉與圖片驗證碼

- **圖片驗證碼**：登入畫面需輸入圖片中的**四碼數字**（點圖片或旁邊按鈕可換一張）。驗證碼由後端以 Node 內建 zlib 直接產生 PNG（點陣數字加傾斜、位移、干擾線與雜點，不需額外套件），答案只存在伺服器記憶體，回應只含隨機 id 與圖片。
  - 一次性使用：送出後不論對錯都作廢，3 分鐘到期（前端到期前自動換新）；驗證碼錯誤不計入帳號鎖定，密碼欄會保留。登入按 Enter 只會送出一次（v1.1.5 修正：先前 Enter 會同時觸發表單送出與按鍵事件而送兩次，第二次因驗證碼已用過回 400「驗證碼已失效」）；後端重啟會清空尚未使用的驗證碼，重新整理登入頁即可。
  - 驗證碼在帳號判斷與呼叫認證服務**之前**檢查，可擋住自動化大量嘗試，也不會替別人消耗認證服務的速率額度。
  - 同一 IP 每分鐘最多取得 30 張；後端重啟後未使用的驗證碼失效（重新整理即可）。
  - API：`GET /api/auth/config`（是否啟用）、`GET /api/auth/captcha` → `{ id, image, expiresIn }`；`POST /api/auth/login` 多帶 `captchaId`、`captcha`，錯誤時回 400 並帶 `captchaInvalid: true`。
- **相同訊息**：不在可登入名單、密碼錯誤、帳號不存在一律回 401「帳號或密碼錯誤，或無權限登入此系統」；不在名單的帳號不會送往認證服務，實際原因只寫入操作紀錄。
- **相同回應時間**：名單內帳號需呼叫認證服務、回應較慢，因此所有登入失敗回應至少延遲 `LOGIN_FAIL_MIN_MS`（另加隨機 0–300 ms），無法以時間差判斷帳號是否存在。
- **認證服務異常**：未設定網址或金鑰時，所有帳號一律回 503「尚未設定…」；執行中的服務錯誤（逾時、金鑰錯誤、IP 不在白名單、速率限制等）登入畫面只顯示「認證服務暫時無法使用」，詳細原因寫在後端 Log（`[auth]`）與操作紀錄。
- **鎖定**：依 IP + 帳號計算，存在與否的帳號行為一致。
- `AUTH_API_URL` 或 `AUTH_API_KEY` 未設定時後端仍可啟動，但啟動 Log 會以 `[auth]` 錯誤提示，登入時回 503「尚未設定認證服務 API 金鑰…」。
- 認證服務錯誤碼會轉為中文訊息寫入後端 Log 與操作紀錄的失敗原因（登入畫面只顯示一般訊息，見上方「防帳號列舉」）：

  | 認證服務 Code | 登入畫面訊息（摘要） | 本系統回應 |
  |---|---|---|
  | `INVALID_CREDENTIALS` | 帳號或密碼錯誤（與不在名單相同訊息，並計入登入失敗鎖定） | 401 |
  | `API_KEY_INVALID` | API 金鑰錯誤或未提供，請檢查 `AUTH_API_KEY` | 502 |
  | `IP_DENIED` / `PATH_MISMATCH` / `METHOD_NOT_ALLOWED` | 本機 IP 不在白名單 / 網址路徑不符 / 方法不允許 | 502 |
  | `RATE_LIMITED` | 請求過於頻繁，請稍後再試 | 429 |
  | `VENDOR_DISABLED` / `INTERNAL_ERROR` / `INVALID_REQUEST` | 服務已停用 / 服務內部錯誤 / 請求格式錯誤 | 502 |
  | 逾時、連線失敗、非 JSON 回應 | 認證服務逾時 / 無法連線 / 回應異常 | 502 |

- 舊版 SOAP 認證（`soapAuth.js` 與 `SOAP_*` 設定）已移除，升級時請自 `backend/.env` 刪除 `SOAP_*` 參數並補上 `AUTH_API_*`。

## 淺色 / 深色主題

- 登入頁右上角與管理頁標題列（登出鈕左側）有主題切換鈕（月亮 = 切到深色、太陽 = 切到淺色）。
- 第一次開啟時跟隨作業系統的淺色 / 深色設定；切換後記在瀏覽器 `localStorage`（鍵 `theme`），下次開啟沿用。
- 深色模式使用 Element Plus 內建深色變數（`html.dark`），自訂樣式一律改用 `var(--el-text-color-*)`、`var(--el-fill-color-*)` 等主題變數；新增樣式時請勿寫死灰階色碼，以免深色模式看不清。
- 列印的「網域名稱申請單」固定為白底黑字，不受主題影響。

## 帳號管理

「帳號管理」分頁維護可登入名單（資料表 `AdminAccounts`）：

- **新增帳號**後該帳號才能登入；帳號需與學校認證服務使用的帳號相同，可填姓名 / 單位與備註。
- 可**停用**或**刪除**帳號，立即生效（不需重啟）；不能停用或刪除自己目前登入的帳號。
- `.env` 的 `ADMIN_ACCOUNTS` 帳號一併列出並標示「.env 特權」，介面上唯讀，只能改 `.env` 後重啟。
- 顯示每個帳號的最後登入時間與建立者；新增、修改、刪除都會寫入操作紀錄。

## 操作紀錄

「操作紀錄」分頁（資料表 `AuditLogs`）記錄誰在何時、從哪個 IP 做了什麼：

| 動作 | 記錄內容 |
|---|---|
| 登入 / 登入失敗 | 帳號、來源 IP、失敗原因（密碼錯誤、不在可登入名單、暫時鎖定、認證服務錯誤） |
| 新增 / 刪除 | 網域規則、SSL 憑證、Nginx 節點、帳號當下的內容 |
| 修改 | 只列出有變動的欄位「舊值 → 新值」 |
| 憑證續約 | 新舊憑證的指紋、到期日、涵蓋網域 |
| 部署 | 對應的部署紀錄編號與結果 |
| 切換前檢查 | 檢查的網域、VIP，以及可切換 / 警告 / 不可切換 / 略過的筆數 |

- 可依關鍵字（帳號、對象、IP、內容）、動作、類別、日期區間查詢，並分頁顯示。
- **不記錄**密碼、PFX 密碼、私鑰與憑證內容；超過 300 字的欄位（例如自訂 Nginx 語法）會截斷。
- 紀錄寫入失敗只會記在後端 console，不影響原本的操作。

## 節點資源監控

節點卡片顯示每台節點的 **CPU 使用率與核心數（例：`0.7% · 4 核`）、RAM、硬碟（`/`）使用率**，滑鼠移到該列可看負載、Swap 與硬碟容量：

- 每次健康檢查（`HEALTH_INTERVAL_SEC`，預設 60 秒，或按卡片旁的重新檢測）時，用同一條 SSH 連線讀取 `/proc/stat`、`/proc/meminfo`、`/proc/loadavg` 與 `df`，**不需要 sudo**。
- 使用率低於 70% 綠色、70–90% 黃色、超過 90% 紅色。上傳大檔時 Nginx 會把請求暫存到 `/var/lib/nginx`，請特別注意硬碟剩餘空間。
- 數據只保存在記憶體，後端重啟後要等下一次檢查才會出現；停用的節點不顯示。
- 卡片另顯示**版本資訊**：作業系統（`/etc/os-release`，例：`Ubuntu 26.04.1 LTS`）、nginx 版本（`nginx -v`），以及 WAF 的 ModSecurity（`libmodsecurity3t64`）與 OWASP CRS（`modsecurity-crs`）版本，例：`WAF：ModSecurity 3.0.14 · CRS 3.3.8`；一樣在健康檢查時以 deployer 唯讀讀取，不需要 sudo。兩台版本不一致時請先更新到相同版本再部署。
- 卡片顯示**已開機時間**（`/proc/uptime`）。

### 套件 / OS 更新偵測

節點卡片顯示該節點待安裝的更新（唯讀檢查，不需 sudo、不連網）：

- **可更新 N 個套件（安全性 M）**：讀節點本機的 `apt list --upgradable`（套件清單由 Ubuntu 的 `apt-daily.timer` 每天自動更新），點標籤可看套件名稱與「目前版本 → 新版本」；有安全性更新時標籤為紅色。
- **分批推送 N 個**（灰色）：Ubuntu phased updates 依比例分批推送的套件，尚未輪到本機時 `apt full-upgrade` 會刻意略過，所以「更新套件」後仍會留著，屬正常、不需處理。系統以 `apt-get -s full-upgrade`（模擬，不需 root、不改系統）找出這些套件，**不計入「可更新」數量**；輪到本機後會自動轉為可更新。
- **需要重開機**：`/var/run/reboot-required` 存在（例如更新了 libc6、核心），滑過可看是哪些套件。
- **新版 Ubuntu xx**：系統排程偵測到新的 Ubuntu 版本（`/var/lib/ubuntu-release-upgrader/release-upgrade-available`），屬重大升級，請先在測試機驗證。
- 比較耗時，每台每 30 分鐘檢查一次；按節點區右側「重新檢測」會立即重新取得。
- 安裝更新用節點卡片的「更新套件」按鈕（見下節），或由管理者以 sysadmin 手動執行，兩台輪流。
- **重開機不會安裝套件**，只會讓「已經裝好、需要重開機」的更新（如 libc6、核心）生效；可更新的套件要先「更新套件」。

### 更新套件

節點卡片下方一列有「更新套件」「重新啟動」「Log」「編輯」四個按鈕，分散對齊（「一鍵同步部署」位於節點卡片上方）；介面上的「重開機」字樣統一改為「重新啟動」。「更新套件」（有安全性更新時顯示紅色）：

- 以 SSH 執行 `NODE_UPGRADE_CMD`（預設 `sudo -n /usr/local/sbin/npm-node-upgrade start`），節點腳本在**背景**執行 `apt-get update` → `apt-get full-upgrade`（非互動、設定檔衝突時保留現有設定、等候 apt 鎖最多 10 分鐘）→ `nginx -t` → 確認 nginx 運作中，並回報是否需要重開機。
- 輸出寫入節點的 `/var/log/npm-node-upgrade.log`（644），管理介面以 deployer 讀取進度（不需 sudo），視窗每 3 秒更新；**關閉視窗或 SSH 斷線都不影響節點上的更新**，再按一次「更新套件」可看進度或上次的紀錄。
- 完成後若需要重開機，視窗會出現「重開機此節點」按鈕；同時自動重新檢測節點，更新卡片上的可更新數。
- **限制**：需輸入節點名稱確認；部署中、其他節點不是 ONLINE、另一台正在更新時都會拒絕；更新期間不可部署、不可重開機該節點（一次只處理一台）。更新到 nginx / OpenSSL 時 nginx 會重啟幾秒，F5 會把流量轉給另一台。
- **節點需先安裝腳本與授權**：以 sysadmin 在節點執行 `.claude/skills/nginx-node-ops/install-node-upgrade.sh`（`sudo bash install-node-upgrade.sh`，可重複執行），會安裝 `/usr/local/sbin/npm-node-upgrade`（root 擁有、755）並把 sudoers 設為四行：`nginx -t`、`systemctl reload nginx`、`systemctl reboot`、`npm-node-upgrade start`。sudoers 只允許 `start` 這一個參數，deployer 無法執行其他 apt 指令。新節點的 `node-setup.sh` 已包含。
- 開始與結束（完成 / 失敗、是否需要重開機）都記入操作紀錄（動作「節點更新套件」）。

### 遠端重開機

「重開機」（有「需要重開機」時顯示紅色）會以 SSH 執行 `NODE_REBOOT_CMD`（預設 `sudo -n /usr/bin/systemctl reboot`）：

- **節點需先授權**：在 `/etc/sudoers.d/nginx-deployer` 加一行 `deployer ALL=(root) NOPASSWD: /usr/bin/systemctl reboot`（新節點的 `node-setup.sh` 已包含；既有節點以 sysadmin 執行 `sudo visudo -f /etc/sudoers.d/nginx-deployer` 補上）。未授權時按鈕會回錯誤並提示這行設定。
- **防誤按**：必須輸入節點名稱確認。
- **維持服務**：部署進行中、其他啟用中節點不是 ONLINE、任一台正在更新套件、同一台 10 分鐘內已重開過時都會拒絕，避免兩台同時離線；重開期間 F5 會把流量轉給另一台。
- 重開機（成功或被拒絕）都記入操作紀錄（動作「節點重開機」）。約 1–3 分鐘後按「重新檢測」確認恢復 ONLINE。

## 網域規則搜尋

「網域對照規則」分頁上方的搜尋框可用**來源網域**或**任一台後端的 IP / Port** 即時過濾（例如 `portal`、`10.0.0.21`、`:8080`）。搜尋框獨立一列，位於「新增規則 / 匯入 / 匯出」按鈕下方；同一列的表格右上角顯示目前筆數（「共 N 筆」，搜尋時為「找到 x / y 筆」）。

清單右側有「建立日期」與「最後更動」兩欄（可點標題排序）；只修改後端主機時「最後更動」也會更新。「最後更動」下方會顯示距今「N 天沒變動」（以日曆日計算，當天修改顯示「今天有更動」），超過 180 天以橘色標示，方便找出久未維護的規則。

為避免誤按，清單的「操作」欄**不放刪除按鈕**；要刪除規則請按「編輯」，在編輯視窗左下角按「刪除此規則」，確認後才會刪除（同樣要按「一鍵同步部署」才會從節點移除）。

清單中的來源網域為超連結，點擊會另開視窗開啟該網站（有綁憑證用 https，否則 http；萬用字元網域 `*.xxx` 僅顯示文字）。

## 網域別名（同一個網站的多個網域）

規則編輯視窗的 **網域別名** 欄位可填多個網域（一行一個，最多 50 個），例如 `www.portal.aeust.edu.tw` 或改名前的舊網域。別名與來源網域共用後端主機、負載平衡、WAF、IP 存取控制、維護中頁面等所有設定，產生的設定檔只有一份：

```nginx
server_name portal.aeust.edu.tw www.portal.aeust.edu.tw;
```

- **不會造成轉址迴圈**：強制 HTTPS 的 301 與轉給後端的 `Host` / `X-Forwarded-Host` 都使用 `$host`，使用者用哪個名稱連進來就維持哪個名稱，不會被改寫成主網域。若後端程式自己把別名轉到主網域，那是後端的行為，與 Nginx 無關。
- **憑證**：綁定的 SSL 憑證必須同時涵蓋來源網域與所有別名（SAN 或萬用字元；`*.aeust.edu.tw` 只涵蓋一層）。儲存規則、續約憑證、CSV 匯入、部署時都會檢查。
- **不可重複**：任一名稱（來源網域或別名）只能屬於一條規則，否則 Nginx 只會採用其中一個；儲存與部署時都會阻擋。
- **清單與搜尋**：規則清單的來源網域旁顯示「+N 個別名」，點開可另開每個別名；搜尋框也比對別名。
- **切換前檢查**：主網域與每個別名分別檢查 DNS、憑證與回應，別名列會標示「別名」。
- **雜湊表**：預設站台設定檔（`_default_server.conf`）在 http 層設定 `server_names_hash_bucket_size 128;`、`server_names_hash_max_size 2048;`，避免名稱變多變長時出現 `could not build server_names_hash`。節點的 `nginx.conf` 不可再另外設定這兩個值（重複會讓 `nginx -t` 失敗，部署會自動回滾）。
- **資料庫升級**：`DomainRules` 新增 `DomainAliases NVARCHAR(MAX) NULL`；既有資料庫執行一次 `database/schema.sql`（已用 `COL_LENGTH` 判斷，可重複執行）即可，未填別名的規則設定檔與先前完全相同（只多 http 層的雜湊設定）。

## 網域名稱申請單留存

依資安要求，每個對外網域都要有申請單。系統不做申請流程，只在每條規則留存申請人資料，並可批次列印成 PDF：

- **欄位**（規則編輯視窗最下方「網域名稱申請單」）：申請單位、申請人、申請人職稱、申請人分機、申請人 Email。**申請日期以規則建立日期為準**，不另外填。
- **新增規則**時「申請單位」「申請人」必填；既有規則未填時編輯視窗會提示，但不擋儲存（避免緊急修改後端時被卡住）。
- **清單**：「申請單」欄顯示單位與申請人，滑過可看完整資料；未填顯示橘色「未填申請單」。搜尋框也比對申請單位、申請人、Email；勾選「只看未填申請單」可列出待補的規則。
- **列印申請單**：工具列「列印申請單」，有勾選規則就印勾選的、沒勾選就印目前列表（含搜尋 / 篩選結果）。**一條規則一頁 A4**，內容含申請人資料（第一列為申請日期）、網域設定（網域、別名、後端、憑證、WAF、IP 限制）與簽章欄；在列印視窗選「另存為 PDF」即可一次存成一個 PDF 檔。由瀏覽器產生，伺服器不需安裝字型或 PDF 套件。
- 資料庫欄位：`DomainRules.ApplicantUnit / ApplicantName / ApplicantTitle / ApplicantExt / ApplicantEmail`（v1.1.2 起，執行 `database/schema.sql` 補上）。這些欄位只存在資料庫，**不會寫入 Nginx 設定**；修改會記入操作紀錄。匯出的 CSV 與列印的申請單含個人資料，請妥善保管。
- **只改申請單欄位或備註不需部署**：這類修改不更新規則的「最後更動」時間，也不會觸發「有尚未部署的變更」提醒（手動編輯與 CSV 匯入皆同）。備註會寫在節點設定檔開頭的註解，等下次部署時一併更新，不影響 Nginx 行為。

## 網域規則匯入 / 匯出（CSV）

「網域對照規則」分頁的 **匯入** / **匯出** 按鈕可批次管理規則。匯出檔可以直接修改後再匯入；匯入對話框也有「下載範本」。

**檔案格式**：CSV（逗號或 Tab 分隔），第一列為標題，UTF-8 或 Excel 另存的 Big5 皆可，單次最多 500 列。

| 欄位 | 說明 |
|---|---|
| 來源網域 | 必填，例 `portal.aeust.edu.tw` |
| 網域別名 | 選填，多個以 `;` 分隔；覆蓋既有規則時空白＝保留原別名。憑證必須涵蓋所有別名，且不可與其他規則（或檔案其他列）的網域重複 |
| 後端主機 | 必填，多台以 `;` 分隔：`10.0.0.21:8080`、權重 `10.0.0.22:8080*3`、備援 `10.0.0.23:8080(備援)`、停用 `(停用)` |
| 分配方式 | 輪流 / 最少連線 / 依Cookie固定（需填 Cookie名稱）；空白＝輪流 |
| SSL憑證 | 憑證別名或編號；空白會自動挑選涵蓋該網域、到期日最晚的憑證 |
| 強制HTTPS、WebSocket、啟用、維護中 | 是 / 否 |
| 上傳上限 | 例 `50M`；空白＝預設 `2M`（新增規則時表單預設也是 `2M`，已存在的規則不受影響） |
| 備註 | 任意文字 |
| 申請單位、申請人、申請人職稱、申請人分機、申請人Email | 網域名稱申請單留存，選填；未填「申請單位」或「申請人」時預覽會提示。Email、分機會檢查格式 |

**匯入流程**：選擇檔案 → 系統逐列檢查格式並與現有規則比對 → 預覽 → 確認後才寫入資料庫。

| 狀態 | 條件 | 預設動作 |
|---|---|---|
| 新增 | 網域不存在 | 新增 |
| 重複 | **網域相同且後端 IP:Port 相同**（與現有規則，或與檔案中前面的列） | 現有規則：覆蓋更新；檔案內重複：略過 |
| 網域已存在 | 網域相同但後端不同 | 略過（可改為覆蓋更新） |
| 錯誤 | 格式不正確 | 必須刪除該列或修正檔案，才能匯入 |

- 預覽表每列都可刪除，刪除後會自動重新檢查。
- 按「確認匯入」時若仍有重複列，會先跳出**重複清單**，可逐列刪除、「刪除全部重複列並繼續」，或保留並繼續；之後再顯示新增 / 覆蓋 / 略過筆數做最後確認。
- 伺服器端會再檢查一次，有任何錯誤就整批不寫入；全部寫入在同一個交易內完成，並記入操作紀錄（來源：CSV 匯入）。
- 覆蓋更新時，檔案中空白的欄位保留原值；「自訂 Nginx 片段」不會由匯入修改。
- 匯入只寫入資料庫，需再按「一鍵同步部署」才會推送到 Nginx 節點。

## 負載平衡（一條規則對多台後端）

每條網域規則可設定多台後端主機（資料表 `RuleUpstreams`），部署時寫入節點 Nginx 的 `upstream` 區塊，由 Nginx 分配流量：

```
使用者 → F5 ─┬→ nginx-node1 ─┬→ 後端 A
             └→ nginx-node2 ─┴→ 後端 B
        F5 分流到兩台 Nginx      Nginx 依規則分流到多台後端
```

| 設定 | 說明 | 產生的 Nginx 語法 |
|---|---|---|
| 權重 1–100 | 數字越大分到越多流量 | `server 10.0.0.21:8080 weight=3;` |
| 備援 | 主要後端都失效時才使用 | `server ... backup;` |
| 啟用 | 關閉 = 暫時下線維護，不寫入設定 | （不產生該行） |
| 分配方式：輪流（預設） | 依權重輪流 | — |
| 分配方式：最少連線 | 優先送給連線數最少的主機 | `least_conn;` |
| 分配方式：依 Cookie 固定 | 同一個 Cookie 值固定送同一台（例：`JSESSIONID`） | `hash $cookie_JSESSIONID consistent;` |

- **故障切換**：每台 `max_fails=3 fail_timeout=10s`（10 秒內失敗 3 次即暫停 10 秒）；多台後端時，連線失敗、逾時或回 502/503/504 會自動改送下一台（最多 3 次，連線逾時縮短為 5 秒）。Nginx 預設不重送 POST 等非冪等請求，避免重複寫入。
- **限制**：
  - 不提供「依來源 IP 固定」（`ip_hash`）：F5 若做 SNAT，所有請求來源都是 F5，會全部送到同一台。
  - 「依 Cookie 固定」不能搭配備援機（nginx hash 不支援 `backup`）；第一次連線還沒有 Cookie 時會依雜湊分到某一台。
  - 故障偵測為被動式（免費版 Nginx 沒有主動健康檢查），要等真實請求失敗才會暫停該台。
- **與舊版相容**：`schema.sql` 會自動把既有規則的「後端 IP / Port」轉成只有一台後端的清單，產生的設定效果相同；`TargetIp` / `TargetPort` 保留為第一台主要後端。
- 每條規則的 upstream 名稱為 `rule<規則編號>_backend`，並啟用 `keepalive 16` 重用與後端的連線。
- 後端清單的變動會以「舊清單 → 新清單」寫入操作紀錄。

## 從節點測試後端連線

Nginx 部署時只檢查設定語法（`nginx -t`），**不會**檢查後端是否連得上；後端沒開或被防火牆擋住時，部署照樣成功，但使用者會等約 10 秒後得到 504。為了及早發現：

- **規則列表**每列的「從節點測試後端連線」按鈕，以及**規則編輯畫面**的「從節點測試連線」按鈕（可測試尚未儲存的後端），會 SSH 到每台啟用中的節點，平行測試每個啟用中的後端：

  | 結果 | 意義 |
  |---|---|
  | 可連線（附毫秒與 HTTP 狀態碼） | TCP 連得上；HTTP 碼僅供參考（後端只提供 HTTPS 時可能顯示 400） |
  | 逾時 | 5 秒內沒有回應：多半是防火牆沒有對節點開放該 Port，或主機沒開機 |
  | 拒絕連線 | 主機在線但該 Port 沒有服務在監聽，或主機名稱無法解析 |

- **部署時自動檢查**：連線節點後會測試所有啟用規則的後端（維護中的規則略過），連不上的會在即時 Log 以警告列出受影響的網域，但**不阻擋部署**（後端可能刻意尚未上線）。
- 在節點上以 `bash /dev/tcp` 與 `curl` 測試，不需要 sudo；後端的 IP / Port 先經白名單驗證才組成指令，避免指令注入。

### 後端連線燈號（規則清單「後端目標」）

規則清單每個後端 IP 前面有一顆燈號，滑鼠移上去可看各節點的結果（毫秒）與檢測時間：

| 燈號 | 意義 |
|---|---|
| 綠 | 所有啟用中的節點都連得上 |
| 黃 | 只有部分節點連得上（多半是後端防火牆只開放給其中一台節點） |
| 紅 | 所有節點都連不上 |
| 灰 | 尚未檢測（伺服器剛啟動，或剛新增的後端） |
| 淡灰 | 此後端已停用，不檢測 |

- **隨節點健康檢查一起做**：每 `HEALTH_INTERVAL_SEC`（預設 60）秒，在原本的 SSH 連線中順便測試所有啟用規則中的啟用後端，不額外開連線；按節點區的「重新檢測」也會立即更新。
- **只測 TCP**：平行測試、每台最多等 3 秒，不送 HTTP 請求，後端不會因此多出存取紀錄；燈號只代表 Port 有在監聽，網站內容是否正常（例如回 500）仍請用「從節點測試後端連線」按鈕。
- 結果只存在伺服器記憶體，頁面每 30 秒讀一次，不會即時去測；部署進行中暫停檢測，伺服器重啟後於下一輪檢測時恢復。

## 維護中頁面

規則開啟「維護中頁面」後，該網域所有請求會回 **HTTP 503** 與一張內嵌的維護頁面（附 `Retry-After: 3600`，告知搜尋引擎稍後再來）：

- 原創 SVG 插圖「戴安全帽的土撥鼠挖地板」，含 CSS 動畫（使用者系統設定「減少動態」時自動停止），並支援深色模式與手機版面。
- 整頁 HTML 約 5.5 KB 直接寫在 Nginx 設定中，不需要額外的圖檔或外部資源。Nginx 單一參數上限 4096 bytes，因此頁面會切成每段最多 3000 bytes 的變數（`set $page_part0 ...`），再以 `return 503 "$page_part0$page_part1"` 組合回傳；502 / 504 / 404 頁面同樣處理。
- 因為放在 Nginx 單引號字串裡，產生設定時會再檢查一次，確保不含單引號、`$`、反斜線或換行。
- `/f5-health-check` 在維護中仍回 200，F5 不會把節點判定為故障。

## 後端連不上頁面（502 / 504）

後端沒開、Port 沒在監聽、防火牆擋住或回應逾時時，Nginx 不再顯示預設的白底錯誤頁，改回一張內嵌的柴犬頁面（放大鏡當作「502」「504」中間的 0），並顯示網域：

- **502 Bad Gateway**：連不上後端（拒絕連線、主機不通）。**504 Gateway Timeout**：後端逾時沒有回應。狀態碼維持不變，F5 與監控工具仍能正確判斷。
- 預設只攔 Nginx 自己產生的錯誤；後端程式自己回的 404 / 500 等頁面照常顯示（未開啟 `proxy_intercept_errors`）。
- **攔截後端錯誤**（規則編輯視窗，預設都不勾；取代 v1.0.20 的「後端 404 改顯示系統頁面」開關）：可勾選 400、403、404、405、408、410、429、500、501、503。有勾選時該網域加上 `proxy_intercept_errors on;` 與對應的 `error_page <碼> @backend_<碼>;`，後端回這些狀態碼改顯示柴犬錯誤頁（狀態碼不變）；同時後端自己回的 502 / 504 也會改用系統頁，沒勾選的狀態碼照常顯示後端自己的頁面。
  - 不開放 401（會蓋掉 `WWW-Authenticate`，瀏覽器登入視窗失效）；429 / 503 會蓋掉後端的 `Retry-After` 說明。後端若是 API（回 JSON 錯誤）或有自己設計的錯誤頁，請勿勾選。
  - 資料庫欄位 `DomainRules.InterceptCodes`（逗號分隔，v1.1.1 起，執行 `database/schema.sql` 補上；既有 `Custom404 = 1` 的規則會自動轉成 `404`）。`Custom404` 保留並與「是否含 404」同步。
  - 開啟 WAF 時，錯誤頁的 named location 一律加上 `modsecurity off;`，避免內部轉址後被 WAF 重複檢查。

## WAF 攔截頁（403）

規則的 WAF 為「阻擋」模式時，被 WAF 擋下的請求不再顯示 Nginx 白底的「403 Forbidden」，改顯示柴犬攔截頁：

- 頁面顯示**事件編號**（`$request_id`）、發生時間（`$time_iso8601`）與使用者 IP，請使用者回報給管理者。
- 每個開啟 WAF 的網域都加上 `modsecurity_transaction_id "$request_id";`，WAF Log 裡的 `[unique_id "..."]` 與攔截頁的事件編號相同；到「節點 Log → WAF」以事件編號當關鍵字搜尋，就能找到命中的規則 ID，判斷是否誤判後加入「排除規則 ID」。
- 設定方式：server 層與 `location /` 都寫 `error_page 403 @waf_blocked;`（`location /` 有自己的 error_page，不會繼承 server 層）。
- 若同時勾選「攔截後端錯誤 403」：`@waf_blocked` 以 `$upstream_status` 判斷，有值代表是後端自己回的 403，改顯示一般 403 頁；空值才是 WAF 擋下。
- 「僅偵測」模式不會擋請求，也就不會出現攔截頁；`modsecurity_transaction_id` 仍會設定，Log 一樣可用編號搜尋。
- 多台後端時，會先依負載平衡自動改送其他台，全部失敗才出現此頁。
- 維護中的規則不轉發後端，仍顯示 503 維護頁面。

## 預設站台（404 頁面）

直接以節點 IP（例如 `https://<節點IP>/`）或沒有設定規則的網域連線時，以前會落到第一個網域規則，被轉給不相干的後端（例如出現 IIS 的「HTTP Error 404」）。現在每次部署都會一併產生 `sites-managed/_default_server.conf`：

- `listen 80 default_server` 與 `listen 443 ssl default_server`，回 **HTTP 404** 與一張內嵌頁面：原創 SVG「柴犬拿著放大鏡」，放大鏡就是「404」中間的 0，支援深色模式與手機版面。
- 443 借用目前已部署、到期日最晚的憑證；以 IP 連線本來就會出現「憑證名稱不符」警告，略過後即可看到頁面。沒有任何啟用規則時只產生 80。
- `/f5-health-check` 在預設站台同樣回 200，F5 以 IP 探測不受影響。
- 檔名以底線開頭，不可能和網域規則的設定檔同名；節點上若另有 `default_server`（例如未刪除的 `sites-enabled/default`），`nginx -t` 會失敗並自動回滾。
- 404 回應帶有 `X-NPM-Default: 1` 標頭，供「切換前檢查」辨識「沒有對應規則」。

## 切換前檢查（DNS 改指 F5 VIP 之前）

把網域的 DNS 從原本的後端改指 F5 VIP 之前，先在管理頁模擬切換後的連線結果。**全程唯讀**：只發 GET，不修改任何規則、DNS 或節點設定。

**啟用**：在 `backend/.env` 設定 F5 VIP 後重新啟動服務；留空時按鈕會停用。

```ini
CUTOVER_VIP=10.0.0.100
```

**使用方式**：

- 單筆：規則清單「操作」欄的準星按鈕。
- 批次：勾選多條規則後，按工具列的「切換前檢查（N）」，一次最多 50 筆（沒勾選時按下會提示先勾選）。

**檢查項目**（從管理主機直接連線，不經 SSH）：

| 項目 | 做法 | 判定 |
|---|---|---|
| DNS 現況 | 直接查 DNS 伺服器（不受本機快取影響） | 顯示「已指向 VIP」或目前的位址 / CNAME |
| 經 VIP 走 https | 連到 VIP，帶正確的 SNI 與 Host，重複「啟用後端數 × 2」次（2–10 次），讓每台後端都輪到 | 連線失敗、5xx 為失敗；4xx、各次結果不一致為警告 |
| 404 預設頁 | 回應帶 `X-NPM-Default` 標頭，或 404 頁內容相符 | 失敗：Nginx 沒有此網域的規則，或尚未部署 |
| 轉址迴圈 | 跟隨同網域轉址最多 5 次；任一次轉址回同一網址也算 | 失敗：後端自己強制 HTTPS，請改依 `X-Forwarded-Proto` 判斷 |
| 憑證 | 憑證鏈與網域名稱 | 不涵蓋網域為失敗；鏈無法驗證為警告 |
| 經 VIP 走 http | 規則有勾「強制 HTTPS」時應 301 轉到 https | 不符為警告 |
| 與現行路徑比對 | 用目前 DNS 的位址連一次（https，不通改 http），比對最終狀態與頁面大小 | 狀態不同或大小差超過 10% 為警告；DNS 已指向 VIP 時略過 |
| 各節點直連 | 直接連每台啟用中的節點 | 某台落到 404 預設頁（未部署）或 502 / 504 為失敗；連不上為警告 |

**結果**：每個網域判定為「可以切換 / 有警告 / 不要切換 / 略過」，點開可看每次請求的狀態碼、大小、耗時與轉址過程。「可以切換、DNS 尚未改」的網域可一鍵複製，直接拿去 DNS 修改。萬用網域（`*.xxx`）與未啟用的規則會略過。

**無法自動判斷、需人工確認**：後端是否以來源 IP 限制存取（切換後看到的是節點 IP）、是否有超過上傳上限的檔案上傳（413）、網頁是否寫死 IP 或非標準埠、是否需要 WebSocket。

**安全設計**：連線對象只有規則中的網域、`.env` 的 VIP、已登錄的節點與網域本身的 DNS 解析結果，不接受使用者輸入的位址（避免 SSRF）；每個請求逾時 10 秒、同時最多 5 個網域、同一時間只允許一個檢查在執行；每次檢查會寫入操作紀錄（動作「切換前檢查」）。

## 真實客戶端 IP（PROXY protocol，前方有 F5 時）

F5 做 SNAT 時，Nginx 看到的來源都是 F5 的位址，轉給後端的 `X-Real-IP` / `X-Forwarded-For` 和 access log 也都會是 F5。設定 `backend/.env` 的 `PROXY_PROTOCOL_FROM` 後重新部署即可還原：

| 設定 | 說明 |
|---|---|
| `PROXY_PROTOCOL_FROM` | F5 送出連線的來源 IP（Self IP / SNAT 位址），空白或逗號分隔，可用 CIDR；**留空 = 停用**，產生的設定與先前完全相同 |
| `PROXY_PROTOCOL_HTTP_PORT` / `PROXY_PROTOCOL_HTTPS_PORT` | 帶 PROXY protocol 的監聽埠，預設 `8080` / `8443`，不可為 80 / 443 |

啟用後每個網域與預設站台的 server 會多出：

```nginx
listen 8080 proxy_protocol;          # 80 那個 server
listen 8443 ssl proxy_protocol;      # 443 那個 server（SSL 仍在 Nginx 卸載）
set_real_ip_from <PROXY_PROTOCOL_FROM>;
real_ip_header proxy_protocol;
port_in_redirect off;                # 轉址不帶出 8080 / 8443
```

- 原本的 80 / 443 不變：直接連節點、F5 的 `/f5-health-check` 監控照舊。只有從 `PROXY_PROTOCOL_FROM` 送來的 PROXY 標頭才會被採信。
- **節點防火牆**：8080 / 8443 只開給 F5，每台節點執行 `sudo ufw allow from <F5 IP> to any port 8080,8443 proto tcp`；新節點可在初始化腳本填 `__PROXY_PROTOCOL_FROM__` 自動加入。
- **F5 端**（另外設定）：pool 成員改指 `節點:8080` / `節點:8443`，virtual server 加上送出 PROXY v1 標頭的 iRule；健康檢查仍可打 80。
- **順序**：先部署（節點開始監聽 8080 / 8443）並開防火牆，再改 F5 pool；回退時反過來，F5 pool 改回 80 / 443 後再清空 `PROXY_PROTOCOL_FROM`。
- **後端系統**仍需設定「信任節點 IP、改讀 `X-Real-IP`」，例如 Apache `mod_remoteip`、Tomcat `RemoteIpValve`、IIS 記錄欄位加 `X-Real-IP`，才會在自己的 log / 程式中看到真實 IP。

## WAF 網站防火牆（ModSecurity v3 + OWASP CRS）

完整步驟見 [`docs/WAF防護操作手冊.md`](docs/WAF防護操作手冊.md)，Claude 操作流程見 `.claude/skills/nginx-waf/`。

**1. 節點安裝模組（sysadmin，每台一次）**：新節點的初始化腳本（步驟 7d）已包含；既有節點執行

```bash
sudo apt-get update && sudo apt-get -y install libnginx-mod-http-modsecurity modsecurity-crs
sudo nginx -t && sudo systemctl reload nginx
```

只載入模組、不檢查任何請求，網站不受影響。節點卡片會顯示「WAF：ModSecurity 3.0.x · CRS 3.3.x」。

**2. 管理介面設定**

| 位置 | 設定 |
|---|---|
| 「WAF 防護」分頁 | 總開關、嚴格程度（1 標準～4 極嚴格，建議 1）、阻擋門檻分數（預設 5）；右側顯示各節點模組狀態與各模式的網域數 |
| 網域規則編輯視窗 | WAF 防護：關閉（預設）/ 僅偵測 / 阻擋；WAF 排除規則：誤判的規則 ID（6–7 位數字，逗號分隔） |
| 規則清單「WAF」欄 | 各網域狀態；總開關關閉時以灰色標示「尚未生效」 |

**3. 部署行為**

- 總開關開啟且至少一個網域不是「關閉」時，才在 `sites-managed/` 產生 `_waf.conf`（http 層載入一次規則）與 `_waf_main.rules`（基本設定、CRS 設定、`Include` CRS 規則）；各網域 server 區塊加上 `modsecurity on;` 與 `SecRuleEngine On / DetectionOnly`、`SecRuleRemoveById`。其他情況設定與未導入 WAF 前完全相同。
- 有網域開啟 WAF 時，部署連線後會先檢查所有節點是否已安裝模組，**任一節點未安裝即在寫入前中止**；設定檔照樣經過「全部節點 `nginx -t` 通過才 reload、失敗回滾」。
- `/f5-health-check` 與維護中頁面不經過 WAF。
- 大型上傳只檢查前段（`SecRequestBodyLimitAction ProcessPartial`），不會因檔案大而被擋。
- 每個 WAF 網域的 server 區塊會多寫兩份 info 等級的 log（見下方「查看 WAF 事件」）；`error.log` 等級不變。**audit log 關閉**，避免記下 POST 內容與密碼。
- 部署（reload）後約 5 秒內舊 worker 可能仍在處理連線，測試 WAF 請稍候再測。

**查看 WAF 事件**

| 檔案（節點 `/var/log/nginx/`） | 內容 |
|---|---|
| `waf.log` | 全部 WAF 網域的事件合併 |
| `waf-<網域>.log` | 單一網域的事件，例 `waf-dosa.aeust.edu.tw.log`；萬用字元網域 `*.x` 為 `waf-_.x.log` |
| `error.log` | 只有阻擋結果（`949110 … Access denied`），等級不變 |

- ModSecurity 把每條命中的規則記在 Nginx 的 **info** 等級，只有阻擋結果是 error 等級，所以個別規則 ID 只會出現在 `waf*.log`。
- 管理介面：節點卡片的文件圖示（檢視 Nginx Log）→ 上方選「**WAF 事件 waf.log**」→ 右側「**網域**」下拉選單選「全部網域」或單一網域（已開 WAF 的排前面；關閉 WAF 後舊檔案仍保留，可選該網域查舊紀錄）。
- 每行以顏色標示：**橘色** = 命中規則（僅偵測也會記錄），**紅色** = 已阻擋。`[id "……"]` 是規則代碼、`client:` 是真實來源 IP、`[hostname "…"]` 是處理的節點。
- **每台節點各有自己的檔案**：F5 會把請求分給兩台，查某網域的事件時兩台都要看。
- 檔案沿用 `/var/log/nginx` 的 ACL（deployer 可讀）與 logrotate（每天切檔、保留一年）；較舊的紀錄在節點以 `zgrep` 查詢。
- 實際案例：dosa（ASP.NET）在僅偵測期間，`WebResource.axd` 命中 `920440`（禁止的副檔名 .axd），改「阻擋」前需先排除 `920440`。

**設定優先順序**：總開關 → 網域維護模式 → 網域 WAF 模式 → 全域嚴格程度（決定載入哪些規則）→ **網域排除規則 ID（優先於全域，只影響該網域）** → 全域門檻。已實測：排除 942100 後 SQL 注入測試放行、XSS 仍被擋；嚴格程度調到 3 時 942100 仍不執行，但會有新的 PL2 規則命中。詳見操作手冊第 3-3 節。

**WAF 檢查與阻擋的項目**：各規則代碼（911 方法、920 協定、930 LFI、932 RCE、941 XSS、942 SQLi…）代表的行為、計分方式、預設允許 / 禁止清單（方法、Content-Type、副檔名、標頭）、常見誤擋情況與目前未作用的規則，見操作手冊第 7 節。

**4. 安全設計**：管理介面只開放模式三選一、數字規則 ID、嚴格程度 1–4、門檻 1–100，全部經白名單驗證；不提供自訂 ModSecurity 規則（規則語法可執行外部程式）。deployer 不需新增任何 sudo 權限。WAF 設定變更寫入操作紀錄（類別「WAF 設定」）。

**5. 建議導入順序**：兩台裝好模組 → 開總開關 → 測試網域「僅偵測」驗證 → 全部網域「僅偵測」觀察 1–2 週、排除誤判 → 逐站改「阻擋」。

**資料庫**：升級時重新執行 `database/schema.sql`（可重複執行），會在 `DomainRules` 加入 `WafMode`、`WafExcludeIds` 並建立 `WafSettings`。未執行前 WAF 視為關閉，不影響部署。

## IP 存取控制

| 位置 | 設定 |
|---|---|
| 「IP 存取控制」分頁 | **全域黑名單**：一行一筆 IP / 網段，「#」後為備註，最多 2000 筆；所有網域一律拒絕 |
| 網域規則編輯視窗 | **IP 存取控制**：不限制（預設）/ 只允許 / 拒絕，加上該網域的清單（最多 200 筆）；「只允許」至少要一筆 |
| 規則清單「IP 限制」欄 | 各網域模式與筆數，滑鼠移上去顯示清單 |
| 「IP 存取控制」分頁 → IP 群組 | 新增 / 編輯 / 刪除群組（名稱、說明、最多 1000 筆位址），並顯示每個群組被哪些地方引用 |
| 「檢視 Nginx Log」→ WAF 事件 | 每行行首的「封鎖 x.x.x.x」按鈕；已封鎖的顯示綠色「已封鎖」 |

**判斷順序**：全域黑名單 → 網域清單 → WAF → 轉送後端。

### IP 群組

- 在網域清單或全域黑名單寫 `@群組名稱`（不分大小寫），可和一般 IP 混寫，例如：
  ```
  @校內網段
  203.0.113.25   # 合作廠商
  ```
- 部署時把群組展開成實際位址；群組內容一改，所有引用處在下次部署時一起更新。設定檔註解會標示位址來自哪個群組。
- 群組名稱：中英文、數字、底線、連字號，1–30 字。群組內只能放 IP / 網段，不能再引用其他群組。
- 防呆：
  - 儲存網域規則或黑名單時，引用不存在的群組會被拒絕。
  - 被引用中的群組不能刪除、不能改名、不能清空（只允許清單引用空群組會讓所有人都連不上）。
  - 部署時若仍發現引用不存在的群組（例如直接改資料庫），整個部署中止，不會產生放行所有人的設定。
  - 只允許清單展開後如果沒有任何位址，一律拒絕，寧可擋住也不放行。

### 從 WAF Log 一鍵封鎖

1. 「Nginx 節點」卡片 →「檢視 Nginx Log」→「WAF 事件」，每筆含來源 IP 的紀錄行首有紅色「封鎖 x.x.x.x」按鈕。
2. 按下後選擇：
   - **範圍**：只有這個 IP，或整個 /24（IPv6 為 /64）網段。
   - **封鎖於**：全域黑名單（所有網域），或只有該網域（加入其拒絕清單；原本「不限制」會改成「拒絕清單」，「只允許清單」模式不能選）。
   - **備註**：自動帶入「WAF 時間 網域 規則 ID」，可修改。
3. 只寫入設定，**按「一鍵同步部署」後才生效**；誤擋時到「IP 存取控制」或網域設定刪掉那一行再部署。
4. 已被涵蓋的位址（包含群組、網段）會顯示綠色「已封鎖」，重複加入會提示已存在；判斷依據是資料庫目前設定（尚未部署的也算）。

**運作方式**：
- 全域黑名單產生 `sites-managed/_ip_blocklist.conf`（http 層 `geo $remote_addr $npm_ip_blocked`），清單為空時不產生。
- 網域清單產生在該網域設定檔頂端（`geo … $npm_ip_acl_r<規則 Id>`）。
- 兩者都在 server 層的 rewrite 階段判斷（`if` → `rewrite` 到 internal 的 403 頁面），比 WAF 與 `proxy_pass` 更早；自訂語法加的 location 也受保護。
- `/f5-health-check` 一律放行，避免 F5 誤判節點故障。
- 來源 IP 是 PROXY protocol 還原後的真實 IP（`$remote_addr`）。

**被擋的人看到**：403 頁面（柴犬拿放大鏡「4🔍3」），顯示「您的 IP：x.x.x.x」，方便回報管理者。紀錄在 access.log（狀態碼 403），可用「檢視 Nginx Log」搜尋 IP。

**驗證**：
- 只接受 IPv4 / IPv6 單一位址或 CIDR，網段自動整理成網路位址（`120.96.1.77/24` → `120.96.1.0/24`），重複自動去除。
- 拒絕 `0.0.0.0/0`、`::/0`、`0.0.0.0`。
- 備註只會成為設定檔註解，並去除換行與特殊符號。
- 寫入設定檔的值全部經 `validateRule()` 驗證。

**操作紀錄**：網域清單變更（含一鍵封鎖到網域）記在「網域規則」；全域黑名單與 IP 群組的新增 / 修改 / 刪除記在「IP 存取控制」類別，包含新增 / 移除了哪些位址，群組修改另列出受影響的網域。

**限制**：
- 只控制「連到網站」的 HTTP/HTTPS 流量，不影響 SSH（SSH 由節點 ufw 控制）。
- 直接連節點 IP、不經 F5 的連線，看到的是直連來源 IP。
- CSV 匯入 / 匯出尚未包含 IP 欄位。

**資料庫**：重新執行 `database/schema.sql`，會在 `DomainRules` 加入 `IpAccessMode`、`IpAccessList`，並建立 `IpAccessSettings`、`IpGroups`（v1.0.17 起）。未執行前視為沒有任何限制、也沒有群組。

**實測（testssl1，經 F5 VIP）**：
- 拒絕清單填入測試電腦 IP：首頁與子路徑都回 403、頁面顯示真實 IP，`/f5-health-check` 仍是 200，其他網域不受影響。
- 只允許清單不含測試電腦 → 403；加入測試電腦網段 → 200。
- 全域黑名單加入測試電腦 IP → 所有網域 403，健康檢查仍 200。
- 拒絕清單只寫 `@群組`（群組內含測試電腦 IP）→ 403，其他網域 200；WAF Log 中該 IP 顯示「已封鎖」。
- 全部還原後恢復 200。

## Ubuntu 節點事前準備（兩台皆需）

```bash
sudo mkdir -p /etc/nginx/sites-managed /etc/nginx/ssl
sudo chown deployer:deployer /etc/nginx/sites-managed /etc/nginx/ssl
sudo chmod 750 /etc/nginx/ssl
# /etc/nginx/nginx.conf 的 http { } 內加入：
#     include /etc/nginx/sites-managed/*.conf;
# 若 sites-enabled/default 佔用 80，請移除以免 default_server 衝突
```

`deployer` 需能寫入上述兩個目錄（本系統不使用 sudo 寫檔），sudoers 僅需 `nginx -t`、`systemctl reload nginx`，以及管理介面按鈕用的 `systemctl reboot` 與 `/usr/local/sbin/npm-node-upgrade start`（不需要可省略）。主機金鑰指紋可填入 `ProxyNodes.HostKeySha256`（`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` 的 `SHA256:...`）以防中間人。

### 節點初始化與安全加固腳本

完整步驟見 [`docs/節點建置操作手冊.md`](docs/節點建置操作手冊.md)；腳本 `.claude/skills/deploy-nginx-node/node-setup.sh` 一次完成上述初始化與以下加固，可重複執行（既有節點重跑即可補上加固）：

- **防火牆**：ufw 的 SSH（22）只開放 `SSH_ALLOW_NETS` 指定網段，**必須包含本管理主機所在網段**，否則無法部署。
- **SSH**：禁止 root 登入、關閉 X11、`MaxAuthTries 3`、`AllowUsers sysadmin deployer`；sysadmin 已設定金鑰時才關閉密碼登入。
- **fail2ban**：防 SSH 暴力破解，允許網段列入白名單。
- **其他**：`server_tokens off`（回應標頭不顯示 Nginx 版本）、自動安全更新、sysctl 網路參數、停用不需要的服務。
- **WAF 模組**：安裝 ModSecurity 與 OWASP CRS（只安裝不啟用，見「WAF 網站防火牆」）。

### 節點日常維運（Claude 技能）

- `.claude/skills/deploy-nginx-node/`：建置新節點並接入系統（安裝 OS、初始化與加固腳本、登錄節點、健康檢查）。
- `.claude/skills/nginx-node-ops/`：既有節點維運，包含：
  - 健康檢查。
  - 唯讀安全稽核：`node-audit.sh` 以 deployer 身分執行，不需 root，附預期值對照表。
  - 重新加固。
  - Ubuntu 更新與輪流重開機。
  - SSH 允許網段與 fail2ban 管理。
  - Nginx Log 權限。
  - 節點連不上或時好時壞的排查：以 `arping -0` 確認 IP 衝突，並在 vCenter 以 MAC 欄位篩選找出衝突的 VM，只查詢、不修改 VM。
- `.claude/skills/nginx-waf/`：WAF 模組安裝與確認、開啟與驗證、誤判處理（排除規則 ID）、故障排查。

手動執行稽核：

```bash
tr -d '\r' < .claude/skills/nginx-node-ops/node-audit.sh | ssh -i <私鑰> -o BatchMode=yes deployer@<節點IP> 'bash -s'
```

### Ubuntu 26.04 注意事項

- **HTTP/2 寫法**：26.04 的 nginx ≥ 1.25.1，`.env` 的 `NGINX_HTTP2_SYNTAX` 保持預設 `modern` 即可；若仍有 24.04 節點請改 `legacy`（兩台需同版本）。
- **sudo-rs**：25.10 起預設 sudo 為 Rust 版 sudo-rs，設定好 sudoers 後請以 deployer 手動確認 `sudo -n /usr/sbin/nginx -t` 與 `sudo -n /usr/bin/systemctl reload nginx` 都不需密碼。
- **Rust 版 coreutils**：部署與回滾使用 `tar`、`find -delete`，上線前請在測試機故意做一次失敗部署（例如自訂語法寫錯），確認回滾能完整還原。
- **OpenSSH 10.x**：預設優先抗量子金鑰交換，本系統的 ssh2 會自動退回 curve25519，可正常連線；若 SSH 加固為「只允許抗量子金鑰交換」將無法連線。部署金鑰請使用 ed25519。
- **OpenSSL 3.5**：RSA 1024 或 SHA-1 簽章等弱憑證會讓 `nginx -t` 失敗（系統會自動回滾）。

## 節點管理

`schema.sql` 只建立兩筆範例節點（`192.168.10.11/12`），請登入後到「Nginx 節點」分頁（或點節點卡片上的編輯鈕）改成實際主機：

| 欄位 | 說明 |
|---|---|
| 節點名稱 / IP / SSH Port / SSH 帳號 | IP 可填 IPv4 或主機名稱；帳號預設 `deployer` |
| 私鑰路徑 | 控制層主機上的私鑰檔；留空則使用 `.env` 的 `SSH_KEY_PATH` |
| 主機金鑰指紋 | `SHA256:...`；按「從主機讀取」會連到該主機取得指紋（只做金鑰交換、不登入），讀取後請與主機上 `ssh-keygen -lf` 的結果核對。留空則不驗證 |
| 啟用 | 部署只會推送到啟用中的節點 |

可新增、編輯、刪除節點；刪除節點不會清除該主機上已部署的設定。儲存後按節點列右側的「重新檢測」確認燈號。

## 檢視節點 Nginx Log

節點卡片或「Nginx 節點」分頁的文件圖示按鈕可開啟 **Nginx Log** 視窗，透過 SSH 即時讀取該節點的 Log（唯讀）：

- **存取紀錄** `access.log` / **錯誤紀錄** `error.log` / **WAF 事件** `waf.log` 或單一網域的 `waf-<網域>.log`（下拉選網域；只顯示 ModSecurity 紀錄，偵測以橘色、阻擋以紅色標示），可選最後 100 / 200 / 500 / 1000 / 2000 行；顯示區會依螢幕高度延伸（最小 360px）。
- **關鍵字搜尋**：從最後 50,000 行中找含關鍵字的行（不分大小寫、固定字串比對，例如 IP、網址、` 502 `）。
- 可勾選每 5 秒自動更新、最新的在最上面；access.log 的 4xx 以黃色、5xx 以紅色標示，error.log 依等級（warn / error）標示。
- 只能讀白名單中的三個檔案（目錄由 `.env` 的 `REMOTE_LOG_DIR` 設定，預設 `/var/log/nginx`）；關鍵字以單引號包起來交給 `grep -F`，並禁止控制字元，避免指令注入。單次最多回傳 2 MB。

**節點權限（每台執行一次）**：Ubuntu 的 Nginx Log 屬於 `www-data:adm`、權限 640，`deployer` 預設讀不到（視窗會顯示以下指令）。不建議把 `deployer` 加入 `adm` 群組（可讀 `auth.log` 等所有系統 Log），改用 ACL 只開放 `/var/log/nginx`，並設預設 ACL 讓 logrotate 新建的檔案自動繼承。以 sysadmin 登入節點執行：

```bash
sudo apt-get install -y acl          # Ubuntu Server 預設沒有 setfacl
sudo setfacl -m u:deployer:rx /var/log/nginx
sudo setfacl -d -m u:deployer:r /var/log/nginx
sudo setfacl -m u:deployer:r /var/log/nginx/*.log
```

新建節點時，`.claude/skills/deploy-nginx-node/node-setup.sh` 已包含這一步。

### Log 保留期限（一年）

Ubuntu 預設只保留 14 天。節點改為由 logrotate **保留一年**：每天切一份新檔、隔天壓縮（gzip，約剩一成），檔名附日期（例 `access.log-20261112.gz`），超過 365 天自動刪除（`rotate 365` + `maxage 365`）。新檔案會繼承上面的 ACL，管理介面仍可讀取。

- 管理介面的「檢視 Log」只讀目前的 `access.log` / `error.log` / `waf.log` / `waf-<網域>.log`（當天）；較舊的紀錄需登入節點以 `zcat` / `zgrep` 查詢。
- 以目前流量估算一年僅數 MB；即使流量放大百倍也只約數 GB，節點硬碟（144 GB）足夠。
- 新建節點時，`node-setup.sh` 的步驟 7c 會寫入此設定；既有節點以 sysadmin 執行一次：

```bash
sudo sed -i -e 's/^\(\s*\)rotate 14$/\1rotate 365\n\1maxage 365\n\1dateext\n\1dateformat -%Y%m%d/' /etc/logrotate.d/nginx
sudo logrotate -d /etc/logrotate.d/nginx 2>&1 | grep -iE "error|rotating pattern"
```

## 部署流程對照

| 階段 | 動作 | 失敗時 |
|---|---|---|
| 0 | 平行連線所有啟用節點 | 中止，未變更任何節點 |
| 1 | 備份 `sites-managed` + `ssl` → `/tmp/nginx_backup.tar.gz`，寫入憑證與 `.conf`（先寫 `.tmp` 再 rename） | 自動回滾 |
| 2 | 平行 `sudo nginx -t` | 全部節點回滾，`stderr` 原文寫入 `DeployLogs.ErrorDetail` 並回傳前端 |
| 3 | 平行 `sudo systemctl reload nginx`，更新 `LastSyncAt` | 狀態標為 `PARTIAL` |

部署為「完整鏡像」：停用/刪除的規則與孤兒憑證會一併從遠端清除。同一時間只允許一個部署（再觸發回 409）。

## 注意事項

- **私鑰存放**：`KeyPem` 以明文存於 SQL Server，請限制 DB 存取，並建議啟用 TDE / 欄位加密；備份檔 `/tmp/nginx_backup.tar.gz` 含私鑰，權限為 600。
- **真實客戶端 IP**：F5 為 L4 Passthrough，有 SNAT 時 Nginx 看到的 `$remote_addr` 為 F5 位址；設定 `PROXY_PROTOCOL_FROM` 即可改用 PROXY protocol 還原，詳見上方「真實客戶端 IP（PROXY protocol）」。
- **`/f5-health-check`** 設於每個網域與預設站台的 80/443 server；F5 以 IP 探測時會落到預設站台，仍會回 200。
- **認證**：portal 認證 REST API 帳密驗證 + 可登入名單（帳號管理 + `ADMIN_ACCOUNTS`）+ JWT，詳見上方「登入與權限」；正式環境請以 HTTPS 提供本系統，避免帳密與 Token 以明文傳輸。
- 版本相容：HTTP/2 寫法由 `.env` 的 `NGINX_HTTP2_SYNTAX` 決定。`modern`（預設）產生 `listen 443 ssl;` + `http2 on;`，適用 nginx ≥ 1.25.1（Ubuntu 26.04）；`legacy` 產生 `listen 443 ssl http2;`，適用 nginx 1.24（Ubuntu 24.04），在新版 nginx 上會出現過時警告。兩台節點請使用相同 Ubuntu 版本。
- 自訂 Nginx 語法插入 443 server 區塊（位於 `location /` 之前），僅檢查大括號成對，語法正確性由 `nginx -t` 把關。
- 介面上的時間一律以當地時間 `YYYY/MM/DD HH:mm:ss` 顯示；部署紀錄 Log 以伺服器當地時間寫入，舊紀錄中的 UTC 時間會在顯示時自動轉換。
- 每頁底部有頁尾，顯示系統名稱、版本號與「亞東科技大學 圖書資訊處 © 2026 建置」。版本號在建置前端時從 `frontend/package.json` 帶入（`npm run release` 會同步），所以發佈後要重新建置前端，頁尾才會顯示新版號。
- 手機版（寬度 768px 以下）節點卡片滿版顯示，「重新檢測 / 新增節點」按鈕移到卡片上方，不會擠壓卡片。
- 憑證上傳對話框每次開啟都會重置檔案欄位（`destroy-on-close`），選取的 PEM / PFX 檔會正確帶入表單。

## 版號規則與發佈流程

版號格式 `x.y.z`：每次發佈 z + 1；z 超過 20 時 y + 1、z 歸 0；y 超過 20 時 x + 1、y 歸 0（例：`1.0.20 → 1.1.0`、`1.20.20 → 2.0.0`）。完整規則見 `CLAUDE.md`。

```bash
npm run setup-hooks              # clone 後執行一次，啟用 .githooks
git commit -m "..."              # 每次 commit 必須包含 README.md 的修改
npm run release                  # 升版 → 更新 README 版號與更新紀錄 → commit → tag → push
npm run release -- --no-push     # 只升版與 tag，不推送
npm run version:test             # 驗證版號進位規則
```

第一次推送到 GitHub：先在 GitHub 建立空的 repository，再執行 `git remote add origin <網址>` 與 `npm run release`。

## 更新紀錄

### v1.1.9（2026-12-01）

- 新增：網頁淺色 / 深色主題切換

### v1.1.8（2026-11-18）

- 調整：節點卡片按鈕改為分散對齊，「重開機」改稱「重新啟動」

### v1.1.7（2026-11-18）

- 調整：「姓名 / 單位」由「單位 姓名職稱」拆成「姓名職稱 / 單位」，與欄位標題順序一致
- 調整：登入時「姓名 / 單位」改以帳密驗證 REST API 回應為備援來源（userDataConnect 不可用時）

### v1.1.6（2026-11-18）

- 新增：帳號管理「姓名 / 單位」以認證 API 自動更新（登入時、新增帳號時、一鍵同步）

### v1.1.5（2026-11-18）

- 修正：登入時按 Enter 會重複送出，第二次因驗證碼已使用而回 400

### v1.1.4（2026-11-18）

- 調整：節點更新偵測區分 Ubuntu 分批推送（phased updates）套件，不計入可更新數量

### v1.1.3（2026-11-18）

- 調整：只改申請單欄位或備註時不更新最後更動，也不觸發「有尚未部署的變更」
- 調整：申請單列印的申請日期移到「申請人資料」區塊

### v1.1.2（2026-11-18）

- 新增：節點卡片「更新套件」按鈕（背景 apt full-upgrade、即時進度）
- 調整：一鍵同步部署移到節點卡片上方，節點卡片按鈕改到下方一列並加上文字
- 新增：節點套件 / OS 更新偵測與遠端重開機
- 新增：網域名稱申請單留存與批次列印（另存 PDF）

### v1.1.1（2026-11-18）

- 新增：WAF 攔截頁與可勾選攔截的後端錯誤狀態碼

### v1.1.0（2026-11-17）

- 新增：登入圖片驗證碼（四碼數字）與防帳號列舉

### v1.0.20（2026-11-16）

- 新增：網域別名、後端 404 改顯示系統頁面開關、系統說明書

### v1.0.19（2026-11-16）

- 變更：管理頁登入改用校內 portal 認證 REST API

### v1.0.18（2026-11-13）

- 新增：頁尾（系統名稱、版本號、亞東科技大學 圖書資訊處 © 2026 建置）

### v1.0.17（2026-11-13）

- 新增：IP 群組與 WAF Log 一鍵封鎖

### v1.0.16（2026-11-13）

- 新增：IP 存取控制（全域黑名單、網域只允許 / 拒絕清單）

### v1.0.15（2026-11-13）

- 新增：每個網域各自的 WAF log 與 Log 視窗網域選單

### v1.0.14（2026-11-13）

- 新增：WAF 事件 waf.log、規則代碼對照與設定優先順序、節點卡片顯示版本

### v1.0.13（2026-11-13）

- 新增：WAF 網站防火牆（ModSecurity v3 + OWASP CRS）第一階段

### v1.0.12（2026-11-13）

- 新增：切換前檢查（DNS 改指 F5 VIP 前的模擬測試）

### v1.0.11（2026-11-12）

- 新增：最後更動距今天數、上傳上限預設 2M、PROXY protocol 還原真實 IP
- 新增：節點維運技能、Nginx Log 檢視與保留一年、錯誤頁與預設站台

### v1.0.10（2026-11-12）

- 新增：規則建立日期 / 最後更動欄位、後端連線燈號、CPU 核心數

### v1.0.9（2026-11-12）

- 新增：節點安全加固（初始化腳本、技能說明與操作手冊）

### v1.0.8（2026-11-12）

- 更新：README 主要功能說明與介面調整

### v1.0.7（2026-11-11）

- 新增：網域規則 CSV 匯入 / 匯出

### v1.0.6（2026-11-11）

- 新增：從節點測試後端連線、土撥鼠維護中頁面

### v1.0.5（2026-11-11）

- 新增：PM2 設定檔 ecosystem.config.js 與 Windows Server 2022 部署說明

### v1.0.4（2026-11-11）

- 新增：負載平衡（一條網域規則對多台後端）

### v1.0.3（2026-11-11）

- 新增：帳號管理、系統操作紀錄、節點資源監控、網域規則搜尋

### v1.0.2（2026-11-11）

- 新增：NGINX_HTTP2_SYNTAX 設定（支援 Ubuntu 26.04），修正憑證上傳檔案未帶入表單

### v1.0.1（2026-11-11）

- 新增：SOAP 登入 + 特權帳號白名單 + JWT 驗證、單一 port 部署、節點管理介面

### v1.0.0

- 初始版本：SQL Server 資料表結構、Express 後端、憑證解析與 PFX 轉檔、雙機兩階段部署與回滾引擎、Vue 3 管理介面
- 新增代理規則（CLAUDE.md）、版號自動進位與發佈腳本、git hooks
