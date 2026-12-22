> **Documentation review 2026-12-22:** planning record. Its status lines are dated; the slice definitions and criteria remain the reference. Current status: `CONVERGENCE_A_F_EVIDENCE_2026-12-22.md` and `DOCUMENTATION_INDEX.md`. Known stale points: `MARKDOWN_REVIEW_2026-12-22_IMPORTED.md`.

# Enterprise WAF Roadmap and Implementation Slices

## 2026-12-08 — 企業化規劃基線

本文件是新的企業化工作規劃，涵蓋既有能力的正式驗收，以及尚缺的專用防護模組。
使用者本次批准的是 **roadmap／slice 文件**，不是功能實作、啟用防護、購買服務、部署或 Git 操作。
唯一開發位置仍為 `C:\Users\mattlai\Projects\waf-proxy`。

本文件統一後續企業化項目的優先順序與 slice 編號；不取代
`API_SECURITY_SLICE_IMPLEMENTATION_ROADMAP.md` 的 API-1～API-8 細節，
也不把歷史 Phase 0～4 重新宣告完成。衝突時依
`DOCUMENTATION_INDEX.md` 的最新狀態、實際來源與同版本驗證證據判定。

### 來源與證據邊界

- 本機 `go.mod` 已為 Coraza v3.8.1、Go directive 1.26.0、toolchain 1.26.9。
  CI workflow 已固定 Ubuntu 24.04，瀏覽器流程已拆成獨立 job。
- `AI_HANDOFF.md` 的 2026-11-26 記錄包含 Linux build／vet／test／race／real-Coraza
  通過；這是先前執行紀錄，本次沒有重新執行，也沒有查驗遠端 CI。
- 最新交接記錄中 govulncheck 因外部存取受阻未完成；不能宣稱已清除所有漏洞。
  原生 VectorScan、硬體及完整目標環境驗收仍不可由 portable 測試替代。
- 文件記錄的 `e371979` 是先前 slice 的基底，不是本次查證的 HEAD。
  本次不執行 Git，也不推斷目前 branch、commit、已發布版本或 VM binary 身分。
- 既有總體狀態仍為 `IMPLEMENTED_TESTING_DEFERRED`。下列 **37 個新規劃 slice 全為 PLANNED**；
  即使某個 slice 延用已有程式，也仍需完成該 slice 的範圍核對與驗收。

## 能力與企業使用差距

| 面向 | 現在已有／規劃基線 | 距離企業使用仍缺什麼 | 對應 slices |
|---|---|---|---|
| 基本防護與欄位政策 | Coraza／CRS、網站／頁面／欄位政策、欄位例外、被動表單發現 | 正常與攻擊樣本驗收；量化誤擋、漏擋、調校成本；規則更新回歸 | E01.1～E01.2 |
| API 防護 | OpenAPI、schema、JWT、GraphQL、流程與 BOLA 候選分析 | 真實應用驗證；BOLA 候選不是物件授權結論；流程偵測不是全面阻擋 | E02.1～E02.2 |
| 抗濫用 | 限速、並發限制、TLS handshake 控制、IPv6 聚合 | 分散來源公平性、容量、降級；滿表新訪客保護；上游容量攻擊協作 | E03.1～E03.2 |
| HA 與可用性 | 雙節點設定同步、角色判斷、外部 VIP 整合方式 | 網路分割、雙主、重啟、更新中故障演練；切換時間與狀態損失 | E04.1～E04.2 |
| 管理與治理 | RBAC、操作稽核、草稿／審閱／套用 | 管理者 SSO／MFA、按網站授權、強制雙人覆核、集中機群治理 | E05.1～E05.4 |
| SOC 與追查 | Syslog、webhook、傳送健康、相關紀錄導覽 | 持久佇列、故障補送、長期搜尋、接收確認、工單閉環；缺失 slice 盤點 | E06.1～E06.3 |
| 發布與供應鏈 | 簽署更新、回滾、SBOM、來源／封包驗證工具 | 最新掃描／CI 證據、正式簽署、支援週期、修補時限、還原驗收 | E07.1～E07.3 |
| Bot／撞庫防護 | 既有限速可重用；管理主控台登入節流不等於受保護網站的撞庫防護 | 帳號與分散來源關聯、登入結果契約、挑戰／例外、已驗證合法機器人、誤傷控制 | E08.1～E08.3 |
| 裝置與行為信號 | 已有可信 client IP、部分 API session／sequence 基礎；不是完整裝置識別 | 有來源與可信度的信號、短期關聯、隱私／保存期、行為風險解釋與抗偽造 | E09.1～E09.2 |
| 威脅情報 | CRS 是規則來源；本地 allow／deny 不等於持續更新的情報服務 | 可信 feed、完整性／更新時間、TTL、例外、回滾、誤判處理與來源授權 | E10.1～E10.2 |
| 上傳檔案掃毒 | HTTP／body 檢查與上傳規則不等於惡意檔案掃描 | 掃描服務介接、轉送前判定、大小／解壓縮預算、故障處置、隔離與敏感檔案保護 | E11.1～E11.3 |
| CSRF | 不能由一般 CRS 或 JWT 檢查宣稱完整 CSRF 防護 | 網站 session 綁定、Origin／token 契約、瀏覽器流程相容、逐站導入 | E12.1～E12.2 |
| Cookie 完整性 | 解析／攻擊規則不等於應用 Cookie 防竄改 | 精確 Cookie 範圍、簽章與重放邊界、輪替／HA、應用相容與例外 | E13.1～E13.2 |
| WebSocket 訊息檢查 | 代理 upgrade 不等於持續檢查 frames／messages | 協定終結與重組、訊息 schema／大小／速率、壓縮預算、雙向檢查及安全關閉 | E14.1～E14.3 |

## 每個 slice 的交付與升級規則

每個 slice 的實作需另外獲得使用者批准。不可因文件列為 PLANNED 就自動開發。
實作必須同步修改底層邏輯、設定驗證／migration、API 權限、操作流程與相關文件；
不得只放開關、統計或候選分析後宣稱已有阻擋能力。

每個 slice 都要產出：

1. 範圍與威脅模型：保護／不保護什麼、可信資料、繞過方式、部署限制。
2. 設定與運作契約：預設模式、LEARN／DETECT／ENFORCE 適用性、失敗策略、容量／TTL、
   資料最小化、HA 語意、權限及稽核；不適用的欄位要明確標示。
3. 使用者流程：設定 → 檢查影響 → 審閱 → 套用 → 查看原因／健康 → 限時例外／撤回。
   例外必須有範圍與到期時間；不能默默放寬其他欄位、網站或模組。
4. 證據：正常、攻擊、取消、失敗、資源飽和、並發、重啟／設定變更、權限越界與回歸測試；
   發布必須使用同一份來源／binary／規則身分的驗證。
5. 精簡交接：記錄 changed scope、結果與下一步，連回本文件，避免把同一份長記錄複製到所有文件。

狀態使用 `PLANNED` → `IMPLEMENTED_TESTING_DEFERRED` → `TESTED` → `RELEASED`；
`PASS`／`FAIL`／`BLOCKED`／`NOT_RUN` 僅描述具體執行證據。
沒有執行的測試不得以靜態檢查、stub 或別份來源的結果補足。

## E00 — 同版本驗收基線（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E00.1 | 建立來源、binary、Go/module、CRS digest、設定 schema 與執行環境的驗收清單；核對最新 CI 與 govulncheck | 使用者提供／批准可驗證環境及必要唯讀存取 | 同版本 tidy／build／vet／完整 test／race／real-Coraza 及弱點掃描有原始紀錄；阻塞明列，未全通過不得提升發布狀態 |
| E00.2 | 建立可重複的正常／惡意流量與工作負載、效能／誤判／故障測試方法 | E00.1 | 測前約定 RPS、並發、p95／p99、CPU／RAM、body／upload 大小與誤擋／漏擋門檻；結果附環境與 corpus digest，不用虛構企業級數字 |

E00.1 是建議下一個 slice。這是驗收規劃，不要求為取得證據直接推送 main 或更改 GitHub 設定。

## E01 — 防護準確性與欄位政策（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E01.1 | 真實登入、註冊、留言、搜尋與上傳流量的 per-field／CRS 相容性驗收 | E00.2 | password 標點允許與 user_id 限制各自生效；例外不擴散到兄弟欄位；涵蓋 JSON、form、重複參數、編碼與邊界長度；輸出誤擋／漏擋與調校工時 |
| E01.2 | 規則更新的預覽、回放、差異、分批生效與撤回 | E01.1、E07.1 | 新舊規則在同 corpus 有比較；staging 不誤當 enforcement；撤回恢復舊有效版本；VectorScan 語意變更重學習，不能沿用未驗證狀態 |

## E02 — API 實際應用與授權邊界（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E02.1 | 在代表性 REST／GraphQL 應用驗證 OpenAPI、schema、JWT/JWKS 與 GraphQL 政策 | E00.2 | 正常、無效 token、issuer 失效、key rotation、schema drift、GraphQL 解析／深度／複雜度等有端到端結果；檢查實際後端是否收到請求 |
| E02.2 | 釐清 sequence／BOLA 候選的調查流程，設計可選應用授權契約 | E02.1 | 不能只用學習到的存取關係宣告 ownership；先交付候選解釋／確認／關閉流程。任何新物件授權 enforcement 都需另外批准契約與設計，不能默默提升 DETECT 權限 |

## E03 — 抗濫用、公平性與容量（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E03.1 | 多站、多來源、NAT／IPv6 共用、滿表與新訪客的限速公平性；設計必要的配額隔離 | E00.2 | 壓測已知／新訪客及其他站；量化 overflow 誤傷、記憶體上限與恢復；不得以 evict 活躍身分重發額度；清楚揭示同 /64 共用的取捨 |
| E03.2 | 慢連線、TLS handshake、queue／CPU／RAM 飽和的降級與上游協作手冊 | E03.1 | Go TLS 與外部 TLS frontend 分別驗證實際控制位置；依容量門檻呈現拒絕與恢復；線路型 DDoS 明列由上游服務／網路承擔，不宣稱本機 WAF 能吸收 |

## E04 — HA、故障與還原（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E04.1 | 設定／政策／secret／session／限速／告警／佇列的跨節點狀態矩陣及故障設計 | E00.1 | 明確區分共享與 node-local、同步衝突與舊版本處理；定義外部 VIP／LB 責任、split-brain 處置與可接受資料損失；兩端 NIC 名稱不強制一致 |
| E04.2 | 網路分割、雙主、程序／主機重啟、憑證輪替、滾動更新及備份還原演練 | E04.1、E07.2 | 記錄切換時間、請求／session／事件損失與重複；驗證 VIP 與實際流量；離線復原設定、政策、keys 及資料，不只確認 /healthz 回應 |

## E05 — 管理者身分與治理（4 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E05.1 | 管理者 OIDC SSO／MFA 契約與安全登入、登出、緊急帳號；SAML 另以 adapter 契約評估 | E00.1 | MFA 由可信 IdP 驗證並對應 session；state／nonce／PKCE、issuer／audience、群組角色、撤銷與 IdP 故障可測；本地 MFA／SAML 未實作不得顯示支援。API JWT 不等於管理 SSO |
| E05.2 | 按網站／資源授權、共享 pool／policy 影響分析、最小權限 service account | E05.1 | 所有讀／寫／匯出／測試／背景工作 server-side 檢查；跨站 ID 猜測與共享資源變更不能越權；既有全域 token 例外需明列與稽核 |
| E05.3 | 政策版本、強制雙人覆核、差異、到期例外、拒絕／撤回 | E05.2、E06.1 | 作者不能批准自己；批准綁定精確版本，修改後作廢；並發與 API／HA 路徑不能繞過；緊急處置權限與追查明確 |
| E05.4 | 集中機群 inventory、版本／健康漂移、分批套用、失敗暫停 | E05.2、E05.3、E07.2 | 控制面失效時資料面行為確定；節點身分與權限獨立；套用結果逐節點可追查，不把單節點成功顯示全機群成功 |

## E06 — SOC、追查與工單（3 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E06.1 | 持久 audit／通知 outbox、事件 ID、bounded disk、重試／背壓／保留期限 | E00.1、E04.1 | 異常斷電／重啟後可恢復；磁碟滿可觀察；保持請求路徑資源有界；以 at-least-once + idempotency 處理重複，不宣稱 exactly-once；終端接收確認須與 send 分開 |
| E06.2 | 事件匯出與長期搜尋契約、健康診斷、SIEM 接收驗證、資料脫敏 | E06.1、E05.2 | site／時間／request／incident ID 可查；區分本機樣本與外部完整紀錄；TTL、刪除、權限及遺失／重複可測；失敗原因不洩露 webhook token |
| E06.3 | 盤點缺失 SOC reader／開關功能，再實作 ticket adapter、事件生命週期與確認回寫 | E06.1、E06.2 | 先認證再檢查開關；清楚揭示 HA 範圍；工單去重、重送、解決／重開有實際 adapter 測試；Webhook 200 不等於已建工單。修補 proxy DNS 再解析殘餘風險或明確限制為受信任 egress proxy |

## E07 — 發布、修補與供應鏈（3 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E07.1 | 同版本 CI／vuln／CRS 更新證據、SBOM、provenance、簽署與驗證信任根 | E00.1 | 漏洞按可達性與風險處置；無法掃描不能算通過；組織批准 key／rotation／revocation；保護 main 所需 checks 列為獨立 GitHub 管理操作，不自行變更 |
| E07.2 | 乾淨目標 OS 安裝／升級／schema migration／降版限制／回滾／還原矩陣 | E07.1 | 有狀態與資料相容性測試；更新任一階段中斷可恢復；舊 schema 不被靜默破壞；測試實際服務、listen IP、權限及後端流量 |
| E07.3 | 支援 OS／架構／元件版本矩陣、修補時限、EOL、release notes、漏洞通報流程 | E07.1、E07.2 | 由維護者批准時限與責任；至少演練一次漏洞修補至簽署發布／回復流程；不虛構 SLA、合規認證或外部審查結果 |

## E08 — Bot 與撞庫防護（3 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E08.1 | 逐站登入 endpoint／帳號欄位／成功失敗信號契約；觀察帳號、來源與 session 關聯 | E01.1、E03.1 | 可辨識分散式撞同帳號與單來源多帳號；303／200 不直接當登入成功；帳號用 purpose-separated keyed pseudonym，不記錄密碼／完整 token；不以封鎖受害帳號造成永久 lockout |
| E08.2 | 有期限且防重放的挑戰／退避、逐站風險動作與非瀏覽器替代流程 | E08.1、E09.1 | LEARN／DETECT 先行；ENFORCE 需審閱；真實登入、NAT／IPv6、無 JS、無障礙、API／mobile 客戶端與重播均測試；風險信號不直接視為使用者惡意 |
| E08.3 | 合法機器人身分驗證、爬蟲政策、風險調校與繞過回歸 | E08.2、E09.2、E10.2 | 不憑 User-Agent 白名單；驗證機器身分／可撤銷例外；模擬住宅代理、低速與分散式自動化，報告誤傷與殘餘繞過，不宣稱消除所有 Bot |

## E09 — 裝置與行為信號（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E09.1 | 信號 schema、來源／可信度、短期第一方簽署識別與隱私設定 | E00.2 | 不把 IP 當裝置；區分直接 TLS 與 CDN／LB 信號；偽造 client header 無法提升信任；輪替、TTL、關閉與刪除可測；預設不做跨站追蹤或持久侵入式 fingerprint |
| E09.2 | 時序／速率／session 變化、可解釋風險聚合及調查 UI | E09.1 | 有界狀態、飽和與重啟語意；顯示原因與信號缺失；相同匿名輸入可重現決策；LLM 不持有即時阻擋權限；單一弱信號不能自動永久封鎖 |

## E10 — 威脅情報（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E10.1 | feed adapter、授權／格式／來源／完整性、更新預算、TTL、last-known-good 與回滾 | E07.1 | 防 SSRF／redirect／DNS 風險；大小與解析有界；損毀／過期／中斷可測；未選供應商前不假定免費或有商業授權；feed 不作可執行指令 |
| E10.2 | IP／CIDR／ASN 等逐類適用性、例外優先序、影響預覽與 DETECT→ENFORCE | E10.1、E03.1 | 情報有來源與到期；過期不無限延續；NAT／CDN／proxy 誤傷測試；營運者可撤回特定 feed／條目；不能將情報命中當成攻擊事實 |

## E11 — 上傳檔案掃毒（3 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E11.1 | 掃描服務 adapter、health／版本／簽章庫狀態，CLEAN／INFECTED／UNKNOWN／ERROR 結果契約 | E00.2 | 可用 mock 及實際所選引擎測試；引擎安裝／授權由使用者決定；掃描逾時、拒絕／部分掃描不能當 CLEAN；不因本 slice 對外傳送檔案 |
| E11.2 | 有界 spool／stream、multipart 解碼、原檔 digest 與掃描後轉送 gate | E11.1 | ENFORCE 下判定前後端收不到受保護檔案；驗證掃描與轉送的相同 bytes，避免 TOCTOU；大小／數量／archive depth／解壓比例／時間預算與清理有測試；加密壓縮檔明列 UNKNOWN |
| E11.3 | 逐站故障策略、隔離／刪除／權限／稽核與上傳回饋 | E11.2、E05.2、E06.1 | 測試 EICAR 安全測試檔與正常樣本、zip bomb fixture／大檔／引擎斷線；明確區分阻擋、放行但未掃描與掃描正常；隔離預設受限且有 TTL，不把檔案內容帶入通知／LLM |

## E12 — 應用 CSRF 防護（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E12.1 | 明確區分應用與 Admin API；逐站 session／Origin／Referer／Fetch Metadata／token 契約 | E01.1、E02.1 | 正常 SSO callback、SPA、API、跨站整合與登入 CSRF 有測試；SameSite／CORS／JWT 不單獨當作完整防護；無可靠 session binding 時拒絕顯示完整防護已啟用 |
| E12.2 | 與應用合作的 token 驗證，必要時 opt-in response adapter、key rotation／HA 與安全例外 | E12.1、E04.1 | token 綁定 session 與適用動作；缺失／偽造／重播依契約處理；form／header、快取／壓縮／CSP、跨分頁與 session 更新相容；不盲目重寫所有 HTML／JSON；排除 webhook endpoint 需窄範圍審閱 |

## E13 — Cookie 完整性（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E13.1 | Set-Cookie／Cookie 語意與逐站保護清單；Domain／Path／name 範圍、重複 cookie、server／client ownership | E01.1、E12.1 | 不自行接管應用 JWT／簽章驗證；可變動、JS 可寫及第三方 cookie 明確相容策略；正常登入、登出與 cookie 屬性不被破壞 |
| E13.2 | opt-in sidecar MAC／應用協作簽章、purpose-separated keys、雙 key 輪替／HA 與撤回 | E13.1、E04.1 | 竄改、刪除簽章、舊值重播、跨 site／path 搬移與 key 失效有測試；使用前先定義 server-issued bootstrap；MAC 不能承諾防 cookie 竊取，防重放須有 session／server state 契約 |

## E14 — WebSocket 訊息檢查（3 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E14.1 | 宣告支援的握手與傳輸矩陣，安全的雙向 frame parser／message reassembly | E00.2、E03.2 | 測 masking、fragment/control frame、UTF-8、close code、慢速碎片、壓縮與資源限制；HTTP/1.1 Upgrade 與 HTTP/2 extended CONNECT 分別列支援／不支援，不能靜默繞過 |
| E14.2 | 逐 endpoint／direction 的 text／binary／JSON schema、大小／速率與壓縮預算 | E14.1、E02.1 | 實際訊息在轉送前檢查；阻擋的 message 不部分流入後端；跨 frame 攻擊、解壓炸彈、正常大訊息與 backpressure 有測試；Coraza HTTP 檢查不自動等於 WS payload 檢查 |
| E14.3 | LEARN／DETECT／ENFORCE、事件／session 關聯、斷線原因與長連線變更／HA 演練 | E14.2、E06.1、E04.1 | 正常即時應用端到端驗收；政策更新對既有連線明確；未知 subprotocol 不默認已檢查；檢查失效不靜默降成 raw tunnel；close 原因不洩露敏感訊息 |

## 建議執行順序與產品里程碑

這是依賴與優先序，不是工期承諾；同組內仍依每列前置條件排序。

| 里程碑 | 範圍 | 完成後可宣稱的能力／限制 |
|---|---|---|
| M0：同版本證據 | E00.1 → E00.2、E07.1 | 知道哪些版本／情境已驗證；不等於整體企業發布資格 |
| M1：可信內部試點 | E01.1、E02.1、E03.1～E03.2、E04.1、E06.1、E07.2 | 在核准的工作負載與故障策略內試點；先完成持久稽核／還原 |
| M2：治理與營運 | E05.1～E05.3、E06.2～E06.3、E04.2、E07.3、E01.2、E02.2 | 身分、覆核、追查、故障及修補流程可驗證；不擴張 API detector 權限 |
| M3：登入與自動化濫用 | E09.1～E09.2、E10.1～E10.2、E08.1～E08.3 | 在代表性登入／Bot 測試下有誤傷與繞過報告；不能僅以幾個風險分數稱為成熟 Bot 防護 |
| M4：瀏覽器與上傳 | E12.1～E12.2、E13.1～E13.2、E11.1～E11.3 | 已整合網站契約內的 CSRF／Cookie 完整性與掃毒；未知／不相容情境顯示限制 |
| M5：即時應用與機群 | E14.1～E14.3、E05.4 | 支援矩陣內的 WS 訊息檢查與受控多節點治理 |

若目前業務已有重要上傳或 WebSocket，對應設計／驗收可提早，
但不可跳過前置依賴，也不可在驗收前顯示「已受保護」。
M0～M5 不能取代獨立安全審查、營運支援與組織的正式風險接受。

## 下次接手

建議先請使用者批准 **E00.1：同版本驗收基線**，取得或確認可用的 Linux／VM、
精確來源／binary、CRS 與設定版本，以及最新 CI／govulncheck 證據。
若已存在相同範圍的有效結果，先核對並重用，避免重做；缺少存取就明列 BLOCKED。
本次沒有新增防護實作、重跑 runtime suites、產生 release、改 GitHub 設定或執行 Git。

<!-- documentation-review: 2026-12-08; classification: enterprise roadmap and slice plan; current-authority: DOCUMENTATION_INDEX.md -->

<!-- documentation-review: 2026-12-22; classification: roadmap / planning record; current-authority: DOCUMENTATION_INDEX.md -->
