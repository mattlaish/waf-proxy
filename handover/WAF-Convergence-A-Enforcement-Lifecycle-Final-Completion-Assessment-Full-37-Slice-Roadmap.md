> **Documentation review 2026-12-22:** planning record. Its status lines are dated; the slice definitions and criteria remain the reference. Current status: `CONVERGENCE_A_F_EVIDENCE_2026-12-22.md` and `DOCUMENTATION_INDEX.md`. Known stale points: `MARKDOWN_REVIEW_2026-12-22_IMPORTED.md`.

# WAF — Full 37-Slice Roadmap / A 最終功能收斂（唯讀附加文件）

日期：2026-12-10 14:44:34 UTC+8。唯讀判定，**提案／未授權進一步實作**。不是新增 Slice、子階段、正式 Gate 或新版本。

唯一基線：`WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Enforcement-Lifecycle-Worktree-NO-GO.zip`，SHA-256 `a82dd36d847b0122afe68337def3d654cbf7a3886dee183ac30770157175adba`，5,347,970 bytes；774 regular file entries；現行 Manifest 773/773（SHA-256 `e1f8a9de7d717b9bd8d2bff776db463689b13855fa4d66d152104ba42faec646`）；CRC、安全相對路徑、唯一名稱、regular file、5/5 detached、內外 Ledger byte identity、37/37 原始 scope/dependencies/acceptance 一致。歷史 `release-evidence/SOURCE_MANIFEST.sha256` 的 61 缺失與 115 差異為繼承報告，未重跑，不是現行 Manifest。既有 Artifact Gate 的 deterministic repack／clean extract parity 是繼承證據，本次未重做。

方法：直接從 ZIP 讀取原始 Roadmap、原始 API Roadmap、E05.3 R5、E05.2 R1、E06.1 R1、原始六工作包文件、最新 Ledger 及選定程式接合點；不執行程式、不修改 ZIP/來源、不做全面 code review/Build/測試/掃描/Git/CI/部署。未檢視所有函式或每個歷史證據，不宣稱全路由安全、無缺陷或驗收。

正式狀態：36 PARTIAL / 1 PLANNED (E04.2) / 0 accepted；A PARTIAL／IMPLEMENTED_UNTESTED，B–F NOT_STARTED；87 歷史 gates 保留；R33 sole numbered ancestor；scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false；Production NO-GO；配對 installer NOT_BUILT。

## 現行工作包順序

A: PARTIAL — 依下方五項本機完成條件停止無限擴張；B–F NOT_STARTED，原本六工作包內容、順序與依賴保留。E04.2 PLANNED。

## 判定

**A 尚不能結束本機實作，亦不應無限延伸。** 以下五項是有限的結束條件，不是五個新工作包或新增 Gate；五項均尚未有足夠來源證據判定完成。C2 是有限操作清冊缺口，不代表所有現有操作失效。原本的 A 只負責共用管理／保存／復原；B–F 特定應用與 HA 功能不可偷渡為 A 的完成條件。

完成條件使用 `SOURCE_CLOSED`（建議分析標籤，非正式 Roadmap 狀態）：已承諾本機操作具備安全實作、必要負面路徑有實際程式與待測方法、與既有權威接合、無已知必要本機缺口；外部/驗收依賴有明確 owner/evidence/阻擋狀態。只有五項全部符合才建議 A 本機實作停止；任何原始要求未被保留或無等效安全入口不得算完成。若某項只能靠外部契約完成，拆分其本機部分與外部 obligation，外部依然 OPEN，不推導 scope_complete/release_eligible。正式 `PARTIAL` 不改；不自行開始 B。

## C1 — 已承諾的政策生命週期與 Issuer 管理

- 狀態：OPEN_SOURCE_GAP（來源判定，非測試結果）。原始依據：E02.1/E05.2/E05.3；API-4/5/8。
- 已有來源（不重做）：Positive Schema 已具備模式、啟用、例外及回滾入口；GraphQL 已具備單 Endpoint 模式轉換及編輯；Identity 有既有 Issuer 下的 DETECT/ENFORCE。不得重寫引擎。
- 直接查核證據／缺口：API_SECURITY_ROADMAP.md:300–335 明列 scoped exceptions、prior profile+mode rollback；core_positive_lifecycle.go:44,62–116 拒絕 ENFORCE 新例外與跨 Profile 回滾，且 promotion 拒絕 Enabled exception。API-5 原文 341–359 明列 issuer config/refresh，admin.go:478–485 有路由，policy_review.go:50–65 的 mutation allow-list 未納入 issuer upsert/refresh；identity_api5.go:1499–1527 底層仍為舊直接寫入/refresh。API-8 原文 439–454 要求 policy edit 或 bound schema change 回 LEARN；core_graphql_maintenance.go 的 isolated lane 與現行 status 明列多政策/Named Operation 缺口。
- 有限結束條件：利用既有 Store/Review/Prepared-Published：可操作地完成精確 Profile 版本更新與回滾，及受限、可到期、可撤銷的 ENFORCE 例外（不得全域 bypass）；不能以先降級全部防護充當例外。原有先 LEARN/DETECT 再 ENFORCE 原則保留；回滾至阻擋版本亦需原有精確授權/當前支援與安全條件。GraphQL 保留已承諾的 Named Operation/Endpoint 選擇，政策/Schema 變更必須清楚回 LEARN 或拒絕影響其他政策；不要求任意同端點混用。Identity 恢復至少一條既有 Issuer 建立、更新/撤回及受控 refresh 管理路徑，依既有信任驗證/網路邊界，防止靜默降低既有 ENFORCE；本機管理程式與真實 IdP 資料分離。實際操作均沿用目前 MFA、scope、精確版本、audit、pending recovery。
- 排除不必要擴張／保留外部義務：任意永久/通用例外、直接 LEARN→ENFORCE、全組合熱切換、新 JWT/GraphQL 引擎不必要；實際 IdP/JWKS/Key rotation 與應用 corpus 是 X/Q。若原有具名政策契約要縮小，須 owner 決定，不能本次自動排除。

## C2 — 有限管理操作清冊與資源授權

- 狀態：OPEN_BOUNDED_CATALOG（來源判定，非測試結果）。原始依據：E05.1/E05.2/E05.3/E01.2/E02.2。
- 已有來源（不重做）：有 Node/Pool/Site/Listener、TLS staged pair rotation、Profile、Page、Contract Import/Match/Compare、調查 workflow、Local session revocation、Scope grant/export/test/virtual patch 的有界來源。
- 直接查核證據／缺口：原始 E05.2 是所有已提供讀寫/匯出/測試/背景工作 server-side check，不是要求新建每種 Job；E05.2_R1_SITE_RESOURCE_SCOPED_RBAC.md:9,35 明定未委派全域路由保持 global-only。admin.go:374–443,459–535 與 policy_review.go:50–65 顯示 legacy direct routes 和受控入口並存；core_site_lifecycle.go/core_site_tls.go/core_tls_rotation.go/core_profile_inventory.go 為已有有限管理路徑。
- 有限結束條件：只對原始承諾及現行 UI/CLI 真正提供的操作建立有限 operation catalogue：作用資源、最小角色、scope、共享依賴影響、live recheck、可操作入口、audit/持久化/撤回。不必每一個 legacy URL 都開放，但原已承諾功能若沒有等效路徑，須修正接合或保留 owner scope decision。所有未支援操作拒絕且 UI 不宣稱可用；舊全域 token 例外明列稽核。確認本機已審閱的 staged TLS 更新、退役/失敗復原及既有 rule lifecycle 足以完成代表性 standalone 管理 journey；遇到實際必需而缺少的操作才補。
- 排除不必要擴張／保留外部義務：不新增 scoped full-proxy runner、job engine、全域設定委派、強制雙人覆核、GUI 大改、ACME CA/HSM/任意 listener。SAML 是原文另評估。HA 寫入屬 F；E05.3 R5 owner decision 保留。既有明示承諾若超出現有 support，標示未決而非豁免。

## C3 — 管理交易的不確定復原與證據保留

- 狀態：OPEN_SOURCE_GAP（來源判定，非測試結果）。原始依據：E02.2/E05.3/E06.1/E07.2。
- 已有來源（不重做）：六個 API Store 有 Prepared/Published、精確終結及觀察式復原；部分 marker-clear recovery 已實作。既有 Policy Journal、audit rotation/reconciliation 亦已存在。
- 直接查核證據／缺口：core_orphan_diagnostics.go:13–14,123 明示 absence 不等於未執行，orphan_proven=false/automatic_replay=false/state_changed=false。core_prepared_store.go:56–68 依精確 retained audit。最新實作紀錄仍列 Intent-before-prepared、其他 store、retention；audit_archive.go:298–340 有有界 rotation，不能把存在 rotation 認作完整交易證據保全。
- 有限結束條件：在既有受管寫入權威範圍定義唯一可恢復的 transaction boundary；新 Intent 不得產生無法定位的前置狀態，或必須有可證明未發布的終結/人工恢復路徑。處理已存在孤立紀錄時只承認可證明事實；缺證據保留 fence+有界離線 restore/explicit recovery disposition，不強求自動成功。所有承諾受管寫入（六 API Store、Policy Journal及 catalogue 實際其他 store）需精確重啟/失敗 disposition，持久化保留所需 evidence 或拒絕會破壞復原證據的 reclaim/rotation/restore；不能由過期自動解除。
- 排除不必要擴張／保留外部義務：不建立通用跨 Store ACID DB、全域自動重播或不可破壞的永久外部 Ledger。歷史已遺失證據不造假；外部 tamper anchor/獨立 Generation Authority 是 X。正式 crash/ENOSPC/power cut 為 Q。

## C4 — 有界事件耐久性與真實傳送狀態

- 狀態：OPEN_SOURCE_GAP（來源判定，非測試結果）。原始依據：E06.1；E06.2/3 共用。
- 已有來源（不重做）：Outbox fsync snapshot、retry/TTL/event ID、同步 admission 選項、Security History 同步入口、已知拒絕與提交不確定分類均存在。
- 直接查核證據／缺口：原始 E06.1 明列 bounded disk、at-least-once + idempotency、send 與 terminal receipt 分開。E06.1_R1_PERSISTENT_AUDIT_AND_NOTIFICATION_OUTBOX.md:11–22 說明 pre-commit loss 與 receiver dedup；notify.go:201–248 選用同步，預設 queue；250–287 完成 transport/receipt；package 等現有契約不等於所有 producer 已獲 durable admission。
- 有限結束條件：限定原始承諾的管理 audit／通知事件及已宣稱持久的安全歷史：建立實際 producer→admission→persist→retry/terminal outcome 清冊，修正必要路徑的靜默遺失或錯誤成功聲明；durably admitted event 在支援保存期內可恢復且 ID 穩定，未入列/容量拒絕/不確定可辨；保持 hot path 資源有界，禁止以無界同步 IO 保證零遺失；對已有 receipt 能力保留驗證狀態，標準 Syslog 未驗證收件明確 UNCONFIRMED。補必要的本機復原/保存/背壓接合，不另寫 outbox。
- 排除不必要擴張／保留外部義務：不要求所有 access/debug/telemetry 零遺失、exactly-once、所有 Producer 同步 fsync。外部 receiver dedup/ACK、保存政策、可接受損失、實際 throughput/RPO 是 X/Q；不得新增未授權 SIEM connector 或外部 SOC。

## C5 — 受支援狀態及規則／憑證保全矩陣

- 狀態：OPEN_SOURCE_GAP（來源判定，非測試結果）。原始依據：E01.2/E07.2；E06.1/E05.3 共用。
- 已有來源（不重做）：既有 guarded maintenance、exact target、Backup/HOLD、12 API state types、rulebundle captured closure、TLS leaf pin/captured pair、現行本機 generation lineage 保護。
- 直接查核證據／缺口：package_api_state.go:19–43 明示 format compatibility 非全部 cross-store invariants；115–218 對特定 store 作 graph/pending 檢查。tools/waf_offline_maintenance.py:migrate_api_version_bytes 明示只修改 version token，不轉換語意；package_check_state/stage_restore 是既有 authority。已交付 captured rule dependency checker，外部路徑拒絕；歷史文檔記錄 full semantic migration 尚未完成。
- 有限結束條件：以實際受支援的 DEB/RPM/standalone current state 及已承諾相容版本為有限矩陣：每項持久 state/secret/key/rule/cert/review/receipt 的 owner、capture/lock、版本、跨引用、restore順序、target validation、rollback/refusal；僅對真有語意差異的受支援版本實作必要 migration，不為每個舊版造 converter。確保現有可用管理路徑的 rule/cert 依賴能在受管根完整保存，或明確預檢拒絕；不得靜默遺失或讓舊版接管。保存現存 generation lineage／退役紀錄，未知外部 lineage 不能宣稱無復活。沿用 existing Backup/HOLD 與 exact target，不增新 recovery engine。
- 排除不必要擴張／保留外部義務：不要求任意歷史格式、任意外部 Include/WorkingDirectory、任意降版或所有資料全同步；外部規則/憑證來源與獨立 lineage 信任屬 X，未決不能當已完成。實機安裝、upgrade interruption、restore、rollback、listen IP/permissions/backend flow 屬 Q。

## 選用擴充／外部／驗收分類（不豁免）

| 議題 | 分類 | 保留條件 |
|---|---|---|
| 新 Scoped Job / 全代理測試 | O | E05.2 要已支援操作授權；已交付 request-phase test 不重做。若既有產品明確承諾該操作且無等效入口，回 C2，不得自行排除。 |
| 自動 ACME / HSM / CA / 任意 TLS topology | O/X | 不為 A 強制新引擎；已有 staged rotation。過期前任的緊急替換如果是必要既有維護 journey，依 C2 明確支持或拒絕並保留安全恢復，不可無限延伸。真實 CA/renewal contract 另議。 |
| 任意 Profile 降低防護 / arbitrary exception | O | 保留既有強化更新；已有受限政策版本管理。原有受控例外及回滾不可被 O 名義取消（C1）。 |
| SAML / 本地 MFA | O/X | 原文 adapter 評估，未實作不得顯示支援。 |
| 獨立 Generation Authority、全主機遺失 | X | 本機 lineage 已有；需可信外部 custody 與 restore lineage，未決保持 OPEN，不自建 Central。 |
| 真實 IdP/JWKS、撤銷、key rotation | X/Q | 管理面 Issuer 本機 authoring 屬 C1；真實外部身份與失效/撤回驗收不可虛構。 |
| Receiver ACK / dedup | X/Q | 本機分開 send/receipt 屬 C4；真實接收方證據另取，Syslog 不加新 connector。 |
| 外部規則/憑證/自訂目錄 | O/X | 已支援的受管根由 C5 完成；若實際批准部署依賴外部根，補 custody 合約，不自動承諾任意路徑。 |
| HA state/fencing、Fleet、應用 co-binding | B–F | 原有 obligations 全保留，不開始。 |
| Build / Regression / Native / RTO/RPO / 容量 | Q | 實際同版本、明確批准、完整 native recovery；NOT_RUN/DEFERRED，不視為 PASS。 |

## 最小執行順序（非新增階段）

C1+C2：只補明確已承諾管理操作；C3+C4：共用持久化/事件權威；C5：覆蓋前四項涉及的現行狀態與實際支援版本。可合併成一次有界來源整合，不規定每條另出 ZIP，不預設五輪交付。先讀現有實作再改；新發現問題先判斷是否原始契約缺口/可重現 defect/外部或 Q，而非一律擴張完成條件。涉及 external trust 時不做 mock 代替真實證據。全部 source criteria 滿足後停止 A 實作，保留正式驗收及全部原始狀態，請 owner 判定是否進下一工作包；不能安全完成的項目留 OPEN，不稱完成。

## 原始契約的有效治理

E05.3 immutable 原文仍是雙人覆核，2026-12-08 R5 owner 明確改單人授權；原文保留歷史，不把雙人當新必要功能。E06.2 standard Syslog、E06.3 local SOC、E02.2 DESIGN_ONLY、E08–10 advisory、E05.4 Fleet scope retained、standalone optional HA 原樣。87 inherited gates 未重跑，原始 37 契約及依賴有效。

## 全部 37 項原始契約與現行狀態

以下逐字保留最新 Ledger 的 scope/dependencies/acceptance/remaining/evidence；未改正式狀態。E05.3 原文是歷史，適用 R5 修訂。

### E00.1 — PARTIAL

- 原始 Scope：建立來源、binary、Go/module、CRS digest、設定 schema 與執行環境的驗收清單；核對最新 CI 與 govulncheck
- 原始 Dependencies：使用者提供／批准可驗證環境及必要唯讀存取
- 原始 Acceptance：同版本 tidy／build／vet／完整 test／race／real-Coraza 及弱點掃描有原始紀錄；阻塞明列，未全通過不得提升發布狀態
- Last source：waf-proxy.zip
- Evidence：E00.1 R1/R2 detached qualification; remote historical CI not exact candidate
- Remaining：Pinned full Go/Coraza, effective CRS, live binary/config, current vulnerabilities
- Formal accepted：false

### E00.2 — PARTIAL

- 原始 Scope：建立可重複的正常／惡意流量與工作負載、效能／誤判／故障測試方法
- 原始 Dependencies：E00.1
- 原始 Acceptance：測前約定 RPS、並發、p95／p99、CPU／RAM、body／upload 大小與誤擋／漏擋門檻；結果附環境與 corpus digest，不用虛構企業級數字
- Last source：WAF-Enterprise-E00.2-R33-Implementation-First-Qualification-Methodology-Worktree-NO-GO.zip
- Evidence：Implementation First: methodology, 31 NOT_RUN case/procedure rows, 17 candidate corpus samples, unapproved target/campaign and NOT_RUN evidence templates; existing wafbench/wafqualify reused unchanged; no execution
- Remaining：E00.1 PARTIAL unwaived; real lab, independently approved target/workload and corpus labels, actual full-proxy/accuracy/fault and supplemental telemetry/receipt evidence, real application/native/HA qualification and all original acceptance OPEN; no threshold or test execution approved
- Formal accepted：false

### E01.1 — PARTIAL

- 原始 Scope：真實登入、註冊、留言、搜尋與上傳流量的 per-field／CRS 相容性驗收
- 原始 Dependencies：E00.2
- 原始 Acceptance：password 標點允許與 user_id 限制各自生效；例外不擴散到兄弟欄位；涵蓋 JSON、form、重複參數、編碼與邊界長度；輸出誤擋／漏擋與調校工時
- Last source：WAF-Enterprise-M1-E01.1-R2-Complete-Source-NO-GO.zip
- Evidence：4 top + 33 sub PASS (exact extracted rules, stdlib) (M1 Closeout on E07.2; historical relative to E05.2)
- Remaining：115 inherited Coraza transaction cases unexecuted; real CRS/corpus/accuracy/tuning
- Formal accepted：false

### E01.2 — PARTIAL

- 原始 Scope：規則更新的預覽、回放、差異、分批生效與撤回
- 原始 Dependencies：E01.1、E07.1
- 原始 Acceptance：新舊規則在同 corpus 有比較；staging 不誤當 enforcement；撤回恢復舊有效版本；VectorScan 語意變更重學習，不能沿用未驗證狀態
- Last source：WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Credential-Policy-Authoring-Worktree-NO-GO.zip
- Evidence：Implementation First: native CRS Include/data snapshot, effective same-corpus response replay, one-site governed version/rollback, fresh backend health and managed-source target checker; NOT_RUN | Prior source: WAF-Enterprise-E01.2-R33-Implementation-First-CRS-Bundle-Lifecycle-Worktree-NO-GO.zip | Convergence A: Reviewed inventory changes pin existing loaded rules across rebuild/rollback; external rule custody and actual lifecycle recovery remain open. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Worktree-NO-GO.zip | Convergence A: Isolated runtime settings rebuild/rollback uses existing exact rule pins; external rule custody/recovery remain open. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Continuation-Worktree-NO-GO.zip | Convergence A: Direct rule entry custody in fixed captured image and existing managed-rule checker on source restore; transitive legacy dependency custody still open. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Remaining-Worktree-NO-GO.zip | Convergence A: Existing closed rulebundle/Coraza parser checks captured rule dependency closure with exact target; unsupported external paths remain refused. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Integrated-Worktree-NO-GO.zip | Convergence A: Reviewed basic site lifecycle exact rule pins and guarded captured target core-state receipt; external rule closure remains open. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Lifecycle-Recovery-Worktree-NO-GO.zip | Convergence A: Captured rule closure retained; pinned native TLS credential pair custody on guarded target; external rule dependencies open. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-TLS-Authoring-Worktree-NO-GO.zip | Convergence A: Existing captured rule and TLS pair custody reused for deterministic staged rotation; full external dependency custody open. Source-only; tests NOT_RUN.
- Remaining：Native CRS bundle, effective request/response replay, bounded backend health and managed-source compatibility implemented NOT_RUN; unsupported custom dependency roots/formats, universal downgrade and end-to-end health/custody remain; E01.1/E07.1 formally unaccepted; all qualification deferred | A remains PARTIAL; Reviewed inventory changes pin existing loaded rules across rebuild/rollback; external rule custody and actual lifecycle recovery remain open. | A remains PARTIAL; Isolated runtime settings rebuild/rollback uses existing exact rule pins; external rule custody/recovery remain open. | A remains PARTIAL; Direct rule entry custody in fixed captured image and existing managed-rule checker on source restore; transitive legacy dependency custody still open. | A remains PARTIAL; Existing closed rulebundle/Coraza parser checks captured rule dependency closure with exact target; unsupported external paths remain refused. | A remains PARTIAL; Reviewed basic site lifecycle exact rule pins and guarded captured target core-state receipt; external rule closure remains open. | A remains PARTIAL; Captured rule closure retained; pinned native TLS credential pair custody on guarded target; external rule dependencies open. | A remains PARTIAL; Existing captured rule and TLS pair custody reused for deterministic staged rotation; full external dependency custody open.
- Formal accepted：false

### E02.1 — PARTIAL

- 原始 Scope：在代表性 REST／GraphQL 應用驗證 OpenAPI、schema、JWT/JWKS 與 GraphQL 政策
- 原始 Dependencies：E00.2
- 原始 Acceptance：正常、無效 token、issuer 失效、key rotation、schema drift、GraphQL 解析／深度／複雜度等有端到端結果；檢查實際後端是否收到請求
- Last source：WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Enforcement-Lifecycle-Worktree-NO-GO.zip
- Evidence：4 top + 32 sub PASS (33 leaf); isolated HTTP capture/envelope/JSON (M1 Closeout on E07.2; historical relative to E05.2) | Prior source: WAF-Enterprise-M1-E02.1-R1-Complete-Source-NO-GO.zip | Convergence A: Exact advisory schema candidate review with v2 pending snapshot, guarded terminal evidence reconciliation; positive schema/GraphQL and other API authoring remain fenced. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Continuation-Worktree-NO-GO.zip | Convergence A: Exact advisory JSON OpenAPI import and v2 pending state; GET drift no longer writes bindings; other authoring remains fenced. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Remaining-Worktree-NO-GO.zip | Convergence A: Actual exact reviewed site-bound Match and same-contract version Compare, v3 graph and prepared/published state; advisory only. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Integrated-Worktree-NO-GO.zip | Convergence A: Schema v3 prepared/published cancellation and clean migration; other API authoring still open. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Lifecycle-Recovery-Worktree-NO-GO.zip | Convergence A: Existing GraphQL schema and LEARN policy authoring with exact preview-confirm and v2 prepared/published recovery; mode/delete and identity/positive schema open. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-TLS-Authoring-Worktree-NO-GO.zip | Convergence A: Reviewed GraphQL unbound schema/LEARN maintenance, new positive profile without replacing deployment, Identity DETECT against existing enabled issuer, two v2 stores with prepared/published recovery; enforcement transitions and external trust open. Source-only; tests NOT_RUN.; Positive Schema bounded non-ENFORCE lifecycle and GraphQL/Identity reviewed DETECT removal; source-only NOT_RUN; Reviewed explicit Positive Schema, isolated GraphQL and existing Identity policy mode transitions; no real backend/JWKS qualification; source-only NOT_RUN
- Remaining：Complete runtime/backend and application policy, 21 authored proxy cases, external issuer | A remains PARTIAL; Exact advisory schema candidate review with v2 pending snapshot, guarded terminal evidence reconciliation; positive schema/GraphQL and other API authoring remain fenced. | A remains PARTIAL; Exact advisory JSON OpenAPI import and v2 pending state; GET drift no longer writes bindings; other authoring remains fenced. | A remains PARTIAL; Actual exact reviewed site-bound Match and same-contract version Compare, v3 graph and prepared/published state; advisory only. | A remains PARTIAL; Schema v3 prepared/published cancellation and clean migration; other API authoring still open. | A remains PARTIAL; Existing GraphQL schema and LEARN policy authoring with exact preview-confirm and v2 prepared/published recovery; mode/delete and identity/positive schema open. | A remains PARTIAL; Reviewed GraphQL unbound schema/LEARN maintenance, new positive profile without replacing deployment, Identity DETECT against existing enabled issuer, two v2 stores with prepared/published recovery; enforcement transitions and external trust open.; original obligations retained; see CORE_GOVERNANCE_STATE_RECOVERY_POLICY_LIFECYCLE.md; original obligations retained; see CORE_GOVERNANCE_STATE_RECOVERY_ENFORCEMENT_LIFECYCLE.md
- Formal accepted：false

### E02.2 — PARTIAL

- 原始 Scope：釐清 sequence／BOLA 候選的調查流程，設計可選應用授權契約
- 原始 Dependencies：E02.1
- 原始 Acceptance：不能只用學習到的存取關係宣告 ownership；先交付候選解釋／確認／關閉流程。任何新物件授權 enforcement 都需另外批准契約與設計，不能默默提升 DETECT 權限
- Last source：WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Lifecycle-Recovery-Worktree-NO-GO.zip
- Evidence：Implementation First: existing BOLA/sequence retained evidence, exact SHA/revision bound metadata review, named MFA standalone, existing store/audit, UI; optional application authorization design only; NOT_RUN | Prior source: WAF-Enterprise-E02.2-R33-Implementation-First-Investigation-Workflow-Worktree-NO-GO.zip | Convergence A: Strict directory sync on investigation writes; exact intent correlation; runtime uncertain fence, no authoritative closure while uncertain; restart reconciliation still open. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Worktree-NO-GO.zip | Convergence A: BOLA/sequence v2 pending marker persists uncertainty and exact terminal audit proof permits explicit reconciliation; missing terminal and other stores unresolved. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Continuation-Worktree-NO-GO.zip | Convergence A: Missing terminal explicit published-state recovery with exact durable snapshot and retained intent; orphan diagnostics only, unresolved evidence stays fenced. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Remaining-Worktree-NO-GO.zip | Convergence A: Contract prepared-base cancel extends existing recovery authority; BOLA/schema prepublication and other orphan obligations retained. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Integrated-Worktree-NO-GO.zip | Convergence A: BOLA v3 prepared/published cancellation, retained original audit intent and explicit recovery; pre-marker orphans remain. Source-only; tests NOT_RUN.
- Remaining：Bounded candidate investigation implemented untested; full durable/cross-node evidence and atomic audit not claimed; actual application-specific authorization requires separate approval; E02.1 formally unaccepted; all qualification deferred | A remains PARTIAL; Strict directory sync on investigation writes; exact intent correlation; runtime uncertain fence, no authoritative closure while uncertain; restart reconciliation still open. | A remains PARTIAL; BOLA/sequence v2 pending marker persists uncertainty and exact terminal audit proof permits explicit reconciliation; missing terminal and other stores unresolved. | A remains PARTIAL; Missing terminal explicit published-state recovery with exact durable snapshot and retained intent; orphan diagnostics only, unresolved evidence stays fenced. | A remains PARTIAL; Contract prepared-base cancel extends existing recovery authority; BOLA/schema prepublication and other orphan obligations retained. | A remains PARTIAL; BOLA v3 prepared/published cancellation, retained original audit intent and explicit recovery; pre-marker orphans remain.
- Formal accepted：false

### E03.1 — PARTIAL

- 原始 Scope：多站、多來源、NAT／IPv6 共用、滿表與新訪客的限速公平性；設計必要的配額隔離
- 原始 Dependencies：E00.2
- 原始 Acceptance：壓測已知／新訪客及其他站；量化 overflow 誤傷、記憶體上限與恢復；不得以 evict 活躍身分重發額度；清楚揭示同 /64 共用的取捨
- Last source：WAF-Enterprise-M1-E03.1-R1-Complete-Source-NO-GO.zip
- Evidence：22 top + 14 sub PASS race; cross E03.2 PASS (M1 Closeout on E07.2; historical relative to E05.2)
- Remaining：Approved distributed workload, overflow collateral refusal, actual memory/throughput/recovery
- Formal accepted：false

### E03.2 — PARTIAL

- 原始 Scope：慢連線、TLS handshake、queue／CPU／RAM 飽和的降級與上游協作手冊
- 原始 Dependencies：E03.1
- 原始 Acceptance：Go TLS 與外部 TLS frontend 分別驗證實際控制位置；依容量門檻呈現拒絕與恢復；線路型 DDoS 明列由上游服務／網路承擔，不宣稱本機 WAF 能吸收
- Last source：WAF-Enterprise-M1-E03.2-R1-Complete-Source-NO-GO.zip
- Evidence：11 top + 9 sub PASS race; 12 TLS frontend PASS incl real nginx reduced cap; cross E03.1 PASS (M1 Closeout on E07.2; historical relative to E05.2)
- Remaining：Production caps, multi-worker/reload, CPU/RAM/latency, client impact; upstream review
- Formal accepted：false

### E04.1 — PARTIAL

- 原始 Scope：設定／政策／secret／session／限速／告警／佇列的跨節點狀態矩陣及故障設計
- 原始 Dependencies：E00.1
- 原始 Acceptance：明確區分共享與 node-local、同步衝突與舊版本處理；定義外部 VIP／LB 責任、split-brain 處置與可接受資料損失；兩端 NIC 名稱不強制一致
- Last source：WAF-Enterprise-M1-E04.1-R1-Complete-Source-NO-GO.zip
- Evidence：8 top + 24 sub PASS race/vet, real HTTPS, extracted handler with adapters (M1 Closeout on E07.2; historical relative to E05.2)
- Remaining：Approved RPO/RTO/loss/fencing, full Apply/persistence, policy drift/replay; actual native HA/E04.2 separately planned
- Formal accepted：false

### E04.2 — PLANNED

- 原始 Scope：網路分割、雙主、程序／主機重啟、憑證輪替、滾動更新及備份還原演練
- 原始 Dependencies：E04.1、E07.2
- 原始 Acceptance：記錄切換時間、請求／session／事件損失與重複；驗證 VIP 與實際流量；離線復原設定、政策、keys 及資料，不只確認 /healthz 回應
- Last source：
- Evidence：No new slice implementation/qualification evidence
- Remaining：記錄切換時間、請求／session／事件損失與重複；驗證 VIP 與實際流量；離線復原設定、政策、keys 及資料，不只確認 /healthz 回應
- Formal accepted：false

### E05.1 — PARTIAL

- 原始 Scope：管理者 OIDC SSO／MFA 契約與安全登入、登出、緊急帳號；SAML 另以 adapter 契約評估
- 原始 Dependencies：E00.1
- 原始 Acceptance：MFA 由可信 IdP 驗證並對應 session；state／nonce／PKCE、issuer／audience、群組角色、撤銷與 IdP 故障可測；本地 MFA／SAML 未實作不得顯示支援。API JWT 不等於管理 SSO
- Last source：WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Worktree-NO-GO.zip
- Evidence：E05.1 3 top +42 sub; repeated on E05.2 selected component, HTTPS synthetic IdP | Prior source: WAF-Enterprise-M2-E05.1-R1-Complete-Source-NO-GO.zip | Convergence A: Exact expiry and live revoke/session checks under apply serialization; local revocation on audit failure; external IdP and distributed revoke remain open. Source-only; tests NOT_RUN.
- Remaining：Real IdP/browser/full product, revocation and HA; local emergency token not MFA | A remains PARTIAL; Exact expiry and live revoke/session checks under apply serialization; local revocation on audit failure; external IdP and distributed revoke remain open.
- Formal accepted：false

### E05.2 — PARTIAL

- 原始 Scope：按網站／資源授權、共享 pool／policy 影響分析、最小權限 service account
- 原始 Dependencies：E05.1
- 原始 Acceptance：所有讀／寫／匯出／測試／背景工作 server-side 檢查；跨站 ID 猜測與共享資源變更不能越權；既有全域 token 例外需明列與稽核
- Last source：WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Enforcement-Lifecycle-Worktree-NO-GO.zip
- Evidence：4 top +175 sub, 276 route denials; 152 route patterns classified; 19 gates/33 console each tree | Prior source: WAF-Enterprise-M2-E05.2-R1-Complete-Source-NO-GO.zip | Convergence A: Recheck live identity/role/scope after waiting; no blanket role expansion; remaining scoped management routes fenced. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Worktree-NO-GO.zip | Convergence A: Named scoped reviewer exact current page-policy export with live binding and durable audit; scoped test/job/mutation remain fenced. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Continuation-Worktree-NO-GO.zip | Convergence A: Scoped named MFA exact binding literal route preview with durable metadata audit; not a live test/job or Coraza verdict. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Remaining-Worktree-NO-GO.zip | Convergence A: Scoped frozen Coraza request-phase GET/HEAD execution via existing live MFA site binding and audit; not full proxy/job. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Integrated-Worktree-NO-GO.zip | Convergence A: Exact digest named site MFA reviewed delegated literal DENY patch, no broader scoped mutation authority. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Lifecycle-Recovery-Worktree-NO-GO.zip | Convergence A: Named scoped MFA bounded current site API operation inventory export; full proxy/jobs and other exports open. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-TLS-Authoring-Worktree-NO-GO.zip | Convergence A: Existing scoped API inventory export gains bounded settled per-operation modes/profile metadata; rotation changes site binding; full jobs and other scoped management open. Source-only; tests NOT_RUN.; Named global MFA Admin current binding and live authorization for exact lifecycle routes; source-only NOT_RUN; Named global MFA Admin exact endpoint/site binding, live reauthorization, existing trust and cache admission; source-only NOT_RUN
- Remaining：Real Apply/Persist, cross-site operational effects, browser/IdP/HA; scoped exports/jobs not delegated; ABA and restart-only revocation | A remains PARTIAL; Recheck live identity/role/scope after waiting; no blanket role expansion; remaining scoped management routes fenced. | A remains PARTIAL; Named scoped reviewer exact current page-policy export with live binding and durable audit; scoped test/job/mutation remain fenced. | A remains PARTIAL; Scoped named MFA exact binding literal route preview with durable metadata audit; not a live test/job or Coraza verdict. | A remains PARTIAL; Scoped frozen Coraza request-phase GET/HEAD execution via existing live MFA site binding and audit; not full proxy/job. | A remains PARTIAL; Exact digest named site MFA reviewed delegated literal DENY patch, no broader scoped mutation authority. | A remains PARTIAL; Named scoped MFA bounded current site API operation inventory export; full proxy/jobs and other exports open. | A remains PARTIAL; Existing scoped API inventory export gains bounded settled per-operation modes/profile metadata; rotation changes site binding; full jobs and other scoped management open.; original obligations retained; see CORE_GOVERNANCE_STATE_RECOVERY_POLICY_LIFECYCLE.md; original obligations retained; see CORE_GOVERNANCE_STATE_RECOVERY_ENFORCEMENT_LIFECYCLE.md
- Formal accepted：false

### E05.3 — PARTIAL

- 原始 Scope：政策版本、強制雙人覆核、差異、到期例外、拒絕／撤回
- 原始 Dependencies：E05.2、E06.1
- 原始 Acceptance：作者不能批准自己；批准綁定精確版本，修改後作廢；並發與 API／HA 路徑不能繞過；緊急處置權限與追查明確
- Last source：WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Enforcement-Lifecycle-Worktree-NO-GO.zip
- Evidence：Owner A: distinct-actor mandatory requirement superseded; 12 top +68 sub PASS component race/vet; 10 Chromium fake-API; 33 VM; full workflow startup failures inherited; root blocked | Prior source: WAF-Enterprise-M2-E05.3-R5-Complete-Source-NO-GO.zip | Convergence A: Isolated clone or delete unused policy through existing single actor review; serialize logout; remaining legacy authoring and exact recovery open. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Worktree-NO-GO.zip | Convergence A: Isolated runtime settings and one-page profile/learning preview use existing exact single actor proposal and apply; full topology/profile authoring remains open. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Continuation-Worktree-NO-GO.zip | Convergence A: Isolated existing pool weight/LB and equivalent site rebind through single actor named MFA Admin review with exact rule pins; full topology remains open. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Remaining-Worktree-NO-GO.zip | Convergence A: Existing single-actor topology review for node/pool inventory/member changes and trust-equivalent site rebind; site creation/deletion still fenced. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Integrated-Worktree-NO-GO.zip | Convergence A: Existing single actor global MFA Admin basic HTTP site generation/retirement and unbound custom profile inventory; old backup revival and full TLS/listener lifecycle open. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Lifecycle-Recovery-Worktree-NO-GO.zip | Convergence A: Native HTTP/TLS generation with server leaf pin and reviewed new concrete listener, protected exact-host retirement and existing single actor authority; full TLS credential lifecycle and external generation custody open. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-TLS-Authoring-Worktree-NO-GO.zip | Convergence A: Single-actor global MFA Admin pinned native leaf rotation and new-generation exact manual deny paths; no arbitrary credential writes or automatic renewal; broader site/TLS authority open. Source-only; tests NOT_RUN.; Existing single-actor profile strengthening across exact generated references; all changes explicitly reviewed; source-only NOT_RUN; Existing single-actor reviewed mode operations, no arbitrary enforced mutation; source-only NOT_RUN
- Remaining：Active revised acceptance OPEN (see ENTERPRISE_WAF_ROADMAP.md and R5 contract); original acceptance retained for history. Same-actor authorization implemented, graphical page helper migrated; remaining legacy config/API/HA write integration, retention/recovery, expiry telemetry and all native/full product gates OPEN | A remains PARTIAL; Isolated clone or delete unused policy through existing single actor review; serialize logout; remaining legacy authoring and exact recovery open. | A remains PARTIAL; Isolated runtime settings and one-page profile/learning preview use existing exact single actor proposal and apply; full topology/profile authoring remains open. | A remains PARTIAL; Isolated existing pool weight/LB and equivalent site rebind through single actor named MFA Admin review with exact rule pins; full topology remains open. | A remains PARTIAL; Existing single-actor topology review for node/pool inventory/member changes and trust-equivalent site rebind; site creation/deletion still fenced. | A remains PARTIAL; Existing single actor global MFA Admin basic HTTP site generation/retirement and unbound custom profile inventory; old backup revival and full TLS/listener lifecycle open. | A remains PARTIAL; Native HTTP/TLS generation with server leaf pin and reviewed new concrete listener, protected exact-host retirement and existing single actor authority; full TLS credential lifecycle and external generation custody open. | A remains PARTIAL; Single-actor global MFA Admin pinned native leaf rotation and new-generation exact manual deny paths; no arbitrary credential writes or automatic renewal; broader site/TLS authority open.; original obligations retained; see CORE_GOVERNANCE_STATE_RECOVERY_POLICY_LIFECYCLE.md; original obligations retained; see CORE_GOVERNANCE_STATE_RECOVERY_ENFORCEMENT_LIFECYCLE.md
- Formal accepted：false

### E05.4 — PARTIAL

- 原始 Scope：集中機群 inventory、版本／健康漂移、分批套用、失敗暫停
- 原始 Dependencies：E05.2、E05.3、E07.2
- 原始 Acceptance：控制面失效時資料面行為確定；節點身分與權限獨立；套用結果逐節點可追查，不把單節點成功顯示全機群成功
- Last source：WAF-Enterprise-E05.4-R33-Implementation-First-Optional-Fleet-Management-Worktree-NO-GO.zip
- Evidence：Implementation First: optional Linux waffleet CLI, named MFA read-only node inventory, independent pinned TLS node identities, exact pre-staged policy proposal batches, per-node fsynced intent/outcome and stop-on-uncertainty, seven authored methods NOT_RUN; no actual nodes, packages or execution
- Remaining：E05.2/E05.3/E07.2 PARTIAL unwaived; actual independent credentials/IdP/TLS provisioning, centralized WebUI and policy staging/distribution, remote package batch governance, health freshness and cross-node consistency, HA, local journal retention/recovery, real data-plane behavior on manager loss, node authorization, complete native and regression qualification OPEN; no central dependency or release approval
- Formal accepted：false

### E06.1 — PARTIAL

- 原始 Scope：持久 audit／通知 outbox、事件 ID、bounded disk、重試／背壓／保留期限
- 原始 Dependencies：E00.1、E04.1
- 原始 Acceptance：異常斷電／重啟後可恢復；磁碟滿可觀察；保持請求路徑資源有界；以 at-least-once + idempotency 處理重複，不宣稱 exactly-once；終端接收確認須與 send 分開
- Last source：WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Enforcement-Lifecycle-Worktree-NO-GO.zip
- Evidence：15 substantive top + 8 sub PASS race/vet, 1 helper; SIGKILL/OS write-limit; cross E07.2 PASS (M1 Closeout on E07.2; historical relative to E05.2) | Prior source: WAF-Enterprise-M1-E06.1-R1-Complete-Source-NO-GO.zip | Convergence A: Outbox committed snapshot validation, scratch custody and duplicate receipt fencing; volatile ingress and cross-store durability remain open. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Worktree-NO-GO.zip | Convergence A: Opt-in synchronous existing Outbox commit before admission return or counted failure, default volatile queue preserved; no end-to-end or Syslog durability claim; cross-store partial recovery only. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Continuation-Worktree-NO-GO.zip | Convergence A: Strict outbox image decoding and distinct uncertain admission; retained published-state recovery evidence distinct from original terminal. All-producer/receiver durability open. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Remaining-Worktree-NO-GO.zip | Convergence A: Distinct prepared-base cancel/refusal evidence; no original terminal fabrication or all-producer/receiver durability claim. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Integrated-Worktree-NO-GO.zip | Convergence A: Opt-in synchronous existing security history append and separate process-local uncertainty count; no lossless/receiver guarantee. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Lifecycle-Recovery-Worktree-NO-GO.zip | Convergence A: GraphQL durable audit intent/result and exact recovery; no all-producer lossless or receiver guarantee, pending telemetry omissions and preprepared orphan remain. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-TLS-Authoring-Worktree-NO-GO.zip | Convergence A: Positive and identity durable audit/prepare/publish/terminal/clear and exact recovery; pending telemetry gaps, preprepared orphan and receiver evidence open. Source-only; tests NOT_RUN.; Three-store exact-terminal marker-clear reconciliation with durable audit proof; source-only NOT_RUN; Existing durable intent/prepared/published/terminal transaction retained for new mode actions; source-only NOT_RUN
- Remaining：True ENOSPC/power cut, production load, downstream dedup/terminal receipt; ingress and syslog durability, nontransactional audit | A remains PARTIAL; Outbox committed snapshot validation, scratch custody and duplicate receipt fencing; volatile ingress and cross-store durability remain open. | A remains PARTIAL; Opt-in synchronous existing Outbox commit before admission return or counted failure, default volatile queue preserved; no end-to-end or Syslog durability claim; cross-store partial recovery only. | A remains PARTIAL; Strict outbox image decoding and distinct uncertain admission; retained published-state recovery evidence distinct from original terminal. All-producer/receiver durability open. | A remains PARTIAL; Distinct prepared-base cancel/refusal evidence; no original terminal fabrication or all-producer/receiver durability claim. | A remains PARTIAL; Opt-in synchronous existing security history append and separate process-local uncertainty count; no lossless/receiver guarantee. | A remains PARTIAL; GraphQL durable audit intent/result and exact recovery; no all-producer lossless or receiver guarantee, pending telemetry omissions and preprepared orphan remain. | A remains PARTIAL; Positive and identity durable audit/prepare/publish/terminal/clear and exact recovery; pending telemetry gaps, preprepared orphan and receiver evidence open.; original obligations retained; see CORE_GOVERNANCE_STATE_RECOVERY_POLICY_LIFECYCLE.md; original obligations retained; see CORE_GOVERNANCE_STATE_RECOVERY_ENFORCEMENT_LIFECYCLE.md
- Formal accepted：false

### E06.2 — PARTIAL

- 原始 Scope：事件匯出與長期搜尋契約、健康診斷、SIEM 接收驗證、資料脫敏
- 原始 Dependencies：E06.1、E05.2
- 原始 Acceptance：site／時間／request／incident ID 可查；區分本機樣本與外部完整紀錄；TTL、刪除、權限及遺失／重複可測；失敗原因不洩露 webhook token
- Last source：R33-based Implementation First Syslog-scope closure worktree (unqualified)
- Evidence：IMPLEMENTATION_COMPLETE within owner-approved bounded scope; tests/review deferred; all historical evidence retained
- Remaining：Formal PARTIAL; Q1-Q5 deferred; standard Syslog sufficient, no new connector/query/HTTPS; broader historical obligations remain open; no online deletion.
- Formal accepted：false

### E06.3 — PARTIAL

- 原始 Scope：盤點缺失 SOC reader／開關功能，再實作 ticket adapter、事件生命週期與確認回寫
- 原始 Dependencies：E06.1、E06.2
- 原始 Acceptance：先認證再檢查開關；清楚揭示 HA 範圍；工單去重、重送、解決／重開有實際 adapter 測試；Webhook 200 不等於已建工單。修補 proxy DNS 再解析殘餘風險或明確限制為受信任 egress proxy
- Last source：E06.3 Implementation First local SOC lifecycle closure (unqualified)
- Evidence：Owner-approved local adapter, SOC reader/switch, lifecycle, trusted proxy, full-image SOC capture/check/stage/HOLD and target compatibility source implemented; tests NOT_RUN
- Remaining：Bounded implementation complete; external adapter not required by owner. Fixed-path offline and node-local limits; actual backup/restore/adapter/HA/security/native qualification and dependency acceptance deferred; broader custody/rollback and live activation not waived.
- Formal accepted：false

### E07.1 — PARTIAL

- 原始 Scope：同版本 CI／vuln／CRS 更新證據、SBOM、provenance、簽署與驗證信任根
- 原始 Dependencies：E00.1
- 原始 Acceptance：漏洞按可達性與風險處置；無法掃描不能算通過；組織批准 key／rotation／revocation；保護 main 所需 checks 列為獨立 GitHub 管理操作，不自行變更
- Last source：E07.1 Review Closure continuation worktree
- Evidence：Bounded release tooling complete untested: exact per-scan risk dispositions and CRS snapshot delta/review; prior artifact/native evidence retained
- Remaining：Full native/CRS SCA, unsupported artifact variants, independent build/CI attestation, organization trust and real review/CI, formal tests; E00.1 unaccepted
- Formal accepted：false

### E07.2 — PARTIAL

- 原始 Scope：乾淨目標 OS 安裝／升級／schema migration／降版限制／回滾／還原矩陣
- 原始 Dependencies：E07.1
- 原始 Acceptance：有狀態與資料相容性測試；更新任一階段中斷可恢復；舊 schema 不被靜默破壞；測試實際服務、listen IP、權限及後端流量
- Last source：WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Enforcement-Lifecycle-Worktree-NO-GO.zip
- Evidence：Prior E07.2 R1 historical 25 maintenance + 5 admission + 8 lifecycle helpers; managed DEB/RPM replacement, exact backup and target compatibility, activation HOLD and explicit observation/reconciliation implemented NOT_RUN; API state format checks and one-file legacy migration/explicit recovery implemented NOT_RUN | Prior source: E07.2 R33-based state schema recovery Worktree (unqualified) | Convergence A: Fixed review journal offline compatibility check using existing approved target, backup and HOLD authority; full semantic migration and native recovery remain open. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Worktree-NO-GO.zip | Convergence A: Schema and BOLA v2 state compatibility, legacy read, offline pending refusal and live fenced reconciliation; no full semantic migration or native recovery. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Continuation-Worktree-NO-GO.zip | Convergence A: Contract v2 compatibility, unresolved pending refusal and direct rule custody plus managed source restore target gate; full migration/native recovery open. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Remaining-Worktree-NO-GO.zip | Convergence A: Existing guarded offline version migration adds clean v2/v3 and captured rule closure exact-target admission; semantic migration/native restore remain open. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Integrated-Worktree-NO-GO.zip | Convergence A: Exact target core-state receipt and supported clean v3 migration; full semantic migration/native restore/rollback remains open. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Lifecycle-Recovery-Worktree-NO-GO.zip | Convergence A: Guarded stage compares known live lineage, pinned TLS target receipt and clean GraphQL version migration; full external custody/native recovery remain open. Source-only; tests NOT_RUN. | Prior source: WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-TLS-Authoring-Worktree-NO-GO.zip | Convergence A: Known v1-to-v2 positive/identity state compatibility and existing target/backup/TLS custody; pending refusal, full migration/native recovery open. Source-only; tests NOT_RUN.; Positive typed pending marker exact decode and legacy compatibility; pending still refuses offline admission; source-only NOT_RUN; Existing typed pending decoder admits exact new action kinds; unresolved pending refuses offline admission; source-only NOT_RUN
- Remaining：Managed package and selected API state format/migration/recovery implemented untested; full semantic compatibility, other migrations, native DB repair, full live restore, old RPM/root bypass, E07.1 coverage and native matrix remain OPEN; all E01.2 obligations retained | A remains PARTIAL; Fixed review journal offline compatibility check using existing approved target, backup and HOLD authority; full semantic migration and native recovery remain open. | A remains PARTIAL; Schema and BOLA v2 state compatibility, legacy read, offline pending refusal and live fenced reconciliation; no full semantic migration or native recovery. | A remains PARTIAL; Contract v2 compatibility, unresolved pending refusal and direct rule custody plus managed source restore target gate; full migration/native recovery open. | A remains PARTIAL; Existing guarded offline version migration adds clean v2/v3 and captured rule closure exact-target admission; semantic migration/native restore remain open. | A remains PARTIAL; Exact target core-state receipt and supported clean v3 migration; full semantic migration/native restore/rollback remains open. | A remains PARTIAL; Guarded stage compares known live lineage, pinned TLS target receipt and clean GraphQL version migration; full external custody/native recovery remain open. | A remains PARTIAL; Known v1-to-v2 positive/identity state compatibility and existing target/backup/TLS custody; pending refusal, full migration/native recovery open.; original obligations retained; see CORE_GOVERNANCE_STATE_RECOVERY_POLICY_LIFECYCLE.md; original obligations retained; see CORE_GOVERNANCE_STATE_RECOVERY_ENFORCEMENT_LIFECYCLE.md
- Formal accepted：false

### E07.3 — PARTIAL

- 原始 Scope：支援 OS／架構／元件版本矩陣、修補時限、EOL、release notes、漏洞通報流程
- 原始 Dependencies：E07.1、E07.2
- 原始 Acceptance：由維護者批准時限與責任；至少演練一次漏洞修補至簽署發布／回復流程；不虛構 SLA、合規認證或外部審查結果
- Last source：WAF-Enterprise-E07.3-R33-Implementation-First-Maintenance-EOL-Worktree-NO-GO.zip
- Evidence：Implementation First: maintenance/EOL policy assets, 14 platform-architecture candidate rows, 9 component candidate rows, unapproved maintainer/SLA/support approval template, private case and draft release notes templates, 9 NOT_RUN patch-release-recovery procedure rows; no execution or approved support commitment
- Remaining：E07.1/E07.2 PARTIAL unwaived; actual maintainer assignments, approved support scope and vendor lifecycle evidence, patch and disclosure clocks/SLA, reporting channels, exact artifact/CI/trust/native qualification, at least one actual patch-to-signed-release/recovery rehearsal OPEN; no release or execution authorized
- Formal accepted：false

### E08.1 — PARTIAL

- 原始 Scope：逐站登入 endpoint／帳號欄位／成功失敗信號契約；觀察帳號、來源與 session 關聯
- 原始 Dependencies：E01.1、E03.1
- 原始 Acceptance：可辨識分散式撞同帳號與單來源多帳號；303／200 不直接當登入成功；帳號用 purpose-separated keyed pseudonym，不記錄密碼／完整 token；不以封鎖受害帳號造成永久 lockout
- Last source：WAF-Enterprise-E08.1-R33-Implementation-First-Login-Observation-Worktree-NO-GO.zip
- Evidence：Implementation First: actual proxy per-site HTTPS explicit application login marker, bounded HMAC account/source/session observations and failure group report; MFA read/policy review; NOT_RUN
- Remaining：Bounded explicit login observation implemented untested; real application contract and actual traffic, unsupported input/identity/session/HA coverage, capacity/privacy and formal qualification remain; E01.1/E03.1 unaccepted; no enforcement
- Formal accepted：false

### E08.2 — PARTIAL

- 原始 Scope：有期限且防重放的挑戰／退避、逐站風險動作與非瀏覽器替代流程
- 原始 Dependencies：E08.1、E09.1
- 原始 Acceptance：LEARN／DETECT 先行；ENFORCE 需審閱；真實登入、NAT／IPv6、無 JS、無障礙、API／mobile 客戶端與重播均測試；風險信號不直接視為使用者惡意
- Last source：WAF-Enterprise-E08.2-R33-Implementation-First-Challenge-Backoff-Worktree-NO-GO.zip
- Evidence：Implementation First: opt-in voluntary single-use expiring nonce, bounded Retry-After, native no-JS form/nonbrowser JSON, LEARN/DETECT suggestions and diagnostics; NOT_RUN
- Remaining：Bounded voluntary challenge/backoff implemented untested; no mandatory login challenge, clearance or enforcement; real login/NAT/IPv6/no-JS/accessibility/API/mobile/replay and existing policy qualification open; direct TLS only, privacy/logging/bearer/HA gaps retained; dependencies unaccepted
- Formal accepted：false

### E08.3 — PARTIAL

- 原始 Scope：合法機器人身分驗證、爬蟲政策、風險調校與繞過回歸
- 原始 Dependencies：E08.2、E09.2、E10.2
- 原始 Acceptance：不憑 User-Agent 白名單；驗證機器身分／可撤銷例外；模擬住宅代理、低速與分散式自動化，報告誤傷與殘餘繞過，不宣稱消除所有 Bot
- Last source：WAF-Enterprise-E08.3-R33-Implementation-First-Bot-Identity-Governance-Worktree-NO-GO.zip
- Evidence：Implementation First: reviewed cooperative TLS-bound Ed25519 key proof, scoped expiry/revocation, bounded replay/budget, crawler advisory tuning and exception, existing risk/challenge/intelligence diagnostics; NOT_RUN
- Remaining：Bounded cooperative identity/advisory implementation untested; actual provider/client trust, direct TLS and proxy/NAT, low-rate/residential/distributed automation false positive and residual bypass, load/privacy/native, same-connection reload replay and global revocation OPEN; no ENFORCE; dependencies unaccepted
- Formal accepted：false

### E09.1 — PARTIAL

- 原始 Scope：信號 schema、來源／可信度、短期第一方簽署識別與隱私設定
- 原始 Dependencies：E00.2
- 原始 Acceptance：不把 IP 當裝置；區分直接 TLS 與 CDN／LB 信號；偽造 client header 無法提升信任；輪替、TTL、關閉與刪除可測；預設不做跨站追蹤或持久侵入式 fingerprint
- Last source：WAF-Enterprise-E09.1-R33-Implementation-First-Signal-Provenance-Worktree-NO-GO.zip
- Evidence：Implementation First: fixed source/trust schema, actual runtime proxy direct TLS first-party signed hint, short expiry, privacy opt-out and cookie deletion, named MFA read and policy review; NOT_RUN
- Remaining：Bounded implementation untested; actual browser/topology/privacy/performance qualification and copied-token revocation, proxy cookie coverage and erasure limitations remain; E00.2 unaccepted; no enforcement
- Formal accepted：false

### E09.2 — PARTIAL

- 原始 Scope：時序／速率／session 變化、可解釋風險聚合及調查 UI
- 原始 Dependencies：E09.1
- 原始 Acceptance：有界狀態、飽和與重啟語意；顯示原因與信號缺失；相同匿名輸入可重現決策；LLM 不持有即時阻擋權限；單一弱信號不能自動永久封鎖
- Last source：WAF-Enterprise-E09.2-R33-Implementation-First-Risk-Investigation-Worktree-NO-GO.zip
- Evidence：Implementation First: opt-in bounded signal/login aggregation, 10s bins, source/session changes, deterministic review reasons, privacy row deletion and investigation UI; NOT_RUN
- Remaining：Bounded risk investigation implemented untested; real session/application, corpus calibration, browser/concurrency/performance/privacy and restart qualification open; individual unsigned/proxy-only correlation and cross-window/HA persistence unsupported; E09.1 unaccepted; no enforcement
- Formal accepted：false

### E10.1 — PARTIAL

- 原始 Scope：feed adapter、授權／格式／來源／完整性、更新預算、TTL、last-known-good 與回滾
- 原始 Dependencies：E07.1
- 原始 Acceptance：防 SSRF／redirect／DNS 風險；大小與解析有界；損毀／過期／中斷可測；未選供應商前不假定免費或有商業授權；feed 不作可執行指令
- Last source：WAF-Enterprise-E10.1-R33-Implementation-First-Threat-Feed-Lifecycle-Worktree-NO-GO.zip
- Evidence：Implementation First: local data-only HTTPS/import adapters, independently pinned license/source and payload, persistent budget, TTL/LKG and reviewed rollback/withdrawal; NOT_RUN
- Remaining：Bounded staging implementation untested; no selected supplier/signature/credentials, actual DNS/redirect/SSRF/expiry/interruption qualification, durable custody/backup/disposal or automatic retrieval; E10.2 policy use absent, dependencies unaccepted
- Formal accepted：false

### E10.2 — PARTIAL

- 原始 Scope：IP／CIDR／ASN 等逐類適用性、例外優先序、影響預覽與 DETECT→ENFORCE
- 原始 Dependencies：E10.1、E03.1
- 原始 Acceptance：情報有來源與到期；過期不無限延續；NAT／CDN／proxy 誤傷測試；營運者可撤回特定 feed／條目；不能將情報命中當成攻擊事實
- Last source：WAF-Enterprise-E10.2-R33-Implementation-First-Threat-Policy-Worktree-NO-GO.zip
- Evidence：Implementation First: distinct DETECT approval, pinned live feed, direct-peer IP/CIDR and reviewed ASN prefixes, expiry/exception/entry withdrawal, same-corpus preview, read-only UI; NOT_RUN
- Remaining：Bounded DETECT untested; actual supplier/ASN/NAT/CDN/proxy accuracy, load, expiry/withdrawal and review qualification; external custody/backup/downgrade, global revocation and multi-source/HA open; ENFORCE not authorized; dependencies unaccepted
- Formal accepted：false

### E11.1 — PARTIAL

- 原始 Scope：掃描服務 adapter、health／版本／簽章庫狀態，CLEAN／INFECTED／UNKNOWN／ERROR 結果契約
- 原始 Dependencies：E00.2
- 原始 Acceptance：可用 mock 及實際所選引擎測試；引擎安裝／授權由使用者決定；掃描逾時、拒絕／部分掃描不能當 CLEAN；不因本 slice 對外傳送檔案
- Last source：WAF-Enterprise-E11.1-R33-Implementation-First-Local-Scanner-Adapter-Worktree-NO-GO.zip
- Evidence：E11.1 bounded local adapter and read-only status source IMPLEMENTED_UNTESTED; five authored Go test methods NOT_RUN
- Remaining：Actual owner-selected engine and license/local custody contract, concrete backend, native health/signature semantics, full mock and engine tests, bounded workload qualification E00.2, privacy/isolation and HA operation remain open; no enforcement or E11.2/E11.3 implementation.
- Formal accepted：false

### E11.2 — PARTIAL

- 原始 Scope：有界 spool／stream、multipart 解碼、原檔 digest 與掃描後轉送 gate
- 原始 Dependencies：E11.1
- 原始 Acceptance：ENFORCE 下判定前後端收不到受保護檔案；驗證掃描與轉送的相同 bytes，避免 TOCTOU；大小／數量／archive depth／解壓比例／時間預算與清理有測試；加密壓縮檔明列 UNKNOWN
- Last source：WAF-Enterprise-E11.2-R33-Implementation-First-Upload-Scan-Forwarding-Gate-Worktree-NO-GO.zip
- Evidence：Implementation First: bounded memory spool, strict multipart and ZIP subset, per-file and entity SHA-256, single-use pre-proxy receipt and exact byte equality; default-off compiled binding; seven authored Go methods NOT_RUN
- Remaining：Concrete approved local engine and governed site/endpoint activation not implemented; E11.1 PARTIAL and E00.2 PLANNED unwaived. Full runtime/Coraza/HTTP/HA and actual backend byte-receipt qualification, format/parser differential and archive coverage, encrypted/opaque formats, engine exclusions, signature changes, read/decode/cleanup limits, memory/throughput/privacy and failure-policy qualification remain open. E11.3 stays PLANNED; no release credit.
- Formal accepted：false

### E11.3 — PARTIAL

- 原始 Scope：逐站故障策略、隔離／刪除／權限／稽核與上傳回饋
- 原始 Dependencies：E11.2、E05.2、E06.1
- 原始 Acceptance：測試 EICAR 安全測試檔與正常樣本、zip bomb fixture／大檔／引擎斷線；明確區分阻擋、放行但未掃描與掃描正常；隔離預設受限且有 TTL，不把檔案內容帶入通知／LLM
- Last source：WAF-Enterprise-E11.3-R33-Implementation-First-Quarantine-Failure-Policy-Worktree-NO-GO.zip
- Evidence：Implementation First: explicit compiled failure mode, distinct unscanned admission after full structural checks and exact receipt, default-off bounded volatile infected quarantine/TTL, named MFA metadata/delete and E06.1 metadata audit; six authored Go methods NOT_RUN
- Remaining：Concrete engine, approved site/endpoint activation and production policy/retention governance not implemented. E11.2, E05.2 and E06.1 PARTIAL; E11.1 PARTIAL, E00.2 PLANNED unwaived. Bounded compiled one-site policy and volatile infected-entity custody only; durable quarantine, restart/HA/physical erasure, complete privacy and audit availability/load qualification remain open. Original EICAR/normal, zip bomb/large file/engine-disconnect, outcome distinction, RBAC/TTL/deletion and notification/LLM isolation acceptance all NOT_RUN; E12.1 untouched; no release credit.
- Formal accepted：false

### E12.1 — PARTIAL

- 原始 Scope：明確區分應用與 Admin API；逐站 session／Origin／Referer／Fetch Metadata／token 契約
- 原始 Dependencies：E01.1、E02.1
- 原始 Acceptance：正常 SSO callback、SPA、API、跨站整合與登入 CSRF 有測試；SameSite／CORS／JWT 不單獨當作完整防護；無可靠 session binding 時拒絕顯示完整防護已啟用
- Last source：WAF-Enterprise-E12.1-R33-Implementation-First-Application-CSRF-Contract-Worktree-NO-GO.zip
- Evidence：Implementation First: validated per-site DETECT contract, application-only runtime metadata observation, distinct named MFA read-only admin diagnostics and UI, six authored Go methods NOT_RUN
- Remaining：Original acceptance remains NOT_RUN: real SSO GET/POST callback/state/nonce/PKCE, SPA, form, API, cross-site integration and login CSRF; application owner session binding/action contract, trusted proxy/HA and browser/HTTP/backend qualification, policy review/rollback/UI privacy/performance, dependency E01.1/E02.1 PARTIAL unwaived. Exact direct TLS DNS/literal route DETECT only; no session authentication, token validation, enforce, response rewriting, key rotation, or exceptions; E12.2 remains PLANNED. All historical obligations retained.
- Formal accepted：false

### E12.2 — PARTIAL

- 原始 Scope：與應用合作的 token 驗證，必要時 opt-in response adapter、key rotation／HA 與安全例外
- 原始 Dependencies：E12.1、E04.1
- 原始 Acceptance：token 綁定 session 與適用動作；缺失／偽造／重播依契約處理；form／header、快取／壓縮／CSP、跨分頁與 session 更新相容；不盲目重寫所有 HTML／JSON；排除 webhook endpoint 需窄範圍審閱
- Last source：WAF-Enterprise-E12.2-R33-Implementation-First-Cooperative-CSRF-Token-Validation-Worktree-NO-GO.zip
- Evidence：Implementation First: opt-in exact cookie/action Ed25519 proof, bounded local nonce reservation and final receipt, header and URL-encoded form, reviewed public-key set and runtime epoch, existing read-only MFA diagnostics; seven authored Go methods NOT_RUN.
- Remaining：Original acceptance NOT_RUN: application owner signer/session lifecycle, cookie renewal/revocation, exact route and safe method semantics, form/header parser compatibility, SSO/login, cross-tab/session refresh, cache/compression/CSP, reviewed webhook exceptions, real key rotation/epoch distribution, reload/in-flight cutover, proxy/HA and performance/privacy qualification. No automatic response adapter or bypass; E12.1/E04.1 PARTIAL unwaived. All earlier obligations retained.
- Formal accepted：false

### E13.1 — PARTIAL

- 原始 Scope：Set-Cookie／Cookie 語意與逐站保護清單；Domain／Path／name 範圍、重複 cookie、server／client ownership
- 原始 Dependencies：E01.1、E12.1
- 原始 Acceptance：不自行接管應用 JWT／簽章驗證；可變動、JS 可寫及第三方 cookie 明確相容策略；正常登入、登出與 cookie 屬性不被破壞
- Last source：WAF-Enterprise-E13.1-R33-Implementation-First-Application-Cookie-Contract-Worktree-NO-GO.zip
- Evidence：Implementation First: default-off exact per-site cookie metadata contract, server/client/third-party ownership and value policy, bounded request duplicate and upstream Set-Cookie attribute/scope/lifetime/delete-intent observations, existing named MFA read-only diagnostics; seven authored Go methods NOT_RUN.
- Remaining：Original acceptance NOT_RUN: application owner cookie inventory, real login/logout/session renewal, JS-writable/mutable/third-party integration and browser cookie scope/attributes (including default Path, Domain aliases, SameSite defaults, Partitioned and expiry) compatibility; actual browser acceptance, proxy topology, WAF-generated cookies, interim/trailer responses, multiple scopes, full telemetry privacy, configuration review/rollback and resource qualification remain open. DETECT only; no rewrite, block, integrity/MAC/signature, replay or JWT validation; E01.1/E12.1 PARTIAL unwaived. All previous obligations retained.
- Formal accepted：false

### E13.2 — PARTIAL

- 原始 Scope：opt-in sidecar MAC／應用協作簽章、purpose-separated keys、雙 key 輪替／HA 與撤回
- 原始 Dependencies：E13.1、E04.1
- 原始 Acceptance：竄改、刪除簽章、舊值重播、跨 site／path 搬移與 key 失效有測試；使用前先定義 server-issued bootstrap；MAC 不能承諾防 cookie 竊取，防重放須有 session／server state 契約
- Last source：E13.2
- Evidence：Bounded standalone application Ed25519 sidecar validation implemented untested; packaging only
- Remaining：Actual application issuer and server-side session/replay/revocation contract not configured; bootstrap, issuance/deletion/recovery, browser scope, cookie renewal, HTTP/proxy/HA/alternate route and E11/E12 co-binding, cross-runtime key withdrawal and clock, custody/privacy/load/review qualification remain OPEN. Original acceptance NOT_RUN; same authentic pair may replay within TTL, no theft prevention. E13.1/E04.1 PARTIAL unwaived; all earlier obligations retained.
- Formal accepted：false

### E14.1 — PARTIAL

- 原始 Scope：宣告支援的握手與傳輸矩陣，安全的雙向 frame parser／message reassembly
- 原始 Dependencies：E00.2、E03.2
- 原始 Acceptance：測 masking、fragment/control frame、UTF-8、close code、慢速碎片、壓縮與資源限制；HTTP/1.1 Upgrade 與 HTTP/2 extended CONNECT 分別列支援／不支援，不能靜默繞過
- Last source：E14.1 R33 Implementation First WebSocket Protocol Foundation
- Evidence：Source-only bounded handshake and duplex protocol framing; eight authored methods NOT_RUN; artifact integrity only
- Remaining：Actual direct TLS/browser/backend/Coraza/HTTP1.1 upgrade and buffered hijack qualification, slow fragment/lifetime/backpressure and resource proof, compression and subprotocol/HTTP2 extended CONNECT/HTTP3/frontend compatibility, close handshake and runtime drain/HA, alternative routes/privacy, E00.2 and E03.2 remain OPEN. E14.2 payload policy and E14.3 lifecycle/audit not implemented; no full-protection claim. Original acceptance NOT_RUN; all earlier obligations retained.
- Formal accepted：false

### E14.2 — PARTIAL

- 原始 Scope：逐 endpoint／direction 的 text／binary／JSON schema、大小／速率與壓縮預算
- 原始 Dependencies：E14.1、E02.1
- 原始 Acceptance：實際訊息在轉送前檢查；阻擋的 message 不部分流入後端；跨 frame 攻擊、解壓炸彈、正常大訊息與 backpressure 有測試；Coraza HTTP 檢查不自動等於 WS payload 檢查
- Last source：WAF-Enterprise-E14.2-R33-Implementation-First-WebSocket-Message-Inspection-Worktree-NO-GO.zip
- Evidence：E14.2_IMPLEMENTATION_FIRST.md; E14.2_IMPLEMENTATION_FIRST_STATUS.json; six Go methods authored NOT_RUN; packaging only
- Remaining：Bounded fixed contract implemented untested; general JSON/schema/content, binary semantics, compression beyond zero, aggregate rate, true backend/browser/backpressure/teardown/privacy/load, E14.1/E02.1 acceptance and all original acceptance NOT_RUN; prior obligations retained.
- Formal accepted：false

### E14.3 — PARTIAL

- 原始 Scope：LEARN／DETECT／ENFORCE、事件／session 關聯、斷線原因與長連線變更／HA 演練
- 原始 Dependencies：E14.2、E06.1、E04.1
- 原始 Acceptance：正常即時應用端到端驗收；政策更新對既有連線明確；未知 subprotocol 不默認已檢查；檢查失效不靜默降成 raw tunnel；close 原因不洩露敏感訊息
- Last source：E14.3 R33 Implementation First WebSocket Policy Governance
- Evidence：Source-only bounded modes, durable admission/end-summary correlation and runtime-local drain; six authored methods NOT_RUN; packaging only
- Remaining：Actual normal real-time application/browser/backend/Coraza, policy update/rollback/reconnect, drain/copy join/close and privacy, audit capacity/durability/recovery/latency, HA consistency/failover rehearsal, E14.2/E06.1/E04.1 acceptance OPEN. All prior obligations retained; original acceptance NOT_RUN. No other slice started.
- Formal accepted：false


## 附錄：E05.4 原始六工作包收斂 Roadmap（歷史，完整原文）

# WAF Enterprise — Product Implementation Convergence / Full 37-Slice Roadmap

日期：2026-12-10 Asia/Taipei。唯讀分析；**提案，未授權實作**。不是新的正式 Roadmap、版本、Slice 或 Release Gate。

## 1. 基線、證據與限制

唯一來源：`WAF-Enterprise-E05.4-R33-Implementation-First-Optional-Fleet-Management-Worktree-NO-GO.zip`，SHA-256 `bf83154c52e2fd700dbb7fbc3c61c9436a1ebc661b7a8281f46fa479cd01db10`，4,877,697 bytes。重新驗證 ZIP CRC、715 entries、現行 714/714 Manifest（SHA-256 `5105afe2c721525c47b1d08ddbb2d8dd34a2e0acfeaa3e72cb82b541482c1d2a`）、五份 Detached SHA-256、內外 Ledger byte identity；原始 Roadmap 37/37 Scope/Dependencies/Acceptance 逐欄一致。36 PARTIAL / 1 PLANNED (E04.2) / 0 formally accepted。R33 唯一編號祖先，沒有 R34。所有 release flags=false；Production NO-GO。

依據：ZIP 內 `handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`、`handover/37-Slice-Status-Ledger.csv`、`AGENTS.md`、各 E*.md/Status JSON 所描述之實作／限制、選定現有程式接合點，以及同包 `qualification/e00.2/E14.3-ReadOnly-37-Slice-Obligation-Inventory.md`（歷史盤點背景）。來源中的舊 checkpoint 和 remaining 文字不等於現行狀態；例如 E11.2 的 E11.3 PLANNED、E12.1 的 E12.2 PLANNED、E14.1 的 E14.2/3 未實作，均已有後續來源，不應重做。原始 37 契約、87 inherited gates、歷史證據及未閉合缺口全部保留；未重新執行或深度驗證所有歷史包。

本次核對屬封裝與有限契約/接合點檢視，未做全面逐行 Code Review、Build、正式測試、掃描、Git/CI、網路探測、HA 演練、安裝或部署。不能保證已找出全部程式缺陷。分類與優先序是分析建議，不是原始 Scope 的變更或使用者同意排除任何義務。

## 2. 分類規則

- **必要實作 M 欄**：原始功能要可操作、安全或共同運作時，現有來源有明確缺口；採最小修正，共用現有權威，不重建模組。對於原文未指定架構/介面的項目，記錄待細化，不擴大承諾。
- **選用 O 欄**：原始契約允許支援矩陣、使用者另行核准或沒有指定實作手段的能力。不是已排除；若原始義務仍開放，未決不得計為完成。廣義產品功能需使用者明確批准範圍變更才可免除。
- **外部 X 欄**：須由實際應用、IdP、feed、引擎、組織維護者、部署/容量負責人提供的可信契約。不是由 WAF 虛構身份、門檻、SLA 或已選供應商。
- **驗收 Q 欄**：同版本真實證據及原始 Acceptance。未跑、缺環境、未批准均不可當 PASS。若發現缺陷才返回既有權威定點修正。

每列四欄獨立；主要分類只反映下一個合理處理方式，不是互斥的缺口計數或功能完成比例。

## 3. 最小必要功能收斂 Roadmap（六個工作包，不新增正式 Slice）

| 順序 | 工作包／原有 Slice | 最小輸出與停止條件（來源交付，不是驗收 PASS） |
|---|---|---|
| A | 共用管理、保存與復原：E01.2/E02.2/E05.1–3/E06.1/E07.2；E06.2/3、E07.1 共用 | 先盤點被 fence 的必要操作，逐一接入現有 named MFA/RBAC/exact single-actor apply；支援狀態清單、原子邊界/不確定狀態、audit/outbox/retention 與 offline HOLD/recovery 一致。對已交付的 Syslog、本機 SOC、CRS/release review 不重做。所有未支援入口仍拒絕。 |
| B | 實際上傳掃描 E11.1–3 與共同 admission/forwarding | 需先批准本機引擎及 custody；使用既有 adapter 與 runtime，建立治理式啟用/故障策略、掃描相同 bytes、隔離 OFF、metadata-only audit；訂明 per-site/per-route 同站組合順序與 receipt/拒絕邊界。未支援組合仍 fail closed。 |
| C | 應用協作與信任生命周期 E08–E10/E12–E13 | 取得真實登入/Session/issuer/feed/provider 契約，補 CSRF issuer/epoch/renewal/revocation、Cookie bootstrap/server-state、已宣告撤回及 reload 語意；共用 A/B。E08–E10 保持 advisory；不得趁此新增 ENFORCE 或應用物件授權。具體 app/provider 未決可先做不依賴該決策的 A，避免反覆 mock 版本。 |
| D | WebSocket 實用支援矩陣 E14.1–3 | 保留 parser/reassembly；讓指定正常 browser 與長連線在批准限額內可運作，至少選一種可用契約；協商不壓縮可與拒絕壓縮 frame 並存，只有批准壓縮才開發解壓。實際 app schema、零拒絕資料釋出、bounded backpressure、drain/copy 結束及 audit 恢復接 A/C。無 raw fallback。 |
| E | Fleet 可操作性 E05.4 | 保留選用 CLI 和節點既有 mutation authority。可交付工具、可信 session/pin、fresh health、集中 inventory、精確批次 apply、逐節點結果與不確定調和；明確決定原始批次的政策 staging/distribution/套件操作需求。WebUI 只是可選呈現方式，不是原文強制的架構；保留廣義未閉合義務。無中央資料面依賴。 |
| F | HA 產品整合 E04.1 與涉及 HA 的原 Slice | 對全部受支援狀態建立共享/node-local、fence、版本/撤回、backup/recovery、斷線重新 admission 的一致契約。既有外部 VIP/LB authority 不重建；不假定所有選用安全功能必須跨節點遷移。明定支援／不支援，原始 HA 未閉合義務不免除。E04.2 仍 PLANNED，等另行批准的實際演練。 |

建議 A → B/C（引擎及應用決策可並行準備）→ D → E/F（可在 A 完成相依功能後並行）。F 的狀態分類應在 A 設計時考慮，不必等最後才發現資料無法恢復。工作包只是剩餘實作分組；**原始依賴圖仍有效，所有正式 admission 仍未滿足**。E00.1/E00.2/E07.1 等驗收前置不得視為因 Implementation First 而免除。未經批准不開始任何工作包。

### 共用設計約束／不重做原則

1. 優先現有 `applyMu`、Policy Review、Runtime、Reverse Proxy、Audit/outbox、guarded maintenance；同一份狀態只有一個 authority。不要為個別功能新建 DB/Proxy/Policy Engine。
2. 不只是刪除 co-binding 拒絕條件。先明訂 route 選擇、cookie/session/CSRF 前置、upload 原始 bytes custody、HTTP WAF、最終 admission/receipt、WS Upgrade 與長連線生命周期的所有必要控制交集。無法保證時拒絕，不 bypass。CSRF 的 header mode 與 form mode/body 需求須分別處理；WS 握手不是 HTTP body upload。
3. 不把適用性等同所有功能必須同時在同一路由運作。要求代表性網站同時有安全登入、受保護 API/表單、上傳及 WS route，未支援的組合有精確拒絕與診斷。既有可用單站功能不應為整合被無條件放寬。
4. E05.3 R5 已正式採單人授權，保持原本 MFA、exact version、scope、audit、persistence、expiry、fence；不可將歷史雙人條件重新當必要。E06.2 標準 Syslog／E06.3 本機 SOC 的核准有界範圍不重新開發；其未閉合歷史義務與正式驗收仍保留。
5. E05.4 原始範圍已由使用者保留，E05.4 本輪已進入 PARTIAL；不再問保留/排除，不將 CLI-first 等同自動放棄 GUI 或批次維護。維持單機/選用 HA 獨立運作。原文不規定 GUI、agent、定時輪詢、遠端 Shell 或中央控制服務；新增這些需另外的必要性與授權。
6. 不新增子 Slice/版本號、不重複產出純工具改版；每工作包具明確使用場景、有效 authority、失敗處置、相容性限制、待驗收證據。若後續批准實作，保留完整可編輯來源及待驗收清單，最後再集中測試，非本次活動。

## 4. 有限接合點證據（非全碼審查）

- `main.go:1483–1500` 明示 No shipped activation path，現行 uploadGate 為 future compiled binding；`main.go:1667–1705` 明確拒絕 upload 與 CSRF ENFORCE/WS/Cookie ENFORCE 同站 co-binding。`cookie_integrity.go:52` 明確拒絕 CSRF ENFORCE co-binding。E11 可操作性與同站功能收斂確實需要來源實作，不能用 NOT_RUN 掩蓋。
- `csrf_contract.go:123–124`、`websocket_protocol.go:54` 仍拒絕 HA 等不支援配置。E14.1/2/3 docs 指定 8 sessions、60s lifetime、compression/subprotocol 拒絕、有限 schema；不是企業級可用性結果。一般瀏覽器相容性和長連線為代表性正常即時應用的必要收斂；精確傳輸支持矩陣允許明示不支援 HTTP2/3。
- `E05.3_R5_SINGLE_ACTOR_LEGACY_AUTHORING.md` 明列 policy inventory/rules-path、whole-config setup/draft/reload、API policy、learning/profile writers、HA replication/scoped patch 等既有 fence；只有產品所需的受支援操作接回 authority，非全部解禁。
- `E04.1_R1_HA_STATE_AND_FAILURE_HANDLING.md` 明列 external VIP/LB/fencing 與無內建 quorum/promotion；不是要求自行建 HA 集群控制器。
- `fleet_inventory.go:31,57` 的健康回報及 `cmd/waffleet/main.go:295,300` 的 pre/postflight 依賴 node-reported status，且拒絕 HA apply。`E05.4_IMPLEMENTATION_FIRST.md` 確認 no auto build/install、pre-staged proposal、private journal、no auto retry/rollback、no actual nodes。先補可靠可操作性，而非重寫 Fleet 服務。
- `E06.2_IMPLEMENTATION_FIRST.md`、`E06.3_IMPLEMENTATION_FIRST.md`、`E07.1_IMPLEMENTATION_FIRST.md` 的最新 authority 都聲明 bounded source closure，仍 untested；`E07.2_IMPLEMENTATION_FIRST.md` 為 partial state migration/recovery；不要將歷史部分成果擴張成 full acceptance。
- `qualification/e00.2/`、`qualification/e07.3/` 的 unapproved templates 與 NOT_RUN procedures 已存在。正式門檻、批准、lab 和實際 rehearsal 不可由新文件自動補成 PASS。

## 5. 需要外部決策（僅列待決，不要求現在全部回答）

本機 scanner 及 license/custody（B）；代表性應用／session signer 與登入/上傳/WS 契約（C/D）；feed/provider 真實授權（C）；Fleet 實際節點及批次管理內容（E，不重問是否保留）；HA 外部 ownership/fencing 與 RTO/RPO（F）；正式容量/誤判/維護 SLA/支援期及組織 release trust（Q）。未批准的事項維持 OPEN，不阻擋無關的 A 必要來源收斂，不默認批准。

## 6. 完整逐 Slice 四類矩陣及依賴

主要處理方式統計：必要實作或整合優先 20；驗收／批准優先 12；外部契約優先（有界實作已存在） 5。不是完成率，M/X/Q 都可能含外部或驗收義務。以下表列每個原始 Slice 的全部四欄分類；附錄保留逐字原始契約、原有 evidence/remaining 文本。

| Slice | 正式狀態 | 主要處理 | 必要產品實作/整合 | 選用/待批准 | 外部整合 | 純驗收 |
|---|---|---|---|---|---|---|
| E00.1 | PARTIAL | 驗收／批准優先 / Q | 無新增產品模組需求；沿用現有同版本證據契約。 | 新的 CI 平台不需要。 | 取得核准環境、實際 binary／CRS／依賴身分。 | 完整 tidy/build/vet/test/race、real Coraza、CI 與 govulncheck。 |
| E00.2 | PARTIAL | 驗收／批准優先 / Q | 方法資產已交付；無須重寫 wafbench/wafqualify。補充量測與 oracle 是驗收資產，不是 WAF 功能。 | 自動證據收集可後續改善；不得以工具新建為前置。 | 批准目標、Corpus labels、隔離環境及收件 fixture。 | 31 程序矩陣、完整 latency/peak RSS/FP/FN/故障證據。 |
| E01.1 | PARTIAL | 驗收／批准優先 / Q | 依目前紀錄未識別新的必須模組；先驗收既有 per-field 功能。 | 僅依具體不相容案例增加 parser 支援。 | 真實登入/註冊/留言/搜尋/上傳契約。 | 115 項繼承 Coraza cases、欄位隔離與誤擋漏擋。 |
| E01.2 | PARTIAL | 必要實作或整合優先 / A | A：將已存在的精確 bundle/replay/rollback 接入共同發布與保存權威，確認支援範圍內規則及相關狀態不遺失；保留安全分批生效。 | 非標準 include root/第三方 IO、任意 downgrade 不自動開發。 | 批准 CRS 來源、實際 corpus、規則與套件支援矩陣。 | 原始 same-corpus 前後比較、rollback、VectorScan 重學習；不把 staging 當 enforcement。 |
| E02.1 | PARTIAL | 驗收／批准優先 / Q | 先驗收既有 REST/GraphQL/JWT policy；未有具體缺陷前不重寫 API engine。 | 更多 schema dialect/issuer 按需求。 | 代表性 API、issuer/JWKS 及後端收件。 | 21 proxy cases、key rotation、schema drift、深度複雜度。 |
| E02.2 | PARTIAL | 必要實作或整合優先 / A | A：使既有候選調查的保存、版本和稽核一致性符合支援狀態，失敗不可假裝完成。 | 物件授權維持 DESIGN_ONLY；不新增 enforcement，跨節點需求由 F 決定契約。 | 實際應用候選證據及調查流程。 | 候選解釋、確認、關閉、權限、重啟。 |
| E03.1 | PARTIAL | 驗收／批准優先 / Q | 沒有新演算法必須立即實作的證據；維持既有配額隔離。 | 分散式 limiter 或更多配額策略按實際需求。 | 批准 NAT/IPv6、多站 workload。 | 公平性、滿表、資源、恢復、不重發額度。 |
| E03.2 | PARTIAL | 驗收／批准優先 / Q | 先沿用資源上限與上游協作手冊；以具體缺陷才修正。 | 替代 TLS frontend/額外調度按支援矩陣。 | 容量門檻、上游 DDoS 責任、目標拓撲。 | Go TLS/外部 TLS、queue、CPU/RAM、reload、恢復。 |
| E04.1 | PARTIAL | 必要實作或整合優先 / F | F：更新完整共享/node-local 狀態矩陣，打通核准的政策 apply/persist、版本衝突、外部 fencing 契約及恢復；不可信同步須拒絕。 | 內建 quorum/VIP controller、自動 promotion 不是已批准需求。 | 外部 VIP/LB/fencing、RTO/RPO、可接受損失，兩節點設定。 | 正式雙節點、同步衝突、分割、陳舊狀態與服務驗收。 |
| E04.2 | PLANNED | 驗收／批准優先 / Q | 無新增功能工作：保持 PLANNED，依 E04.1/E07.2 完成後另行授權演練。 | 不因演練需求先建新 HA engine。 | 隔離雙節點、外部 fencing、備份及 fault authorization。 | 網路分割、雙主、重啟、憑證輪替、滾動升級、實際 VIP 流量與資料損失。 |
| E05.1 | PARTIAL | 必要實作或整合優先 / A | A：管理 Session 撤銷/失效與既有授權邊界一致；HA session 行為納入 F。 | 本地 MFA/SAML 不承諾支援；SAML adapter 須另定。 | 真正 IdP、MFA claim、角色與登出/撤回政策。 | state/nonce/PKCE、issuer/audience、群組、IdP 故障及真實 browser。 |
| E05.2 | PARTIAL | 必要實作或整合優先 / A | A：逐一分類現有必要的讀寫/匯出/測試/背景工作，整合共同 RBAC 與共享資源影響；不把 denied 路由一概解禁。 | 未委派的 scoped exports/jobs 維持 deny，若營運必需才實作。 | 站台與資源所有權、service account 與撤銷契約。 | 越權、跨站 ID、共享變更、apply/persist、全域例外。 |
| E05.3 | PARTIAL | 必要實作或整合優先 / A | A：恢復必要 legacy config/API policy 等作者操作到既有精確單人 apply 權威；保存、到期、撤回及不確定恢復；HA 寫入在 F。 | 獨立第二人覆核只能選用，不可強制；不新建政策引擎。 | 具名 MFA actor、實際設定與政策審閱範圍。 | 版本綁定、並發、拒絕/撤回、失效、emergency、UI。 |
| E05.4 | PARTIAL | 必要實作或整合優先 / E | E：使 waffleet 可交付、可取得獨立短效 session、集中 inventory/漂移、可靠新鮮健康判定、逐節點已核准批次 apply、結果查詢與不確定操作調和；共同 A 權威先完成。保留政策 staging/distribution 與套件批次廣義義務待範圍細化。 | 常駐 server/agent、GUI、自動 polling/enrollment、遠端套件操作不是原始文字明定的介面/方法；不得自動擴大，未決不等於取消。 | 實際節點、CA/leaf pin、MFA、工作站保護、管理網路及 baseline。 | 控制端故障資料面獨立、逐節點身份/權限、部分失敗與 manager loss；HA mutation F。 |
| E06.1 | PARTIAL | 必要實作或整合優先 / A | A：補齊承諾的 durable ingress/outbox、 bounded disk/retention、明確送出/接收確認、跨 store 非原子失敗及重啟恢復；共用所有新模組 metadata evidence。 | 不新建第二套 audit DB 或宣稱 exactly-once。 | 實際儲存、接收端 idempotency/receipt、容量與保存政策。 | ENOSPC、power cut、重啟、負載、遺失重複、終端收件。 |
| E06.2 | PARTIAL | 驗收／批准優先 / Q | 核准標準 Syslog 有界實作已交付；共用 A 的耐久與隱私缺口，不另開 connector 工程。 | 新 SIEM connector、遠端搜尋、額外 HTTPS、線上刪除未授權。 | 實際 Syslog 接收端、長期保留與查詢證據。 | Q1–Q5、TTL/權限、送達/重複及敏感資料。 |
| E06.3 | PARTIAL | 驗收／批准優先 / Q | 核准本機 SOC 有界實作已交付；沿用 E07.2 offline image，A/F 共用 custody/HA 明確限制。 | 外部工單 adapter/connector 非使用者要求。 | 本機工單責任、可信 egress proxy 與保存。 | 去重、重送、resolve/reopen、權限、備份還原，Webhook 200 非建單。 |
| E07.1 | PARTIAL | 驗收／批准優先 / Q | 有界 release evidence 工具已交付；不足的 native/CRS 覆蓋需先取實際掃描證據，不重寫 release system；發現缺口才定點修正。 | 新 SCA 平台、任意 artifact variant 不必要。 | 組織信任根、實際 CI、供應鏈 scanner 與維護者批准。 | 同版本 SBOM/SCA/CRS、provenance、簽章/撤回及完整 native coverage。 |
| E07.2 | PARTIAL | 必要實作或整合優先 / A | A：完整支援狀態 inventory、相容性/遷移與 HOLD/recovery，接合 rule/API/SOC/新資料域，堵住支援管理路徑的繞過；沿用既有 guarded maintenance。 | 不承諾所有歷史格式或任意降版，不假定防惡意 root。 | 批准資料保留/備份與目標 OS/套件範圍。 | 實際 cleanhost、更新中斷、restore、listen IP/權限與 backend 流量。 |
| E07.3 | PARTIAL | 驗收／批准優先 / Q | 維護政策與 EOL 資產已交付；未批准模板不得視為承諾，無新增 runtime。 | 自動 SLA 工具、EOL scheduler 非必要。 | 批准責任、支援版本、上游日期、SLA/通報渠道。 | 至少一次修補至簽署發布及復原演練。 |
| E08.1 | PARTIAL | 外部契約優先（有界實作已存在） / C | 既有明確登入觀察契約保留；在真實 app 契約下檢查是否需定點補欄位/成功信號，不預設重建。 | 侵入式 fingerprint、額外登入格式或 enforcement 未授權。 | 應用登入成功/失敗 marker、帳號欄位、session 及隱私。 | 分散撞庫、多帳號、誤傷、不得記錄密碼/完整 token。 |
| E08.2 | PARTIAL | 外部契約優先（有界實作已存在） / C | 既有 voluntary nonce/退避與非 JS/API 替代，維持 advisory；如現有契約存在重播/撤回缺口，A/C 窄修。 | 強制 challenge、clearance、ENFORCE 需另批准，不是本次必須新增。 | 真實登入/無障礙/mobile 整合及風險動作政策。 | NAT/IPv6、無 JS、重播、真實登入與誤傷。 |
| E08.3 | PARTIAL | 必要實作或整合優先 / C | A/C：在已宣告 key/例外撤回範圍內處理 reload replay、撤回與有效版本切換；保留協作 bot 身份而非 UA。 | 額外 bot provider、全域強制封鎖、fingerprint 未授權；HA 行為 F。 | 真實 provider/client key 及授權、信任拓撲。 | 住宅代理、低速分散、自動化誤傷與繞過、撤回。 |
| E09.1 | PARTIAL | 必要實作或整合優先 / C | C：令短期識別輪替、關閉、刪除和已承諾撤回語意一致；不能將刪本機 cookie 說成撤銷被複製 token。 | 持久裝置 fingerprint、跨站追蹤不納入。 | CDN/LB 可信來源及實際 cookie privacy 政策。 | 偽造 Header、TTL/輪替/刪除、browser/proxy。 |
| E09.2 | PARTIAL | 驗收／批准優先 / Q | 現有有界聚合/UI 先驗收；重啟/飽和與缺失信號應如實呈現，具體不符才修。 | 跨窗長期風險歷史、分散關聯/HA 除非需要，不新增。 | 代表性匿名 session/風險 corpus。 | 可重現理由、飽和/重啟、校準、privacy、禁止 LLM 阻擋。 |
| E10.1 | PARTIAL | 外部契約優先（有界實作已存在） / C | 既有本機 staging/feed adapter 可用路徑保留；A 的保存/恢復涵蓋支援的 feed state。 | 排程自動抓取、多供應商新格式按批准需求。 | 選真實 feed、授權、來源與完整性參考。 | SSRF/redirect/DNS、TTL/LKG、過期、回滾、中斷。 |
| E10.2 | PARTIAL | 必要實作或整合優先 / C | A/C：已批准 DETECT 的條目撤回/到期與 reload 一致性、保存/回復安全；不放寬 policy。 | DETECT→ENFORCE 仍待批准，multi-source/ASN 擴充按需求，HA F。 | 供應商/ASN/CIDR 與 NAT/CDN/例外審閱。 | 實際精準度、影響預覽、TTL、條目撤回；不等同攻擊事實。 |
| E11.1 | PARTIAL | 必要實作或整合優先 / B | B：選定引擎後實作具體 local engine adapter、health/version/signature truth、可受控初始化；不可用不得 CLEAN。 | 多引擎/雲端掃描不自動加入。 | 使用者選引擎、授權、安裝與資料 custody。 | mock/真實 engine、逾時、部分掃描、簽章新鮮度。 |
| E11.2 | PARTIAL | 必要實作或整合優先 / B | B：正式逐站/endpoint 安全啟用、不可變 runtime binding 與共同 final gate；掃描/轉送 byte parity；與其他支援 route 能共同配置，保留未支援組合拒絕。 | 更多 archive 格式、stream/disk spool、加密內容不自動支援。 | 實際 upload formats、限制、引擎與 backend。 | TOCTOU、大小/數量/比例/depth/time、加密 UNKNOWN、實際後端收件。 |
| E11.3 | PARTIAL | 必要實作或整合優先 / B | B：可操作且受治理的逐站 fail policy、隔離/刪除/TTL 與 outcome；若承諾重啟後保存須接 A，預設隔離 OFF。 | 持久隔離/復原/HA custody 不可自行擴為檔案保管平台；未批准不宣稱。 | 批准 fail-open 條件、隔離保存/容量與責任。 | EICAR、正常、zip bomb、大檔、斷線、RBAC/TTL/通知隔離。 |
| E12.1 | PARTIAL | 外部契約優先（有界實作已存在） / C | C：建立實際應用 session/action/來源契約，誠實區分管理端；與 B 的 route/body 權威銜接。 | 更多 Origin/route 解析/拓撲按實際需求。 | SSO state/nonce/PKCE、login、SPA/API/form/cross-site owner 契約。 | 正常流程與 login CSRF，無可靠 session 不顯示完整防護。 |
| E12.2 | PARTIAL | 必要實作或整合優先 / C | C：應用協作 signer 介接、可信 epoch distribution、輪替/reload、session 更新與狹義 webhook 例外；與 E11/E13/E14 路由 compose（B/C/D）。 | 不盲目 rewrite response；opt-in adapter 只在確實必要時；HA F。 | 實際 issuer、session 有效性/撤銷、action/cache/CSP 等。 | 缺失/偽造/replay、form/header、跨分頁、SSO/登入、輪替。 |
| E13.1 | PARTIAL | 外部契約優先（有界實作已存在） / C | C：保留 metadata observation；按批准實際 cookie inventory 補必要語意，不自動改寫。 | Parent domain/multi-scope/Partitioned 等按應用需求。 | server/client/third-party Cookie ownership、登入登出/renewal。 | 瀏覽器 scope/attribute、JS 可寫、第三方、相容性。 |
| E13.2 | PARTIAL | 必要實作或整合優先 / C | C：可用的可信 bootstrap/issuer、session state/replay/revocation 契約及 key rotation/cutover；與 CSRF 和其他 route 控制組合。 | 額外 symmetric MAC 或多 pair 不必重複開發；HA F。 | 應用端 session/server state、簽發/renewal/logout/恢復。 | 竄改、缺簽章、舊 pair、跨 site/path、失效；不能承諾防竊取。 |
| E14.1 | PARTIAL | 必要實作或整合優先 / D | D：至少一個代表性正常 browser/長連線可運作的支援矩陣；安全拒絕不等於可用。協議可拒絕壓縮 negotiation 而不接受壓縮 frame；設計可控長連線/idle/resource budgets。 | HTTP2 extended CONNECT/HTTP3/非必要 subprotocol 可以明示不支援；不任意新增傳輸。 | 真實 app、瀏覽器、endpoint/傳輸及長連線需求。 | masking/fragment/control/UTF8/close/slow/壓縮拒絕、資源及實際 Upgrade。 |
| E14.2 | PARTIAL | 必要實作或整合優先 / D | D：按代表性 app schema/message 支援真正可用的雙向完整檢查及 backpressure；零壓縮仍保留至另批准；不可因整合放寬 blocked message zero emission。 | 通用 JSON Schema、全面攻擊 detector、壓縮支援、全域 rate 不先假定必要。 | 真實 Text/Binary/JSON 契約與限額。 | 跨 frame、正常大訊息、拒絕 zero data、backpressure/壓縮炸彈拒絕。 |
| E14.3 | PARTIAL | 必要實作或整合優先 / D | D/A：可靠 drain/copy termination、政策切換 fence/狀態、session-end evidence recovery；使用固定安全 reason，不以 raw fallback 接管；HA F。 | 無需新中央 WS 管理平台，不自動 migration in-flight sessions。 | 正常實時應用、reconnect、close reason 及 audit 保存。 | reload/rollback、session correlation、異常終止、privacy/HA。 |

## 7. 原始依賴圖（完整，非新排程）

| Slice | 原始依賴 | 直接後繼 | 遞迴後繼 |
|---|---|---:|---:|
| E00.1 | 使用者提供／批准可驗證環境及必要唯讀存取 | 5 | 36 |
| E00.2 | E00.1 | 6 | 22 |
| E01.1 | E00.2 | 4 | 8 |
| E01.2 | E01.1、E07.1 | 0 | 0 |
| E02.1 | E00.2 | 3 | 7 |
| E02.2 | E02.1 | 0 | 0 |
| E03.1 | E00.2 | 3 | 8 |
| E03.2 | E03.1 | 1 | 3 |
| E04.1 | E00.1 | 5 | 10 |
| E04.2 | E04.1、E07.2 | 0 | 0 |
| E05.1 | E00.1 | 1 | 6 |
| E05.2 | E05.1 | 4 | 5 |
| E05.3 | E05.2、E06.1 | 1 | 1 |
| E05.4 | E05.2、E05.3、E07.2 | 0 | 0 |
| E06.1 | E00.1、E04.1 | 5 | 6 |
| E06.2 | E06.1、E05.2 | 1 | 1 |
| E06.3 | E06.1、E06.2 | 0 | 0 |
| E07.1 | E00.1 | 4 | 8 |
| E07.2 | E07.1 | 3 | 3 |
| E07.3 | E07.1、E07.2 | 0 | 0 |
| E08.1 | E01.1、E03.1 | 1 | 2 |
| E08.2 | E08.1、E09.1 | 1 | 1 |
| E08.3 | E08.2、E09.2、E10.2 | 0 | 0 |
| E09.1 | E00.2 | 2 | 3 |
| E09.2 | E09.1 | 1 | 1 |
| E10.1 | E07.1 | 1 | 2 |
| E10.2 | E10.1、E03.1 | 1 | 1 |
| E11.1 | E00.2 | 1 | 2 |
| E11.2 | E11.1 | 1 | 1 |
| E11.3 | E11.2、E05.2、E06.1 | 0 | 0 |
| E12.1 | E01.1、E02.1 | 2 | 3 |
| E12.2 | E12.1、E04.1 | 0 | 0 |
| E13.1 | E01.1、E12.1 | 1 | 1 |
| E13.2 | E13.1、E04.1 | 0 | 0 |
| E14.1 | E00.2、E03.2 | 1 | 2 |
| E14.2 | E14.1、E02.1 | 1 | 1 |
| E14.3 | E14.2、E06.1、E04.1 | 0 | 0 |

計數只針對原始 Slice ID 依賴圖；外部前置條件另列、不算節點；後繼不代表需重寫。所有前置目前仍未正式接受。E04.2 依賴 E04.1/E07.2，保持 PLANNED，正式測試延後。

## 8. 正式驗收集中處理（不是本次授權）

待必要實作與外部整合達到可使用範圍後，先批准 exact candidate + E00.1/E00.2 environment/corpus/targets，再依原始依賴進行完整 Build/Regression/Code Review/SCA/Native、代表性業務與安全驗收、故障/HA E04.2、E07.3 patch-to-release-to-recovery。任何缺陷回到原有 authority 定點修復；不得單憑工程上限/手工 fixture/簽名/歷史 PASS 宣稱正式驗收。禁止在本次分析後自動開始執行。各原始 Gate 與所有歷史未閉合義務保持 OPEN。

## 附錄：完整原始 37 Slice 契約、最新 Ledger evidence 與 remaining（逐欄保存）

以下為 exact source ledger 的原文，包含歷史時間點的描述，**現行狀態以上方及最新 E05.4 authority 為準**；不修改原始文本、不將歷史未完成誤作仍未開始。

### E00.1 — M0 / PARTIAL

- **original_scope**: 建立來源、binary、Go/module、CRS digest、設定 schema 與執行環境的驗收清單；核對最新 CI 與 govulncheck
- **original_dependencies**: 使用者提供／批准可驗證環境及必要唯讀存取
- **original_acceptance**: 同版本 tidy／build／vet／完整 test／race／real-Coraza 及弱點掃描有原始紀錄；阻塞明列，未全通過不得提升發布狀態
- **last_source**: waf-proxy.zip
- **evidence_basis**: E00.1 R1/R2 detached qualification; remote historical CI not exact candidate
- **remaining**: Pinned full Go/Coraza, effective CRS, live binary/config, current vulnerabilities
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`。

### E00.2 — M0 / PARTIAL

- **original_scope**: 建立可重複的正常／惡意流量與工作負載、效能／誤判／故障測試方法
- **original_dependencies**: E00.1
- **original_acceptance**: 測前約定 RPS、並發、p95／p99、CPU／RAM、body／upload 大小與誤擋／漏擋門檻；結果附環境與 corpus digest，不用虛構企業級數字
- **last_source**: WAF-Enterprise-E00.2-R33-Implementation-First-Qualification-Methodology-Worktree-NO-GO.zip
- **evidence_basis**: Implementation First: methodology, 31 NOT_RUN case/procedure rows, 17 candidate corpus samples, unapproved target/campaign and NOT_RUN evidence templates; existing wafbench/wafqualify reused unchanged; no execution
- **remaining**: E00.1 PARTIAL unwaived; real lab, independently approved target/workload and corpus labels, actual full-proxy/accuracy/fault and supplemental telemetry/receipt evidence, real application/native/HA qualification and all original acceptance OPEN; no threshold or test execution approved
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E00.2_IMPLEMENTATION_FIRST.md`；`E00.2_IMPLEMENTATION_FIRST_STATUS.json`。

### E01.1 — M1 / PARTIAL

- **original_scope**: 真實登入、註冊、留言、搜尋與上傳流量的 per-field／CRS 相容性驗收
- **original_dependencies**: E00.2
- **original_acceptance**: password 標點允許與 user_id 限制各自生效；例外不擴散到兄弟欄位；涵蓋 JSON、form、重複參數、編碼與邊界長度；輸出誤擋／漏擋與調校工時
- **last_source**: WAF-Enterprise-M1-E01.1-R2-Complete-Source-NO-GO.zip
- **evidence_basis**: 4 top + 33 sub PASS (exact extracted rules, stdlib) (M1 Closeout on E07.2; historical relative to E05.2)
- **remaining**: 115 inherited Coraza transaction cases unexecuted; real CRS/corpus/accuracy/tuning
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E01.1_FIELD_POLICY_IMPLEMENTATION.md`；`E01.1_R2_FIELD_LENGTH_IMPLEMENTATION.md`。

### E01.2 — M2 / PARTIAL

- **original_scope**: 規則更新的預覽、回放、差異、分批生效與撤回
- **original_dependencies**: E01.1、E07.1
- **original_acceptance**: 新舊規則在同 corpus 有比較；staging 不誤當 enforcement；撤回恢復舊有效版本；VectorScan 語意變更重學習，不能沿用未驗證狀態
- **last_source**: WAF-Enterprise-E01.2-R33-Implementation-First-CRS-Bundle-Lifecycle-Worktree-NO-GO.zip
- **evidence_basis**: Implementation First: native CRS Include/data snapshot, effective same-corpus response replay, one-site governed version/rollback, fresh backend health and managed-source target checker; NOT_RUN
- **remaining**: Native CRS bundle, effective request/response replay, bounded backend health and managed-source compatibility implemented NOT_RUN; unsupported custom dependency roots/formats, universal downgrade and end-to-end health/custody remain; E01.1/E07.1 formally unaccepted; all qualification deferred
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E01.2_IMPLEMENTATION_FIRST.md`；`E01.2_IMPLEMENTATION_FIRST_STATUS.json`。

### E02.1 — M1 / PARTIAL

- **original_scope**: 在代表性 REST／GraphQL 應用驗證 OpenAPI、schema、JWT/JWKS 與 GraphQL 政策
- **original_dependencies**: E00.2
- **original_acceptance**: 正常、無效 token、issuer 失效、key rotation、schema drift、GraphQL 解析／深度／複雜度等有端到端結果；檢查實際後端是否收到請求
- **last_source**: WAF-Enterprise-M1-E02.1-R1-Complete-Source-NO-GO.zip
- **evidence_basis**: 4 top + 32 sub PASS (33 leaf); isolated HTTP capture/envelope/JSON (M1 Closeout on E07.2; historical relative to E05.2)
- **remaining**: Complete runtime/backend and application policy, 21 authored proxy cases, external issuer
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E02.1_R1_API_APPLICATION_IMPLEMENTATION.md`。

### E02.2 — M2 / PARTIAL

- **original_scope**: 釐清 sequence／BOLA 候選的調查流程，設計可選應用授權契約
- **original_dependencies**: E02.1
- **original_acceptance**: 不能只用學習到的存取關係宣告 ownership；先交付候選解釋／確認／關閉流程。任何新物件授權 enforcement 都需另外批准契約與設計，不能默默提升 DETECT 權限
- **last_source**: WAF-Enterprise-E02.2-R33-Implementation-First-Investigation-Workflow-Worktree-NO-GO.zip
- **evidence_basis**: Implementation First: existing BOLA/sequence retained evidence, exact SHA/revision bound metadata review, named MFA standalone, existing store/audit, UI; optional application authorization design only; NOT_RUN
- **remaining**: Bounded candidate investigation implemented untested; full durable/cross-node evidence and atomic audit not claimed; actual application-specific authorization requires separate approval; E02.1 formally unaccepted; all qualification deferred
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E02.2_IMPLEMENTATION_FIRST.md`；`E02.2_IMPLEMENTATION_FIRST_STATUS.json`。

### E03.1 — M1 / PARTIAL

- **original_scope**: 多站、多來源、NAT／IPv6 共用、滿表與新訪客的限速公平性；設計必要的配額隔離
- **original_dependencies**: E00.2
- **original_acceptance**: 壓測已知／新訪客及其他站；量化 overflow 誤傷、記憶體上限與恢復；不得以 evict 活躍身分重發額度；清楚揭示同 /64 共用的取捨
- **last_source**: WAF-Enterprise-M1-E03.1-R1-Complete-Source-NO-GO.zip
- **evidence_basis**: 22 top + 14 sub PASS race; cross E03.2 PASS (M1 Closeout on E07.2; historical relative to E05.2)
- **remaining**: Approved distributed workload, overflow collateral refusal, actual memory/throughput/recovery
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E03.1_R1_RATE_LIMIT_ISOLATION.md`。

### E03.2 — M1 / PARTIAL

- **original_scope**: 慢連線、TLS handshake、queue／CPU／RAM 飽和的降級與上游協作手冊
- **original_dependencies**: E03.1
- **original_acceptance**: Go TLS 與外部 TLS frontend 分別驗證實際控制位置；依容量門檻呈現拒絕與恢復；線路型 DDoS 明列由上游服務／網路承擔，不宣稱本機 WAF 能吸收
- **last_source**: WAF-Enterprise-M1-E03.2-R1-Complete-Source-NO-GO.zip
- **evidence_basis**: 11 top + 9 sub PASS race; 12 TLS frontend PASS incl real nginx reduced cap; cross E03.1 PASS (M1 Closeout on E07.2; historical relative to E05.2)
- **remaining**: Production caps, multi-worker/reload, CPU/RAM/latency, client impact; upstream review
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E03.2_R1_RESOURCE_SATURATION.md`。

### E04.1 — M1 / PARTIAL

- **original_scope**: 設定／政策／secret／session／限速／告警／佇列的跨節點狀態矩陣及故障設計
- **original_dependencies**: E00.1
- **original_acceptance**: 明確區分共享與 node-local、同步衝突與舊版本處理；定義外部 VIP／LB 責任、split-brain 處置與可接受資料損失；兩端 NIC 名稱不強制一致
- **last_source**: WAF-Enterprise-M1-E04.1-R1-Complete-Source-NO-GO.zip
- **evidence_basis**: 8 top + 24 sub PASS race/vet, real HTTPS, extracted handler with adapters (M1 Closeout on E07.2; historical relative to E05.2)
- **remaining**: Approved RPO/RTO/loss/fencing, full Apply/persistence, policy drift/replay; actual native HA/E04.2 separately planned
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E04.1_R1_HA_STATE_AND_FAILURE_HANDLING.md`。

### E04.2 — M2 / PLANNED

- **original_scope**: 網路分割、雙主、程序／主機重啟、憑證輪替、滾動更新及備份還原演練
- **original_dependencies**: E04.1、E07.2
- **original_acceptance**: 記錄切換時間、請求／session／事件損失與重複；驗證 VIP 與實際流量；離線復原設定、政策、keys 及資料，不只確認 /healthz 回應
- **last_source**: 
- **evidence_basis**: No new slice implementation/qualification evidence
- **remaining**: 記錄切換時間、請求／session／事件損失與重複；驗證 VIP 與實際流量；離線復原設定、政策、keys 及資料，不只確認 /healthz 回應
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`。

### E05.1 — M2 / PARTIAL

- **original_scope**: 管理者 OIDC SSO／MFA 契約與安全登入、登出、緊急帳號；SAML 另以 adapter 契約評估
- **original_dependencies**: E00.1
- **original_acceptance**: MFA 由可信 IdP 驗證並對應 session；state／nonce／PKCE、issuer／audience、群組角色、撤銷與 IdP 故障可測；本地 MFA／SAML 未實作不得顯示支援。API JWT 不等於管理 SSO
- **last_source**: WAF-Enterprise-M2-E05.1-R1-Complete-Source-NO-GO.zip
- **evidence_basis**: E05.1 3 top +42 sub; repeated on E05.2 selected component, HTTPS synthetic IdP
- **remaining**: Real IdP/browser/full product, revocation and HA; local emergency token not MFA
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E05.1_R1_ADMIN_OIDC_MFA.md`。

### E05.2 — M2 / PARTIAL

- **original_scope**: 按網站／資源授權、共享 pool／policy 影響分析、最小權限 service account
- **original_dependencies**: E05.1
- **original_acceptance**: 所有讀／寫／匯出／測試／背景工作 server-side 檢查；跨站 ID 猜測與共享資源變更不能越權；既有全域 token 例外需明列與稽核
- **last_source**: WAF-Enterprise-M2-E05.2-R1-Complete-Source-NO-GO.zip
- **evidence_basis**: 4 top +175 sub, 276 route denials; 152 route patterns classified; 19 gates/33 console each tree
- **remaining**: Real Apply/Persist, cross-site operational effects, browser/IdP/HA; scoped exports/jobs not delegated; ABA and restart-only revocation
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E05.2_R1_SITE_RESOURCE_SCOPED_RBAC.md`。

### E05.3 — M2 / PARTIAL

- **original_scope**: 政策版本、強制雙人覆核、差異、到期例外、拒絕／撤回
- **original_dependencies**: E05.2、E06.1
- **original_acceptance**: 作者不能批准自己；批准綁定精確版本，修改後作廢；並發與 API／HA 路徑不能繞過；緊急處置權限與追查明確
- **last_source**: WAF-Enterprise-M2-E05.3-R5-Complete-Source-NO-GO.zip
- **evidence_basis**: Owner A: distinct-actor mandatory requirement superseded; 12 top +68 sub PASS component race/vet; 10 Chromium fake-API; 33 VM; full workflow startup failures inherited; root blocked
- **remaining**: Active revised acceptance OPEN (see ENTERPRISE_WAF_ROADMAP.md and R5 contract); original acceptance retained for history. Same-actor authorization implemented, graphical page helper migrated; remaining legacy config/API/HA write integration, retention/recovery, expiry telemetry and all native/full product gates OPEN
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E05.3_R1_MANDATORY_FOUR_EYES_APPROVAL.md`；`E05.3_R2_DURABLE_APPLY_INTENT.md`；`E05.3_R3_PERSISTENT_POLICY_HISTORY.md`；`E05.3_R4_EXPIRING_EXCEPTIONS_EMERGENCY.md`；`E05.3_R5_SINGLE_ACTOR_LEGACY_AUTHORING.md`。

### E05.4 — M5 / PARTIAL

- **original_scope**: 集中機群 inventory、版本／健康漂移、分批套用、失敗暫停
- **original_dependencies**: E05.2、E05.3、E07.2
- **original_acceptance**: 控制面失效時資料面行為確定；節點身分與權限獨立；套用結果逐節點可追查，不把單節點成功顯示全機群成功
- **last_source**: WAF-Enterprise-E05.4-R33-Implementation-First-Optional-Fleet-Management-Worktree-NO-GO.zip
- **evidence_basis**: Implementation First: optional Linux waffleet CLI, named MFA read-only node inventory, independent pinned TLS node identities, exact pre-staged policy proposal batches, per-node fsynced intent/outcome and stop-on-uncertainty, seven authored methods NOT_RUN; no actual nodes, packages or execution
- **remaining**: E05.2/E05.3/E07.2 PARTIAL unwaived; actual independent credentials/IdP/TLS provisioning, centralized WebUI and policy staging/distribution, remote package batch governance, health freshness and cross-node consistency, HA, local journal retention/recovery, real data-plane behavior on manager loss, node authorization, complete native and regression qualification OPEN; no central dependency or release approval
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E05.4_IMPLEMENTATION_FIRST.md`；`E05.4_IMPLEMENTATION_FIRST_STATUS.json`。

### E06.1 — M1 / PARTIAL

- **original_scope**: 持久 audit／通知 outbox、事件 ID、bounded disk、重試／背壓／保留期限
- **original_dependencies**: E00.1、E04.1
- **original_acceptance**: 異常斷電／重啟後可恢復；磁碟滿可觀察；保持請求路徑資源有界；以 at-least-once + idempotency 處理重複，不宣稱 exactly-once；終端接收確認須與 send 分開
- **last_source**: WAF-Enterprise-M1-E06.1-R1-Complete-Source-NO-GO.zip
- **evidence_basis**: 15 substantive top + 8 sub PASS race/vet, 1 helper; SIGKILL/OS write-limit; cross E07.2 PASS (M1 Closeout on E07.2; historical relative to E05.2)
- **remaining**: True ENOSPC/power cut, production load, downstream dedup/terminal receipt; ingress and syslog durability, nontransactional audit
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E06.1_R1_PERSISTENT_AUDIT_AND_NOTIFICATION_OUTBOX.md`。

### E06.2 — M2 / PARTIAL

- **original_scope**: 事件匯出與長期搜尋契約、健康診斷、SIEM 接收驗證、資料脫敏
- **original_dependencies**: E06.1、E05.2
- **original_acceptance**: site／時間／request／incident ID 可查；區分本機樣本與外部完整紀錄；TTL、刪除、權限及遺失／重複可測；失敗原因不洩露 webhook token
- **last_source**: R33-based Implementation First Syslog-scope closure worktree (unqualified)
- **evidence_basis**: IMPLEMENTATION_COMPLETE within owner-approved bounded scope; tests/review deferred; all historical evidence retained
- **remaining**: Formal PARTIAL; Q1-Q5 deferred; standard Syslog sufficient, no new connector/query/HTTPS; broader historical obligations remain open; no online deletion.
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E06.2_IMPLEMENTATION_FIRST.md`；`E06.2_IMPLEMENTATION_FIRST_STATUS.json`；`E06.2_R10_DURABLE_ARCHIVE_TRANSITION_RECOVERY.md`；`E06.2_R11_RETENTION_POLICY_LEGAL_HOLD_GOVERNANCE.md`；`E06.2_R12_GOVERNANCE_CUSTODY_RECOVERY.md`；`E06.2_R13_RETENTION_GOVERNANCE_CONSOLE.md`；`E06.2_R14_NON_DESTRUCTIVE_RETENTION_PRESERVATION_EXPORT.md`；`E06.2_R15_PRESERVATION_EXPORT_CONSOLE_RECEIPT.md`；`E06.2_R16_DURABLE_PRESERVATION_RECEIPTS.md`；`E06.2_R17_PRESERVATION_RECEIPT_CUSTODY.md`；`E06.2_R18_NON_DESTRUCTIVE_RECEIPT_ARCHIVAL.md`；`E06.2_R19_AUDIT_EVIDENCE_LIFECYCLE.md`；`E06.2_R1_UNIFIED_LOCAL_AUDIT_SEARCH.md`；`E06.2_R20_ADMIN_AUDIT_TRANSITION_RECONCILIATION.md`；`E06.2_R21_EVIDENCE_BACKUP_RESTORE_ADMISSION.md`；`E06.2_R22_INCIDENT_DELIVERY_EVIDENCE_BACKUP.md`；`E06.2_R23_RAW_EVIDENCE_INVENTORY.md`；`E06.2_R24_RAW_LOG_WRITER_ROTATION_GOVERNANCE.md`；`E06.2_R25_RAW_ROTATION_RECOVERY_ACTIVATION_GUARD.md`；`E06.2_R26_EXTERNAL_EVIDENCE_RECEIPT_BACKUP_CUSTODY.md`；`E06.2_R27_MASKED_PRESERVATION_EXTERNAL_RECEIPT_REGISTRY.md`；`E06.2_R28_RUNTIME_RESTORE_ACTIVATION_DELIVERY_REPLAY_GUARD.md`；`E06.2_R29_FUNCTIONAL_SCOPE_CONVERGENCE_QUALIFICATION_READINESS.md`；`E06.2_R2_REQUEST_INCIDENT_CORRELATION.md`；`E06.2_R30_BOUNDED_RETENTION_HISTORICAL_SEARCH.md`；`E06.2_R30_SCOPE_STATUS.json`；`E06.2_R31_METADATA_TTL_SAFE_CAPACITY_RECLAMATION.md`；`E06.2_R31_SCOPE_STATUS.json`；`E06.2_R32_SCHEDULED_METADATA_TTL_PROTECTED_CAPACITY.md`；`E06.2_R32_SCOPE_STATUS.json`；`E06.2_R33_RESIDUAL_HARDENING_QUALIFICATION.md`；`E06.2_R33_SCOPE_STATUS.json`；`E06.2_R3_SIEM_EXPORT_RECEIPT.md`；`E06.2_R4_MASKING_RETENTION_SCOPED_ACCESS.md`；`E06.2_R5_RETAINED_AUDIT_INTEGRATION.md`；`E06.2_R6_PERSISTENT_SECURITY_EVENT_HISTORY.md`；`E06.2_R7_DURABLE_RETENTION_VISIBILITY_CLOCK.md`；`E06.2_R8_DURABLE_ACTIVE_INCIDENT_RECOVERY.md`；`E06.2_R9_NON_DESTRUCTIVE_SECURITY_HISTORY_ARCHIVAL.md`。

### E06.3 — M2 / PARTIAL

- **original_scope**: 盤點缺失 SOC reader／開關功能，再實作 ticket adapter、事件生命週期與確認回寫
- **original_dependencies**: E06.1、E06.2
- **original_acceptance**: 先認證再檢查開關；清楚揭示 HA 範圍；工單去重、重送、解決／重開有實際 adapter 測試；Webhook 200 不等於已建工單。修補 proxy DNS 再解析殘餘風險或明確限制為受信任 egress proxy
- **last_source**: E06.3 Implementation First local SOC lifecycle closure (unqualified)
- **evidence_basis**: Owner-approved local adapter, SOC reader/switch, lifecycle, trusted proxy, full-image SOC capture/check/stage/HOLD and target compatibility source implemented; tests NOT_RUN
- **remaining**: Bounded implementation complete; external adapter not required by owner. Fixed-path offline and node-local limits; actual backup/restore/adapter/HA/security/native qualification and dependency acceptance deferred; broader custody/rollback and live activation not waived.
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E06.3_IMPLEMENTATION_FIRST.md`；`E06.3_IMPLEMENTATION_FIRST_STATUS.json`。

### E07.1 — M0 / PARTIAL

- **original_scope**: 同版本 CI／vuln／CRS 更新證據、SBOM、provenance、簽署與驗證信任根
- **original_dependencies**: E00.1
- **original_acceptance**: 漏洞按可達性與風險處置；無法掃描不能算通過；組織批准 key／rotation／revocation；保護 main 所需 checks 列為獨立 GitHub 管理操作，不自行變更
- **last_source**: E07.1 Review Closure continuation worktree
- **evidence_basis**: Bounded release tooling complete untested: exact per-scan risk dispositions and CRS snapshot delta/review; prior artifact/native evidence retained
- **remaining**: Full native/CRS SCA, unsupported artifact variants, independent build/CI attestation, organization trust and real review/CI, formal tests; E00.1 unaccepted
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E07.1_IMPLEMENTATION_FIRST.md`；`E07.1_IMPLEMENTATION_FIRST_STATUS.json`。

### E07.2 — M1 / PARTIAL

- **original_scope**: 乾淨目標 OS 安裝／升級／schema migration／降版限制／回滾／還原矩陣
- **original_dependencies**: E07.1
- **original_acceptance**: 有狀態與資料相容性測試；更新任一階段中斷可恢復；舊 schema 不被靜默破壞；測試實際服務、listen IP、權限及後端流量
- **last_source**: E07.2 R33-based state schema recovery Worktree (unqualified)
- **evidence_basis**: Prior E07.2 R1 historical 25 maintenance + 5 admission + 8 lifecycle helpers; managed DEB/RPM replacement, exact backup and target compatibility, activation HOLD and explicit observation/reconciliation implemented NOT_RUN; API state format checks and one-file legacy migration/explicit recovery implemented NOT_RUN
- **remaining**: Managed package and selected API state format/migration/recovery implemented untested; full semantic compatibility, other migrations, native DB repair, full live restore, old RPM/root bypass, E07.1 coverage and native matrix remain OPEN; all E01.2 obligations retained
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E07.2_IMPLEMENTATION_FIRST.md`；`E07.2_IMPLEMENTATION_FIRST_STATUS.json`；`E07.2_R1_OFFLINE_LIFECYCLE_AND_RECOVERY.md`。

### E07.3 — M2 / PARTIAL

- **original_scope**: 支援 OS／架構／元件版本矩陣、修補時限、EOL、release notes、漏洞通報流程
- **original_dependencies**: E07.1、E07.2
- **original_acceptance**: 由維護者批准時限與責任；至少演練一次漏洞修補至簽署發布／回復流程；不虛構 SLA、合規認證或外部審查結果
- **last_source**: WAF-Enterprise-E07.3-R33-Implementation-First-Maintenance-EOL-Worktree-NO-GO.zip
- **evidence_basis**: Implementation First: maintenance/EOL policy assets, 14 platform-architecture candidate rows, 9 component candidate rows, unapproved maintainer/SLA/support approval template, private case and draft release notes templates, 9 NOT_RUN patch-release-recovery procedure rows; no execution or approved support commitment
- **remaining**: E07.1/E07.2 PARTIAL unwaived; actual maintainer assignments, approved support scope and vendor lifecycle evidence, patch and disclosure clocks/SLA, reporting channels, exact artifact/CI/trust/native qualification, at least one actual patch-to-signed-release/recovery rehearsal OPEN; no release or execution authorized
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E07.3_IMPLEMENTATION_FIRST.md`；`E07.3_IMPLEMENTATION_FIRST_STATUS.json`。

### E08.1 — M3 / PARTIAL

- **original_scope**: 逐站登入 endpoint／帳號欄位／成功失敗信號契約；觀察帳號、來源與 session 關聯
- **original_dependencies**: E01.1、E03.1
- **original_acceptance**: 可辨識分散式撞同帳號與單來源多帳號；303／200 不直接當登入成功；帳號用 purpose-separated keyed pseudonym，不記錄密碼／完整 token；不以封鎖受害帳號造成永久 lockout
- **last_source**: WAF-Enterprise-E08.1-R33-Implementation-First-Login-Observation-Worktree-NO-GO.zip
- **evidence_basis**: Implementation First: actual proxy per-site HTTPS explicit application login marker, bounded HMAC account/source/session observations and failure group report; MFA read/policy review; NOT_RUN
- **remaining**: Bounded explicit login observation implemented untested; real application contract and actual traffic, unsupported input/identity/session/HA coverage, capacity/privacy and formal qualification remain; E01.1/E03.1 unaccepted; no enforcement
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E08.1_IMPLEMENTATION_FIRST.md`；`E08.1_IMPLEMENTATION_FIRST_STATUS.json`。

### E08.2 — M3 / PARTIAL

- **original_scope**: 有期限且防重放的挑戰／退避、逐站風險動作與非瀏覽器替代流程
- **original_dependencies**: E08.1、E09.1
- **original_acceptance**: LEARN／DETECT 先行；ENFORCE 需審閱；真實登入、NAT／IPv6、無 JS、無障礙、API／mobile 客戶端與重播均測試；風險信號不直接視為使用者惡意
- **last_source**: WAF-Enterprise-E08.2-R33-Implementation-First-Challenge-Backoff-Worktree-NO-GO.zip
- **evidence_basis**: Implementation First: opt-in voluntary single-use expiring nonce, bounded Retry-After, native no-JS form/nonbrowser JSON, LEARN/DETECT suggestions and diagnostics; NOT_RUN
- **remaining**: Bounded voluntary challenge/backoff implemented untested; no mandatory login challenge, clearance or enforcement; real login/NAT/IPv6/no-JS/accessibility/API/mobile/replay and existing policy qualification open; direct TLS only, privacy/logging/bearer/HA gaps retained; dependencies unaccepted
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E08.2_IMPLEMENTATION_FIRST.md`；`E08.2_IMPLEMENTATION_FIRST_STATUS.json`。

### E08.3 — M3 / PARTIAL

- **original_scope**: 合法機器人身分驗證、爬蟲政策、風險調校與繞過回歸
- **original_dependencies**: E08.2、E09.2、E10.2
- **original_acceptance**: 不憑 User-Agent 白名單；驗證機器身分／可撤銷例外；模擬住宅代理、低速與分散式自動化，報告誤傷與殘餘繞過，不宣稱消除所有 Bot
- **last_source**: WAF-Enterprise-E08.3-R33-Implementation-First-Bot-Identity-Governance-Worktree-NO-GO.zip
- **evidence_basis**: Implementation First: reviewed cooperative TLS-bound Ed25519 key proof, scoped expiry/revocation, bounded replay/budget, crawler advisory tuning and exception, existing risk/challenge/intelligence diagnostics; NOT_RUN
- **remaining**: Bounded cooperative identity/advisory implementation untested; actual provider/client trust, direct TLS and proxy/NAT, low-rate/residential/distributed automation false positive and residual bypass, load/privacy/native, same-connection reload replay and global revocation OPEN; no ENFORCE; dependencies unaccepted
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E08.3_IMPLEMENTATION_FIRST.md`；`E08.3_IMPLEMENTATION_FIRST_STATUS.json`。

### E09.1 — M3 / PARTIAL

- **original_scope**: 信號 schema、來源／可信度、短期第一方簽署識別與隱私設定
- **original_dependencies**: E00.2
- **original_acceptance**: 不把 IP 當裝置；區分直接 TLS 與 CDN／LB 信號；偽造 client header 無法提升信任；輪替、TTL、關閉與刪除可測；預設不做跨站追蹤或持久侵入式 fingerprint
- **last_source**: WAF-Enterprise-E09.1-R33-Implementation-First-Signal-Provenance-Worktree-NO-GO.zip
- **evidence_basis**: Implementation First: fixed source/trust schema, actual runtime proxy direct TLS first-party signed hint, short expiry, privacy opt-out and cookie deletion, named MFA read and policy review; NOT_RUN
- **remaining**: Bounded implementation untested; actual browser/topology/privacy/performance qualification and copied-token revocation, proxy cookie coverage and erasure limitations remain; E00.2 unaccepted; no enforcement
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E09.1_IMPLEMENTATION_FIRST.md`；`E09.1_IMPLEMENTATION_FIRST_STATUS.json`。

### E09.2 — M3 / PARTIAL

- **original_scope**: 時序／速率／session 變化、可解釋風險聚合及調查 UI
- **original_dependencies**: E09.1
- **original_acceptance**: 有界狀態、飽和與重啟語意；顯示原因與信號缺失；相同匿名輸入可重現決策；LLM 不持有即時阻擋權限；單一弱信號不能自動永久封鎖
- **last_source**: WAF-Enterprise-E09.2-R33-Implementation-First-Risk-Investigation-Worktree-NO-GO.zip
- **evidence_basis**: Implementation First: opt-in bounded signal/login aggregation, 10s bins, source/session changes, deterministic review reasons, privacy row deletion and investigation UI; NOT_RUN
- **remaining**: Bounded risk investigation implemented untested; real session/application, corpus calibration, browser/concurrency/performance/privacy and restart qualification open; individual unsigned/proxy-only correlation and cross-window/HA persistence unsupported; E09.1 unaccepted; no enforcement
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E09.2_IMPLEMENTATION_FIRST.md`；`E09.2_IMPLEMENTATION_FIRST_STATUS.json`。

### E10.1 — M3 / PARTIAL

- **original_scope**: feed adapter、授權／格式／來源／完整性、更新預算、TTL、last-known-good 與回滾
- **original_dependencies**: E07.1
- **original_acceptance**: 防 SSRF／redirect／DNS 風險；大小與解析有界；損毀／過期／中斷可測；未選供應商前不假定免費或有商業授權；feed 不作可執行指令
- **last_source**: WAF-Enterprise-E10.1-R33-Implementation-First-Threat-Feed-Lifecycle-Worktree-NO-GO.zip
- **evidence_basis**: Implementation First: local data-only HTTPS/import adapters, independently pinned license/source and payload, persistent budget, TTL/LKG and reviewed rollback/withdrawal; NOT_RUN
- **remaining**: Bounded staging implementation untested; no selected supplier/signature/credentials, actual DNS/redirect/SSRF/expiry/interruption qualification, durable custody/backup/disposal or automatic retrieval; E10.2 policy use absent, dependencies unaccepted
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E10.1_IMPLEMENTATION_FIRST.md`；`E10.1_IMPLEMENTATION_FIRST_STATUS.json`。

### E10.2 — M3 / PARTIAL

- **original_scope**: IP／CIDR／ASN 等逐類適用性、例外優先序、影響預覽與 DETECT→ENFORCE
- **original_dependencies**: E10.1、E03.1
- **original_acceptance**: 情報有來源與到期；過期不無限延續；NAT／CDN／proxy 誤傷測試；營運者可撤回特定 feed／條目；不能將情報命中當成攻擊事實
- **last_source**: WAF-Enterprise-E10.2-R33-Implementation-First-Threat-Policy-Worktree-NO-GO.zip
- **evidence_basis**: Implementation First: distinct DETECT approval, pinned live feed, direct-peer IP/CIDR and reviewed ASN prefixes, expiry/exception/entry withdrawal, same-corpus preview, read-only UI; NOT_RUN
- **remaining**: Bounded DETECT untested; actual supplier/ASN/NAT/CDN/proxy accuracy, load, expiry/withdrawal and review qualification; external custody/backup/downgrade, global revocation and multi-source/HA open; ENFORCE not authorized; dependencies unaccepted
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E10.2_IMPLEMENTATION_FIRST.md`；`E10.2_IMPLEMENTATION_FIRST_STATUS.json`。

### E11.1 — M4 / PARTIAL

- **original_scope**: 掃描服務 adapter、health／版本／簽章庫狀態，CLEAN／INFECTED／UNKNOWN／ERROR 結果契約
- **original_dependencies**: E00.2
- **original_acceptance**: 可用 mock 及實際所選引擎測試；引擎安裝／授權由使用者決定；掃描逾時、拒絕／部分掃描不能當 CLEAN；不因本 slice 對外傳送檔案
- **last_source**: WAF-Enterprise-E11.1-R33-Implementation-First-Local-Scanner-Adapter-Worktree-NO-GO.zip
- **evidence_basis**: E11.1 bounded local adapter and read-only status source IMPLEMENTED_UNTESTED; five authored Go test methods NOT_RUN
- **remaining**: Actual owner-selected engine and license/local custody contract, concrete backend, native health/signature semantics, full mock and engine tests, bounded workload qualification E00.2, privacy/isolation and HA operation remain open; no enforcement or E11.2/E11.3 implementation.
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E11.1_IMPLEMENTATION_FIRST.md`；`E11.1_IMPLEMENTATION_FIRST_STATUS.json`。

### E11.2 — M4 / PARTIAL

- **original_scope**: 有界 spool／stream、multipart 解碼、原檔 digest 與掃描後轉送 gate
- **original_dependencies**: E11.1
- **original_acceptance**: ENFORCE 下判定前後端收不到受保護檔案；驗證掃描與轉送的相同 bytes，避免 TOCTOU；大小／數量／archive depth／解壓比例／時間預算與清理有測試；加密壓縮檔明列 UNKNOWN
- **last_source**: WAF-Enterprise-E11.2-R33-Implementation-First-Upload-Scan-Forwarding-Gate-Worktree-NO-GO.zip
- **evidence_basis**: Implementation First: bounded memory spool, strict multipart and ZIP subset, per-file and entity SHA-256, single-use pre-proxy receipt and exact byte equality; default-off compiled binding; seven authored Go methods NOT_RUN
- **remaining**: Concrete approved local engine and governed site/endpoint activation not implemented; E11.1 PARTIAL and E00.2 PLANNED unwaived. Full runtime/Coraza/HTTP/HA and actual backend byte-receipt qualification, format/parser differential and archive coverage, encrypted/opaque formats, engine exclusions, signature changes, read/decode/cleanup limits, memory/throughput/privacy and failure-policy qualification remain open. E11.3 stays PLANNED; no release credit.
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E11.2_IMPLEMENTATION_FIRST.md`；`E11.2_IMPLEMENTATION_FIRST_STATUS.json`。

### E11.3 — M4 / PARTIAL

- **original_scope**: 逐站故障策略、隔離／刪除／權限／稽核與上傳回饋
- **original_dependencies**: E11.2、E05.2、E06.1
- **original_acceptance**: 測試 EICAR 安全測試檔與正常樣本、zip bomb fixture／大檔／引擎斷線；明確區分阻擋、放行但未掃描與掃描正常；隔離預設受限且有 TTL，不把檔案內容帶入通知／LLM
- **last_source**: WAF-Enterprise-E11.3-R33-Implementation-First-Quarantine-Failure-Policy-Worktree-NO-GO.zip
- **evidence_basis**: Implementation First: explicit compiled failure mode, distinct unscanned admission after full structural checks and exact receipt, default-off bounded volatile infected quarantine/TTL, named MFA metadata/delete and E06.1 metadata audit; six authored Go methods NOT_RUN
- **remaining**: Concrete engine, approved site/endpoint activation and production policy/retention governance not implemented. E11.2, E05.2 and E06.1 PARTIAL; E11.1 PARTIAL, E00.2 PLANNED unwaived. Bounded compiled one-site policy and volatile infected-entity custody only; durable quarantine, restart/HA/physical erasure, complete privacy and audit availability/load qualification remain open. Original EICAR/normal, zip bomb/large file/engine-disconnect, outcome distinction, RBAC/TTL/deletion and notification/LLM isolation acceptance all NOT_RUN; E12.1 untouched; no release credit.
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E11.3_IMPLEMENTATION_FIRST.md`；`E11.3_IMPLEMENTATION_FIRST_STATUS.json`。

### E12.1 — M4 / PARTIAL

- **original_scope**: 明確區分應用與 Admin API；逐站 session／Origin／Referer／Fetch Metadata／token 契約
- **original_dependencies**: E01.1、E02.1
- **original_acceptance**: 正常 SSO callback、SPA、API、跨站整合與登入 CSRF 有測試；SameSite／CORS／JWT 不單獨當作完整防護；無可靠 session binding 時拒絕顯示完整防護已啟用
- **last_source**: WAF-Enterprise-E12.1-R33-Implementation-First-Application-CSRF-Contract-Worktree-NO-GO.zip
- **evidence_basis**: Implementation First: validated per-site DETECT contract, application-only runtime metadata observation, distinct named MFA read-only admin diagnostics and UI, six authored Go methods NOT_RUN
- **remaining**: Original acceptance remains NOT_RUN: real SSO GET/POST callback/state/nonce/PKCE, SPA, form, API, cross-site integration and login CSRF; application owner session binding/action contract, trusted proxy/HA and browser/HTTP/backend qualification, policy review/rollback/UI privacy/performance, dependency E01.1/E02.1 PARTIAL unwaived. Exact direct TLS DNS/literal route DETECT only; no session authentication, token validation, enforce, response rewriting, key rotation, or exceptions; E12.2 remains PLANNED. All historical obligations retained.
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E12.1_IMPLEMENTATION_FIRST.md`；`E12.1_IMPLEMENTATION_FIRST_STATUS.json`。

### E12.2 — M4 / PARTIAL

- **original_scope**: 與應用合作的 token 驗證，必要時 opt-in response adapter、key rotation／HA 與安全例外
- **original_dependencies**: E12.1、E04.1
- **original_acceptance**: token 綁定 session 與適用動作；缺失／偽造／重播依契約處理；form／header、快取／壓縮／CSP、跨分頁與 session 更新相容；不盲目重寫所有 HTML／JSON；排除 webhook endpoint 需窄範圍審閱
- **last_source**: WAF-Enterprise-E12.2-R33-Implementation-First-Cooperative-CSRF-Token-Validation-Worktree-NO-GO.zip
- **evidence_basis**: Implementation First: opt-in exact cookie/action Ed25519 proof, bounded local nonce reservation and final receipt, header and URL-encoded form, reviewed public-key set and runtime epoch, existing read-only MFA diagnostics; seven authored Go methods NOT_RUN.
- **remaining**: Original acceptance NOT_RUN: application owner signer/session lifecycle, cookie renewal/revocation, exact route and safe method semantics, form/header parser compatibility, SSO/login, cross-tab/session refresh, cache/compression/CSP, reviewed webhook exceptions, real key rotation/epoch distribution, reload/in-flight cutover, proxy/HA and performance/privacy qualification. No automatic response adapter or bypass; E12.1/E04.1 PARTIAL unwaived. All earlier obligations retained.
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E12.2_IMPLEMENTATION_FIRST.md`；`E12.2_IMPLEMENTATION_FIRST_STATUS.json`。

### E13.1 — M4 / PARTIAL

- **original_scope**: Set-Cookie／Cookie 語意與逐站保護清單；Domain／Path／name 範圍、重複 cookie、server／client ownership
- **original_dependencies**: E01.1、E12.1
- **original_acceptance**: 不自行接管應用 JWT／簽章驗證；可變動、JS 可寫及第三方 cookie 明確相容策略；正常登入、登出與 cookie 屬性不被破壞
- **last_source**: WAF-Enterprise-E13.1-R33-Implementation-First-Application-Cookie-Contract-Worktree-NO-GO.zip
- **evidence_basis**: Implementation First: default-off exact per-site cookie metadata contract, server/client/third-party ownership and value policy, bounded request duplicate and upstream Set-Cookie attribute/scope/lifetime/delete-intent observations, existing named MFA read-only diagnostics; seven authored Go methods NOT_RUN.
- **remaining**: Original acceptance NOT_RUN: application owner cookie inventory, real login/logout/session renewal, JS-writable/mutable/third-party integration and browser cookie scope/attributes (including default Path, Domain aliases, SameSite defaults, Partitioned and expiry) compatibility; actual browser acceptance, proxy topology, WAF-generated cookies, interim/trailer responses, multiple scopes, full telemetry privacy, configuration review/rollback and resource qualification remain open. DETECT only; no rewrite, block, integrity/MAC/signature, replay or JWT validation; E01.1/E12.1 PARTIAL unwaived. All previous obligations retained.
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E13.1_IMPLEMENTATION_FIRST.md`；`E13.1_IMPLEMENTATION_FIRST_STATUS.json`。

### E13.2 — M4 / PARTIAL

- **original_scope**: opt-in sidecar MAC／應用協作簽章、purpose-separated keys、雙 key 輪替／HA 與撤回
- **original_dependencies**: E13.1、E04.1
- **original_acceptance**: 竄改、刪除簽章、舊值重播、跨 site／path 搬移與 key 失效有測試；使用前先定義 server-issued bootstrap；MAC 不能承諾防 cookie 竊取，防重放須有 session／server state 契約
- **last_source**: E13.2
- **evidence_basis**: Bounded standalone application Ed25519 sidecar validation implemented untested; packaging only
- **remaining**: Actual application issuer and server-side session/replay/revocation contract not configured; bootstrap, issuance/deletion/recovery, browser scope, cookie renewal, HTTP/proxy/HA/alternate route and E11/E12 co-binding, cross-runtime key withdrawal and clock, custody/privacy/load/review qualification remain OPEN. Original acceptance NOT_RUN; same authentic pair may replay within TTL, no theft prevention. E13.1/E04.1 PARTIAL unwaived; all earlier obligations retained.
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E13.2_IMPLEMENTATION_FIRST.md`；`E13.2_IMPLEMENTATION_FIRST_STATUS.json`。

### E14.1 — M5 / PARTIAL

- **original_scope**: 宣告支援的握手與傳輸矩陣，安全的雙向 frame parser／message reassembly
- **original_dependencies**: E00.2、E03.2
- **original_acceptance**: 測 masking、fragment/control frame、UTF-8、close code、慢速碎片、壓縮與資源限制；HTTP/1.1 Upgrade 與 HTTP/2 extended CONNECT 分別列支援／不支援，不能靜默繞過
- **last_source**: E14.1 R33 Implementation First WebSocket Protocol Foundation
- **evidence_basis**: Source-only bounded handshake and duplex protocol framing; eight authored methods NOT_RUN; artifact integrity only
- **remaining**: Actual direct TLS/browser/backend/Coraza/HTTP1.1 upgrade and buffered hijack qualification, slow fragment/lifetime/backpressure and resource proof, compression and subprotocol/HTTP2 extended CONNECT/HTTP3/frontend compatibility, close handshake and runtime drain/HA, alternative routes/privacy, E00.2 and E03.2 remain OPEN. E14.2 payload policy and E14.3 lifecycle/audit not implemented; no full-protection claim. Original acceptance NOT_RUN; all earlier obligations retained.
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E14.1_IMPLEMENTATION_FIRST.md`；`E14.1_IMPLEMENTATION_FIRST_STATUS.json`。

### E14.2 — M5 / PARTIAL

- **original_scope**: 逐 endpoint／direction 的 text／binary／JSON schema、大小／速率與壓縮預算
- **original_dependencies**: E14.1、E02.1
- **original_acceptance**: 實際訊息在轉送前檢查；阻擋的 message 不部分流入後端；跨 frame 攻擊、解壓炸彈、正常大訊息與 backpressure 有測試；Coraza HTTP 檢查不自動等於 WS payload 檢查
- **last_source**: WAF-Enterprise-E14.2-R33-Implementation-First-WebSocket-Message-Inspection-Worktree-NO-GO.zip
- **evidence_basis**: E14.2_IMPLEMENTATION_FIRST.md; E14.2_IMPLEMENTATION_FIRST_STATUS.json; six Go methods authored NOT_RUN; packaging only
- **remaining**: Bounded fixed contract implemented untested; general JSON/schema/content, binary semantics, compression beyond zero, aggregate rate, true backend/browser/backpressure/teardown/privacy/load, E14.1/E02.1 acceptance and all original acceptance NOT_RUN; prior obligations retained.
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E14.2_IMPLEMENTATION_FIRST.md`；`E14.2_IMPLEMENTATION_FIRST_STATUS.json`。

### E14.3 — M5 / PARTIAL

- **original_scope**: LEARN／DETECT／ENFORCE、事件／session 關聯、斷線原因與長連線變更／HA 演練
- **original_dependencies**: E14.2、E06.1、E04.1
- **original_acceptance**: 正常即時應用端到端驗收；政策更新對既有連線明確；未知 subprotocol 不默認已檢查；檢查失效不靜默降成 raw tunnel；close 原因不洩露敏感訊息
- **last_source**: E14.3 R33 Implementation First WebSocket Policy Governance
- **evidence_basis**: Source-only bounded modes, durable admission/end-summary correlation and runtime-local drain; six authored methods NOT_RUN; packaging only
- **remaining**: Actual normal real-time application/browser/backend/Coraza, policy update/rollback/reconnect, drain/copy join/close and privacy, audit capacity/durability/recovery/latency, HA consistency/failover rehearsal, E14.2/E06.1/E04.1 acceptance OPEN. All prior obligations retained; original acceptance NOT_RUN. No other slice started.
- **formal_accepted**: false
- 來源定位：`handover/37-Slice-Status-Ledger.csv`；`handover/ORIGINAL-ENTERPRISE_WAF_ROADMAP.md`；`E14.3_IMPLEMENTATION_FIRST.md`；`E14.3_IMPLEMENTATION_FIRST_STATUS.json`。

<!-- documentation-review: 2026-12-22; classification: roadmap / planning record; current-authority: DOCUMENTATION_INDEX.md -->
