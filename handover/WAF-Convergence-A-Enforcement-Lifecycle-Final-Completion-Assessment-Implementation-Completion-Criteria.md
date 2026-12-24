> **Documentation review 2026-12-22:** planning record. Its status lines are dated; the slice definitions and criteria remain the reference. Current status: `CONVERGENCE_A_F_EVIDENCE_2026-12-22.md` and `DOCUMENTATION_INDEX.md`. Known stale points: `MARKDOWN_REVIEW_2026-12-22_IMPORTED.md`.

# WAF — Convergence A Implementation Completion Criteria（唯讀建議）

日期：2026-12-10 14:44:34 UTC+8。唯讀判定，**提案／未授權進一步實作**。不是新增 Slice、子階段、正式 Gate 或新版本。

唯一基線：`WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Enforcement-Lifecycle-Worktree-NO-GO.zip`，SHA-256 `a82dd36d847b0122afe68337def3d654cbf7a3886dee183ac30770157175adba`，5,347,970 bytes；774 regular file entries；現行 Manifest 773/773（SHA-256 `e1f8a9de7d717b9bd8d2bff776db463689b13855fa4d66d152104ba42faec646`）；CRC、安全相對路徑、唯一名稱、regular file、5/5 detached、內外 Ledger byte identity、37/37 原始 scope/dependencies/acceptance 一致。歷史 `release-evidence/SOURCE_MANIFEST.sha256` 的 61 缺失與 115 差異為繼承報告，未重跑，不是現行 Manifest。既有 Artifact Gate 的 deterministic repack／clean extract parity 是繼承證據，本次未重做。

方法：直接從 ZIP 讀取原始 Roadmap、原始 API Roadmap、E05.3 R5、E05.2 R1、E06.1 R1、原始六工作包文件、最新 Ledger 及選定程式接合點；不執行程式、不修改 ZIP/來源、不做全面 code review/Build/測試/掃描/Git/CI/部署。未檢視所有函式或每個歷史證據，不宣稱全路由安全、無缺陷或驗收。

正式狀態：36 PARTIAL / 1 PLANNED (E04.2) / 0 accepted；A PARTIAL／IMPLEMENTED_UNTESTED，B–F NOT_STARTED；87 歷史 gates 保留；R33 sole numbered ancestor；scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false；Production NO-GO；配對 installer NOT_BUILT。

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

<!-- documentation-review: 2026-12-22; classification: roadmap / planning record; current-authority: DOCUMENTATION_INDEX.md -->
