> **Documentation review 2026-12-22:** owner decision record. The decision stands unless a later record replaces it; status lines are dated. Current status: `CONVERGENCE_A_F_EVIDENCE_2026-12-22.md` and `DOCUMENTATION_INDEX.md`. Known stale points: `MARKDOWN_REVIEW_2026-12-22_IMPORTED.md`.

# WAF Enterprise — E05.4 Fleet Management scope decision

- Decision date: 2026-12-10 (Asia/Taipei)
- Authority: explicit user decision in this conversation
- User decision: 「E05.4 保留原始 Fleet Management 範圍，目前只記錄決策，不開始開發。」
- Disposition: SCOPE_RETAINED_BY_USER / PLANNED / NOT_STARTED
- Implementation authorization: false
- Qualification: NOT_RUN; formal_accepted=false

## Original contract (unchanged)

From the verified E00.2 37-Slice Status Ledger, milestone M5:

- Scope: 集中機群 inventory、版本／健康漂移、分批套用、失敗暫停
- Dependencies: E05.2、E05.3、E07.2
- Acceptance: 控制面失效時資料面行為確定；節點身分與權限獨立；套用結果逐節點可追查，不把單節點成功顯示全機群成功

## Boundaries

Retain the original Fleet Management obligation; it is not excluded or waived. Standalone WAF with optional HA remains the product's independently operable deployment model. Retention of the scope does not select a fleet architecture, authorize Central/Probe development, or require a central manager for standalone deployment. Architecture and implementation require separate explicit authorization. Preserve all original obligations and dependencies.

## Current status and roadmap

The sole development baseline remains `WAF-Enterprise-E00.2-R33-Implementation-First-Qualification-Methodology-Worktree-NO-GO.zip`, SHA-256 `bce945493d45b1b52cbaa37699a7c830a98352729c9c1b0bd1ccb6cc6f18d1c7`. All five existing detached payload checksums were verified on intake for this decision. E05.4 remains PLANNED. Overall: 34 PARTIAL, 3 PLANNED (E04.2, E05.4, E07.3), 0 formally accepted. Production NO-GO; no release flags changed. R33 remains the sole numbered ancestor.

This is a detached decision record, not a replacement Roadmap or a new source candidate. No source, original ledger, original Roadmap, or other prior artifact was edited. No development, build, test, benchmark, Git, installation, or deployment was performed. Carry this decision into canonical governance documentation at the next separately authorized source checkpoint.

<!-- documentation-review: 2026-12-22; classification: owner decision record; current-authority: DOCUMENTATION_INDEX.md -->
