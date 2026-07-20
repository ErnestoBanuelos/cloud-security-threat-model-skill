# Run Log — cloud-security-threat-model-skill

This file records the execution history of the Skill against specific systems. Each entry follows the standard template defined in `SKILL.md`. Entries are append-only — do not edit or delete prior runs.

---

## Run Log Template

Copy this block for each new execution. Replace all `[...]` placeholders before committing.

```markdown
## Run — [YYYY-MM-DD]

**Skill Version:** [git ref or version tag]
**Repository:** [project name / artefact directory, e.g., artefacts/900-wide/]
**Operator:** [role only — e.g., Platform Security Lead]
**Runtime:** [duration in minutes]

### Routing
- [ ] Happy Path (system description complete, no ambiguity)
- [ ] Hard Input (ambiguous architecture, missing boundaries)
- [ ] Escalation Required (missing owner, conflicting inputs)

### Inputs Received
- System description: [present / absent / partial]
- DFD: [generated / provided / missing]
- Asset inventory: [generated / provided / missing]
- Named owners: [present / absent]
- Regulatory context: [present / absent]
- Prior threat model: [present / absent]

### Happy Path Checklist
- [ ] DFD generated and renders in Mermaid Live
- [ ] Assets classified (count: N)
- [ ] Threats catalogued (count: N)
- [ ] Risks scored (Critical: N, High: N, Medium: N, Low: N)
- [ ] Blast Radius Analysis produced for top Critical risk
- [ ] Mitigation designed for top Critical risk
- [ ] Residual Risk Acceptance Contract drafted (unsigned)
- [ ] Evidence pack produced

### Hard Input Log
[Document any ambiguities encountered and how they were resolved or escalated.]

### Escalations
[List any stop-and-ask conditions triggered, the reason, and the resolution or pending action.]

### Files Generated
| File | Status | Notes |
|------|--------|-------|
| 00-dfd.mmd | [generated / updated / skipped] | |
| 00-assets.md | [generated / updated / skipped] | |
| 01-threats.md | [generated / updated / skipped] | |
| 02-risk-register.md | [generated / updated / skipped] | |
| 03-mitigation.md | [generated / updated / skipped] | |
| 04-evidence.md | [generated / updated / skipped] | |

### Validation Results
| Rule Set | Result | Failures |
|----------|--------|---------|
| DFD rules (DFD-01 to DFD-05) | [pass / fail] | [list rule IDs] |
| Asset rules (AST-01 to AST-05) | [pass / fail] | [list rule IDs] |
| Threat rules (THR-01 to THR-08) | [pass / fail] | [list rule IDs] |
| Risk rules (RSK-01 to RSK-07) | [pass / fail] | [list rule IDs] |
| Mitigation rules (MIT-01 to MIT-07) | [pass / fail] | [list rule IDs] |
| Evidence rules (EVD-01 to EVD-05) | [pass / fail] | [list rule IDs] |

### Changes from Previous Run
[Describe any delta from a prior artefact version. If this is the first run, write "Initial run."]

### Re-run Required
- [ ] Yes — reason: [describe]
- [ ] No

### Notes
[Any additional observations, deferred items, or follow-up actions required.]
```

---

## Run — 2026-07-20

**Skill Version:** Initial — no prior version  
**Repository:** cloud-security-threat-model-skill / artefacts/900-wide/  
**Operator:** Platform Security Lead  
**Runtime:** Approximately 90 minutes (across multiple artefact generation steps)

---

### Routing

- [x] Happy Path (system description complete, no ambiguity)
- [ ] Hard Input
- [ ] Escalation Required

System description was provided in full. Architecture components, trust boundaries, and traffic volumes were all present. Named owner roles were available for assignment. Regulatory context was referenced (multi-jurisdiction, 22-country deployment) but specific regulations were deferred to Legal for confirmation — recorded as assumptions in each artefact.

---

### Inputs Received

- System description: present
- DFD: generated
- Asset inventory: generated
- Named owners: present (fictional engineering roles assigned)
- Regulatory context: partial — multi-jurisdiction noted, specific regulations deferred to Legal
- Prior threat model: absent (initial run)

---

### Happy Path Checklist

- [x] DFD generated and renders in Mermaid Live
- [x] Assets classified (count: 10)
- [x] Threats catalogued (count: 11)
- [x] Risks scored (Critical: 3, High: 3, Medium: 4, Low: 1)
- [x] Blast Radius Analysis produced for RSK-009
- [x] Mitigation designed for RSK-009
- [x] Residual Risk Acceptance Contract drafted (unsigned — pending Morgan Patel, Security Review Board Chair)
- [x] Evidence pack produced (Gitleaks secret detection control)

---

### Hard Input Log

**Ambiguity 1 — Regulatory retention period for audit logs**  
The system description did not specify a regulatory retention period for audit logs. Rather than defaulting to a specific value, this was recorded as Assumption A-3 in `00-assets.md`: "Regulatory retention requirements for audit logs are ≥ 12 months; final period to be confirmed by Legal." The 12-month figure is used as a working assumption in `04-evidence.md`.

**Ambiguity 2 — mTLS enforcement status**  
The system description noted that mTLS is "available" within the Kubernetes cluster but did not confirm it is enforced. This was recorded as Assumption A-5 in `00-assets.md` and referenced in the THR-001 notes: the effectiveness of token-binding as a replay mitigation depends on mTLS enforcement, which requires confirmation from the platform team.

**Ambiguity 3 — Redis MONITOR mode performance impact**  
During mitigation design for RSK-009, Redis `MONITOR` mode was identified as the simplest approach to command audit logging but carries a known performance impact at high command rates. The artefact explicitly notes that a sampling-based or purpose-built audit proxy approach is preferred, and treats continuous MONITOR as an interim measure only. This was documented in `03-mitigation.md` Control 2.

**Ambiguity 4 — Concurrent session volume**  
The blast radius analysis required an estimate of concurrent sessions. Specific capacity planning data was not available in the system description. The analysis noted the 22-country checkout platform context and described the exposure as covering the "entire concurrent active population," with a recommendation to validate against actual capacity planning data. This was recorded as Assumption A-4 in `02-risk-register.md`.

---

### Escalations

**Escalation 1 — Residual Risk Acceptance Contract unsigned**  
The Residual Risk Acceptance Contract in `03-mitigation.md` was drafted but not signed. The named approver is Morgan Patel — Security Review Board Chair. The contract must be reviewed and signed by Morgan Patel before RSK-009 can be recorded as accepted at residual level. This is a pending human action and is not resolvable by the Skill.

**Escalation 2 — Regulatory determination pending**  
The blast radius analysis for RSK-009 notes that breach notification obligations exist in multiple jurisdictions across the 22-country deployment. The specific notification timelines and reporting requirements by jurisdiction are a Legal determination. This was escalated as a pending action requiring Legal review before production launch.

**No escalations were triggered due to missing risk owners.** All Critical and High risks were assigned to named engineering roles in the risk register. The Residual Risk Acceptance Contract named Sam Okafor (Engineering Manager, Backend Platform) as Risk Owner.

---

### Files Generated

| File | Status | Notes |
|------|--------|-------|
| 00-dfd.mmd | Generated | 3 trust boundaries, 13 labelled flows, Mermaid `flowchart TD` |
| 00-assets.md | Generated | 10 assets; 5 HIGH, 3 MEDIUM, 1 LOW sensitivity |
| 01-threats.md | Generated | 11 threats; 4 element types covered; STRIDE per element applied |
| 02-risk-register.md | Generated | 11 risks; Critical: 3, High: 3, Medium: 4, Low: 1; Blast Radius Analysis for RSK-009 |
| 03-mitigation.md | Generated | Defense-in-Depth for RSK-009; Residual Risk Acceptance Contract drafted |
| 04-evidence.md | Generated | Gitleaks control evidence; `.gitleaks.toml`, `security.yml`, `test-secret.txt` |

Additional files created as part of the evidence control implementation:

| File | Status | Notes |
|------|--------|-------|
| .gitleaks.toml | Generated | Extends upstream default ruleset; allowlists test-secret.txt |
| .github/workflows/security.yml | Generated | Triggers on push and PR; uses gitleaks/gitleaks-action@v2 |
| test-secret.txt | Generated | Demonstration artefact with fake AWS keys; allowlisted in .gitleaks.toml |

---

### Validation Results

| Rule Set | Result | Failures |
|----------|--------|---------|
| DFD rules (DFD-01 to DFD-05) | Pass | None |
| Asset rules (AST-01 to AST-05) | Pass | None |
| Threat rules (THR-01 to THR-08) | Pass | None |
| Risk rules (RSK-01 to RSK-07) | Pass | None |
| Mitigation rules (MIT-01 to MIT-07) | Pass | None |
| Evidence rules (EVD-01 to EVD-05) | Pass | None |

**DFD-01:** 3 trust boundaries present (TB1 Internet, TB2 Cloud Platform, TB3 External AI Service). Exceeds minimum of 2.  
**THR-01:** 11 threats. Exceeds minimum of 8.  
**THR-08:** Prompt injection threat present (THR-003) — required because the system includes an LLM integration.  
**RSK-04:** Diversity confirmed — High likelihood: 4 entries; Low likelihood: 3 entries; High impact: 8 entries; Low impact: 2 entries.  
**MIT-05:** Residual Risk Acceptance Contract includes all 5 required fields.  
**EVD-03:** All unimplemented monitoring capabilities labelled "Design Intent."

---

### Changes from Previous Run

Initial run. No prior artefact version exists for this system.

---

### Re-run Required

- [ ] Yes
- [x] No

All artefacts are complete and pass validation. The following items require human action before the artefact chain is considered closed:

1. Residual Risk Acceptance Contract must be reviewed and signed by Morgan Patel (Security Review Board Chair). Target: before production promotion of cart-api.
2. Legal must confirm applicable regulatory retention periods and jurisdiction-specific breach notification timelines.
3. Platform team must confirm mTLS enforcement status on the Load Balancer → cart-api segment (Assumption A-5).
4. Redis authentication and NetworkPolicy (03-mitigation.md Control 1, Steps 1–4, owner: Jordan Kim) must be implemented and verified before production promotion.

---

### Notes

**AI integration observation:** The cart-api system's LLM integration (`Summarise my cart` feature) accounts for 3 of the 11 threats (THR-003, THR-005, THR-008) and contributes to 3 of the 6 High+ risks. This is disproportionate relative to the feature's user-facing footprint. A dedicated AI security design review is recommended before the feature scales to its full 3 million monthly request volume. See Observation O-2 in `02-risk-register.md`.

**Kubernetes NetworkPolicy baseline:** NetworkPolicy enforcement is a shared mitigation across 4 of the 11 risks (RSK-004, RSK-006, RSK-009, RSK-010). A well-designed NetworkPolicy baseline should be treated as a foundational platform control rather than a per-risk remediation. See Observation O-3 in `02-risk-register.md`.

**Log integrity dependency:** RSK-011 (log manipulation) is rated Low severity in isolation but is a dependency for the detective controls that underpin the response to every other risk. The append-only log store implementation should be included in the platform hardening backlog regardless of RSK-011's individual severity. See Observation O-4 in `02-risk-register.md`.
