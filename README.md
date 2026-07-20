# cloud-security-threat-model-skill

A reusable AI Skill for performing structured, methodology-driven threat modeling on cloud-native applications. The Skill produces a linked chain of security artefacts — from Data Flow Diagram through to control evidence — that is suitable for engineering governance, security review boards, and delivery planning.

This repository is **read-only by design**. The Skill analyzes systems and produces security artefacts. It never executes infrastructure changes, accepts residual risk, classifies AI systems, or signs security approvals. Every decision that requires human authority is escalated to a named owner.

---

## Table of Contents

- [Overview](#overview)
- [Repository Layout](#repository-layout)
- [Artefact Chain](#artefact-chain)
- [Threat Modeling Workflow](#threat-modeling-workflow)
- [Example Inputs](#example-inputs)
- [Example Outputs](#example-outputs)
- [Design Philosophy](#design-philosophy)
- [When to Use](#when-to-use)
- [When Not to Use](#when-not-to-use)
- [Contributing](#contributing)
- [License](#license)

---

## Overview

Threat modeling is a structured process for identifying security risks before they reach production. Done consistently, it reduces the cost of remediation, informs control selection, and creates an auditable record of engineering security decisions.

This Skill automates the analytical and documentation steps of the threat modeling process. Given a system description and a Level-1 Data Flow Diagram, it produces:

- A classified asset inventory
- A STRIDE-per-element threat catalogue
- A scored risk register
- A Defense-in-Depth mitigation strategy for the highest-priority risk
- A control evidence pack

The Skill is designed to be reusable across projects. The reference system used throughout this repository is **cart-api**, a cloud-native checkout service deployed on Kubernetes that integrates with an Enterprise AI Gateway for LLM-powered cart summarisation. All artefacts in `artefacts/900-wide/` are based on that system and serve as a worked example.

---

## Repository Layout

```
cloud-security-threat-model-skill/
│
├── README.md           — This file
├── SKILL.md            — Complete Skill definition (prompt, rules, governance)
├── REFERENCE.md        — Operational reference guide for methodology
├── examples.md         — Three worked examples across different architectures
├── run-log.md          — Execution log template with completed cart-api example
│
└── artefacts/
    └── 900-wide/
        ├── 00-dfd.mmd          — Level-1 Data Flow Diagram (Mermaid)
        ├── 00-assets.md        — Asset inventory (10 assets)
        ├── 01-threats.md       — STRIDE threat catalogue (11 threats)
        ├── 02-risk-register.md — Scored risk register (11 risks, Likelihood × Impact)
        ├── 03-mitigation.md    — Defense-in-Depth mitigation for top Critical risk
        └── 04-evidence.md      — Control implementation evidence pack
```

The `artefacts/900-wide/` directory name follows the convention `artefacts/<project-id>/`. When applying this Skill to a new system, create a new directory under `artefacts/` with the relevant project identifier.

---

## Artefact Chain

Each artefact in the chain is an input to the next. No artefact is produced in isolation.

```
System Description
       |
       v
00-dfd.mmd          — Trust boundaries, data flows, element types
       |
       v
00-assets.md        — Asset inventory, sensitivity classification
       |
       v
01-threats.md       — STRIDE-per-element threat catalogue
       |
       v
02-risk-register.md — Likelihood × Impact scoring, severity matrix
       |
       v
03-mitigation.md    — Defense-in-Depth controls for highest Critical risk
       |
       v
04-evidence.md      — Control implementation and verification evidence
```

**Traceability rule:** Every threat must reference a DFD element. Every risk must reference a threat. Every mitigation must reference a risk. Every evidence entry must reference a control in a mitigation document. A break in the chain is a gap in the security record.

---

## Threat Modeling Workflow

### Step 1 — Describe the system

Provide a concise system description including:

- Service name and purpose
- Architecture components (processes, data stores, external entities)
- Data flows and protocols
- Trust boundaries
- Any AI or LLM integrations
- Approximate traffic volumes

### Step 2 — Generate the DFD

The Skill produces a Level-1 Mermaid Data Flow Diagram with labelled data flows and at least two trust boundary subgraphs. The DFD is security-focused, not an architecture diagram.

### Step 3 — Classify assets

The Skill produces an asset inventory with sensitivity ratings (LOW / MEDIUM / HIGH), business rationale, security considerations, and a suggested owner for each asset.

### Step 4 — Apply STRIDE per element

The Skill applies STRIDE to each DFD element according to the element-type constraints:

| Element Type | Permitted STRIDE Categories |
|---|---|
| External Entity | Spoofing, Repudiation |
| Process | Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege |
| Data Flow | Tampering, Information Disclosure, Denial of Service |
| Data Store | Tampering, Information Disclosure, Denial of Service |

Minimum output: 8 threats. Each threat includes: ID, affected element, element type, STRIDE category, concrete description, attack vector, potential impact, affected assets, suggested mitigation, and notes.

### Step 5 — Score risks

Each threat is converted to a risk entry scored on Likelihood (Low / Medium / High) and Impact (Low / Medium / High). Severity is derived from the matrix defined in REFERENCE.md. The register must exhibit score diversity — not all entries may be Medium.

### Step 6 — Design mitigations

For the highest-priority Critical risk, the Skill produces a Defense-in-Depth mitigation strategy with three independent control classes (Preventive, Detective, Responsive). Each control includes: description, threat property addressed, STRIDE alignment, implementation owner, target date, and expected residual risk reduction.

### Step 7 — Document evidence

The Skill produces an evidence pack documenting an implemented control: files added, how the control works, a reproducible bypass test, monitoring design intent, audit trail, and residual risk statement.

---

## Example Inputs

The following input format is sufficient to initiate the full artefact chain:

```
Service: cart-api
Description: Cloud-native checkout service deployed on Kubernetes.
Receives HTTPS requests through a Cloud Load Balancer.
Stores cart data in PostgreSQL. Uses Redis as session cache.
Calls an Enterprise AI Gateway to invoke an LLM for the
"Summarise my cart" feature. Approximately 3 million AI
requests per month. Observability platform collects logs,
metrics, and traces.

Components:
- External User (browser / mobile client)
- Cloud Load Balancer (TLS termination, WAF)
- Kubernetes Cluster
  - cart-api container (checkout process)
  - Observability sidecar
- Redis (session cache, TCP 6379)
- PostgreSQL (cart persistence, TLS SQL)
- Enterprise AI Gateway (auth, rate-limit, audit)
- Large Language Model (inference endpoint)
```

---

## Example Outputs

The following is a summary of the outputs produced for the cart-api reference system.

**00-dfd.mmd** — Level-1 DFD with three trust boundaries (Internet, Cloud Platform, External AI Service), 13 labelled data flows, and colour-coded node classes.

**00-assets.md** — 10 assets including Shopping Cart Contents (HIGH), Customer Payment Tokens (HIGH), AI Prompts (HIGH), Audit Logs (MEDIUM), and Observability Telemetry (LOW).

**01-threats.md** — 11 threats across 4 element types:

| STRIDE Category | Count |
|---|---|
| Spoofing | 1 |
| Tampering | 4 |
| Repudiation | 1 |
| Information Disclosure | 3 |
| Denial of Service | 1 |
| Elevation of Privilege | 1 |

**02-risk-register.md** — 11 scored risks:

| Severity | Count |
|---|---|
| Critical | 3 |
| High | 3 |
| Medium | 4 |
| Low | 1 |

Top Critical risk: RSK-009 — Unauthenticated Redis Access (Likelihood: High, Impact: High).

**03-mitigation.md** — Defense-in-Depth strategy for RSK-009 with three controls: Redis authentication + NetworkPolicy (Preventive), Redis command audit logging and alerting (Detective), automated session invalidation pipeline (Responsive). Includes formal Residual Risk Acceptance Contract.

**04-evidence.md** — Evidence pack for Gitleaks secret detection control. Documents `.gitleaks.toml`, `.github/workflows/security.yml`, and `test-secret.txt` demonstration artefact. Includes reproducible bypass test commands, monitoring design intent, and residual risk statement.

---

## Design Philosophy

### Read-Only

The Skill produces security artefacts. It does not execute commands against infrastructure, modify Kubernetes manifests, apply Terraform, rotate credentials, or make changes to running systems. Analysis and documentation are within scope. Execution is not.

### Escalate, Never Decide

Any decision that requires human authority — risk acceptance, residual risk sign-off, security approval, AI system classification, regulatory determination — is escalated to a named owner. The Skill identifies who must decide and what information they need. It does not decide on their behalf.

### Human Approval Model

The artefact chain is designed to support, not replace, human security review. The following decisions are always human-owned:

| Decision | Human Role |
|---|---|
| Risk acceptance | Named Risk Owner (Engineering Manager or equivalent) |
| Residual risk sign-off | Security Review Board Chair or equivalent |
| Production promotion gate | Delivery Lead + Security Lead |
| Regulatory determination | Legal / Compliance |
| AI system classification (EU AI Act) | Designated AI Officer |
| Security approval for release | Named Security Lead |

### Structured Outputs

Every artefact follows a fixed schema. Field names, section headings, and traceability identifiers (THR-xxx, RSK-xxx, AST-xxx) are consistent across the chain. This enables downstream tooling, audit queries, and risk register maintenance without manual reformatting.

### Escalation Model

If the Skill encounters a condition it cannot resolve — ambiguous architecture, missing trust boundary information, conflicting asset sensitivity, or a threat that cannot be mapped to a DFD element — it stops and asks rather than proceeding with assumptions. Assumptions that are made are explicitly labelled.

If a threat model produces a Critical risk with no identified owner, the Skill flags this as an escalation item and does not proceed to mitigation design until an owner is confirmed.

---

## When to Use

- New cloud-native service being designed or reviewed before production promotion
- Addition of an AI or LLM integration to an existing service
- Pre-production security review gate requiring a threat model artefact
- Post-incident review requiring a structured re-assessment of the attack surface
- Compliance requirement for documented threat modeling (SOC 2, ISO 27001, PCI-DSS)
- Security engineering onboarding — the artefact chain serves as a worked reference

---

## When Not to Use

- As a substitute for penetration testing or red team engagement
- To accept, sign off, or formally close risks — human approval is required
- For real-time incident response — this is an analytical and documentation tool
- Against live production systems without a scoped engagement — the DFD and asset analysis are based on architecture documentation, not live system scanning
- As the sole security activity for a high-risk or regulated system — threat modeling is one layer in a broader security programme

---

## Contributing

Contributions are welcome. Before submitting a pull request, review the following:

1. All new artefact content must follow the existing schema (field names, traceability IDs, section order).
2. New examples in `examples.md` must follow the three-part structure: Input, Expected Outputs, Threats Identified, Typical Recommendations.
3. Changes to `SKILL.md` decision rules or governance sections require review from a maintainer with a security architecture background.
4. No real credentials, infrastructure endpoints, or personally identifiable information may be committed. The Gitleaks workflow in `.github/workflows/security.yml` will block such commits.
5. The `test-secret.txt` demonstration artefact must not be removed — it is required for CI control verification.

To propose a change, open an issue describing the motivation before submitting a pull request.

---

## License

This project is released under the [MIT License](LICENSE).

The security artefacts in `artefacts/900-wide/` are based on a fictional reference system and are provided as worked examples only. They do not represent the security posture of any real system or organisation. They must not be used as-is in a production security programme without review and adaptation for the target system.
