# Reference Guide — cloud-security-threat-model-skill

**Classification:** Reference Material  
**Status:** Stable  
**Last Reviewed:** 2026-07-20

This document is reference material only. It defines the methodology, conventions, and scoring models used by the Skill. It does not contain system-specific analysis. Refer to the artefacts in `artefacts/<project-id>/` for system-specific outputs.

---

## Contents

1. [Threat Modeling Overview](#1-threat-modeling-overview)
2. [Data Flow Diagram Conventions](#2-data-flow-diagram-conventions)
3. [Trust Boundaries](#3-trust-boundaries)
4. [STRIDE per Element](#4-stride-per-element)
5. [Likelihood and Impact Scale](#5-likelihood-and-impact-scale)
6. [Risk Severity Matrix](#6-risk-severity-matrix)
7. [OWASP LLM Top 10 Summary](#7-owasp-llm-top-10-summary)
8. [Residual Risk](#8-residual-risk)
9. [Defense in Depth](#9-defense-in-depth)
10. [Control Classes](#10-control-classes)
11. [Human-Owned Decisions](#11-human-owned-decisions)
12. [AI Governance](#12-ai-governance)
13. [Security Review Checklist](#13-security-review-checklist)

---

## 1. Threat Modeling Overview

Threat modeling is a structured process for reasoning about how a system can be attacked, what the consequences would be, and what controls reduce the risk to an acceptable level. It is performed during design and before production promotion, and it is updated when the architecture changes materially.

### Why Threat Modeling

- Identifies security issues when they are cheapest to fix — at design time, not after deployment.
- Produces a documented audit trail of security engineering decisions.
- Forces explicit prioritisation: not all risks are equal; some require blocking remediation.
- Creates shared understanding between engineering, security, and delivery teams.

### The Four Core Questions

Every threat modeling exercise answers four questions:

1. **What are we building?** — Captured in the Data Flow Diagram and asset inventory.
2. **What can go wrong?** — Captured in the STRIDE threat catalogue.
3. **What are we going to do about it?** — Captured in the risk register and mitigation strategy.
4. **Did we do a good enough job?** — Captured in the evidence pack and review checklist.

### Scope

A threat model covers the system as described — its components, data flows, trust boundaries, and integrations. It does not cover infrastructure outside the system boundary, physical security, or insider threats unless these are explicitly included in the system description.

---

## 2. Data Flow Diagram Conventions

The DFD used by this Skill is a **Level-1 security-focused Data Flow Diagram**, not an architecture diagram. Its purpose is to show where data flows between components and where trust boundaries exist — the information needed to identify threats.

### Element Types

| Symbol | Element Type | Examples |
|--------|-------------|---------|
| `([...])` | External Entity | External User, Third-party API |
| `[...]` | Process | cart-api, API Gateway, Auth Service |
| `[(...)]` | Data Store | PostgreSQL, Redis, S3 bucket |
| `-->` | Data Flow | HTTPS request, SQL query, cache lookup |
| `subgraph` | Trust Boundary | Internet, Cloud Platform, External AI Service |

### Labelling Rules

- Every data flow must be labelled with the protocol and a description of the data being transferred.
- Labels must be concise: `HTTPS request (TLS 1.2+)`, `Write cart (TLS-encrypted SQL)`, `AI prompt (HTTPS + API key)`.
- Direction is implicit in the arrow direction; bidirectional flows must be drawn as two separate labelled arrows.

### Mermaid Syntax

DFDs are written in Mermaid `flowchart TD` syntax. The following conventions apply:

- `classDef` blocks define visual categories (external, process, datastore, ai, observe).
- Trust boundaries are `subgraph` blocks with descriptive names.
- Supporting components (Observability) use dashed arrows (`-.->`) to distinguish telemetry flows from functional data flows.
- The `%%{init: ...}%%` block sets the theme and layout parameters.

### What a DFD Is Not

- It is not a deployment diagram.
- It is not a sequence diagram.
- It does not show infrastructure topology (VPCs, subnets, availability zones).
- It does not show internal implementation details of a component.

---

## 3. Trust Boundaries

A trust boundary is a line in the architecture at which the security context changes. Data crossing a trust boundary must be validated, authenticated, or authorised.

### Common Trust Boundary Patterns

| Boundary Type | Example | Security Concern |
|--------------|---------|-----------------|
| Internet / Cloud Platform | Public internet → Load Balancer | Untrusted input, volumetric attack |
| Cloud Platform / External Service | Kubernetes → AI Gateway | Third-party data sharing, credential exposure |
| Namespace / Namespace | cart-api namespace → Redis | Lateral movement, intra-cluster access |
| Authenticated / Unauthenticated | Anonymous → Authenticated API | Token validation, session management |
| Platform / Managed Service | Application pod → Database | Connection string exposure, RLS |

### Minimum Requirement

Every DFD must contain at least two trust boundaries. A DFD with only one trust boundary (or none) cannot support meaningful STRIDE analysis of data flows.

### Crossing a Trust Boundary

Every data flow that crosses a trust boundary is a potential threat surface. When applying STRIDE, pay particular attention to:

- What validates the data at the receiving side of the boundary
- What authentication mechanism is used by the sender
- Whether the connection is encrypted in transit
- Whether the receiving component can distinguish a legitimate sender from a spoofed one

---

## 4. STRIDE per Element

STRIDE is a threat classification framework developed by Microsoft. It categorises threats into six types:

| Letter | Category | Description |
|--------|----------|-------------|
| S | Spoofing | Pretending to be someone or something else |
| T | Tampering | Modifying data without authorisation |
| R | Repudiation | Denying an action without the ability to disprove it |
| I | Information Disclosure | Exposing data to unauthorised parties |
| D | Denial of Service | Making a service unavailable |
| E | Elevation of Privilege | Gaining access beyond what is authorised |

### STRIDE per Element (not per Diagram)

STRIDE must be applied per element — each component in the DFD is analyzed for the threats that apply to its element type. Applying STRIDE to the diagram as a whole produces overlapping, unfocused results.

### Element-Type Constraint Table

| Element Type | S | T | R | I | D | E |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| External Entity | Yes | — | Yes | — | — | — |
| Process | Yes | Yes | Yes | Yes | Yes | Yes |
| Data Flow | — | Yes | — | Yes | Yes | — |
| Data Store | — | Yes | — | Yes | Yes | — |

**Rationale for constraints:**

- External Entities cannot be tampered with — they are outside the system boundary. They can spoof identities and deny actions.
- Data Flows carry data between components. They cannot be spoofed (the flow itself is not an identity) or grant elevated privilege directly. They can be tampered with in transit, expose data if unencrypted, and be flooded to cause denial of service.
- Data Stores hold data. They cannot impersonate other components or grant privilege escalation directly. They can be modified (tampering), read by unauthorised parties (information disclosure), or made unavailable (denial of service).

### Writing Concrete Threats

A threat description must answer five questions:
1. **Who** is the attacker? (e.g., authenticated user, compromised pod, network-positioned attacker)
2. **Does what?** (e.g., replays a stolen token, sends crafted input, connects without credentials)
3. **Against which component?** (e.g., cart-api, Redis, the HTTPS flow)
4. **Using which vector?** (e.g., HTTP POST to the checkout endpoint, direct TCP to port 6379)
5. **What happens as a result?** (e.g., gains access to all active sessions, manipulates cart pricing)

A one-sentence description that does not answer all five questions is not concrete enough.

---

## 5. Likelihood and Impact Scale

### Likelihood

| Rating | Definition |
|--------|-----------|
| **High** | The attack is technically straightforward, requires no specialised access or tools, and targets a condition — misconfiguration, default setting, or common technique — that is likely to exist without explicit countermeasures. The attack surface is reachable without prior privilege. |
| **Medium** | The attack requires a precondition such as internal network access, a valid credential, or a non-trivial technical capability. The precondition is neither trivially obtained nor prohibitively difficult. |
| **Low** | The attack requires multiple chained preconditions, significant technical sophistication, or depends on a misconfiguration that modern cloud defaults, managed services, or baseline hardening would prevent. |

### Impact

| Rating | Definition |
|--------|-----------|
| **High** | Direct and material consequences: bulk customer data exposure, regulatory breach, financial fraud at scale, or loss of service integrity in a way that cannot be immediately detected and corrected. |
| **Medium** | Significant operational or financial consequences, bounded in scope: feature outage, individual transaction disputes, internal credential exposure without immediate customer data loss. |
| **Low** | Indirect consequences or consequences that require further exploitation to materialise: degraded investigative capability, reputational risk, compliance findings without primary data loss. |

### Scoring Principles

- Likelihood and Impact are assessed independently.
- Likelihood is assessed for the threat as described — not for a hardened or unhardened version of the system. Document which controls are assumed to be present when assigning likelihood.
- Impact is assessed for the worst credible outcome of successful exploitation.
- Both axes must have specific, single-sentence rationale statements. Generic rationale (e.g., "this is a common attack") does not meet the standard.

---

## 6. Risk Severity Matrix

Severity is derived from the combination of Likelihood and Impact using the following matrix.

| | Impact: Low | Impact: Medium | Impact: High |
|---|---|---|---|
| **Likelihood: High** | Low | High | **Critical** |
| **Likelihood: Medium** | Low | Medium | High |
| **Likelihood: Low** | Low | Medium | Medium |

### Severity Definitions

| Severity | Action |
|----------|--------|
| **Critical** | Remediate before production promotion. Block release if not addressed. Requires named owner and Residual Risk Acceptance Contract. |
| **High** | Remediate within the current delivery sprint or immediately following release. Include in sprint planning. |
| **Medium** | Schedule remediation within 30 days. Include in the next architectural review cycle. |
| **Low** | Accept with documented rationale, or schedule for the next available hardening sprint. |

### Score Diversity Requirement

A risk register in which all or most entries are rated Medium is not useful for prioritisation. The register must exhibit diversity across both axes. At a minimum:

- At least 2 risks rated Low likelihood
- At least 2 risks rated High likelihood
- At least 2 risks rated Low impact
- At least 2 risks rated High impact

If the risk register for a system cannot achieve this diversity, the system description or threat analysis is likely incomplete.

---

## 7. OWASP LLM Top 10 Summary

When the system under analysis includes an LLM or AI Gateway integration, the following OWASP LLM Top 10 categories (2025 edition) must be considered during threat cataloguing.

| ID | Category | Relevance to Cloud-Native Checkout |
|----|----------|-----------------------------------|
| LLM01 | Prompt Injection | User-supplied text (e.g., product notes, delivery instructions) included in LLM prompts can override system instructions or exfiltrate data |
| LLM02 | Sensitive Information Disclosure | LLM responses may include system prompt content, internal configurations, or data from prior conversations |
| LLM03 | Supply Chain | The LLM model, inference library, or AI Gateway itself may be compromised or substituted |
| LLM04 | Data and Model Poisoning | Training or fine-tuning data may be manipulated to change model behaviour at inference time |
| LLM05 | Improper Output Handling | LLM-generated text rendered without validation may contain HTML, script injection, or misleading content |
| LLM06 | Excessive Agency | An LLM given tools (e.g., cart modification APIs) may be induced to take unintended actions |
| LLM07 | System Prompt Leakage | The system prompt — containing service logic and instructions — may be disclosed via adversarial inputs |
| LLM08 | Vector and Embedding Weaknesses | If the system uses RAG or vector search, adversarial documents in the corpus may influence retrieval |
| LLM09 | Misinformation | The LLM may produce plausible but incorrect information (e.g., false pricing, incorrect product descriptions) |
| LLM10 | Unbounded Consumption | Without rate limiting, an attacker can exhaust the inference quota or incur unbounded cost |

### Application to STRIDE

| OWASP LLM Category | STRIDE Mapping | Element Type |
|---|---|---|
| LLM01 Prompt Injection | Tampering | Process (the service that constructs the prompt) |
| LLM02 Sensitive Info Disclosure | Information Disclosure | Process / Data Flow |
| LLM05 Improper Output Handling | Tampering | Process (the service that renders the output) |
| LLM07 System Prompt Leakage | Information Disclosure | Process |
| LLM10 Unbounded Consumption | Denial of Service | Process |

---

## 8. Residual Risk

Residual risk is the risk that remains after all planned controls have been implemented and verified. It is not zero. Every security programme must explicitly accept or reject residual risk; silent acceptance is not acceptable.

### Residual Risk Components

| Component | Definition |
|-----------|-----------|
| Cause | The structural condition that enables the residual threat (e.g., application holds credentials in memory) |
| Threat Event | What an attacker does, given that the preventive controls have been applied |
| Business Consequence | What harm results if the residual threat is exploited |

### Residual Risk Acceptance Contract

A formal contract that records:
- The residual risk statement (cause, threat event, consequence)
- A named Risk Owner who accepts responsibility
- An expiry date (maximum one year from signing)
- Re-evaluation triggers (architecture changes, new exposure, security incidents, vendor changes)
- A named Approver with sufficient authority (Security Review Board Chair or equivalent)

The contract is a living document. It must be renewed at expiry or sooner if a re-evaluation trigger fires.

### What Residual Risk Is Not

- It is not a statement that the system is secure.
- It is not permission to stop improving controls.
- It is not indefinite. The expiry date and re-evaluation triggers create a mandatory review cadence.

---

## 9. Defense in Depth

Defense in Depth is the principle that multiple independent security controls should be applied to protect a critical asset or mitigate a critical threat. The failure of any single control should not result in a total security failure.

### Three-Layer Model

For every Critical risk, the Skill designs a mitigation using three independent control classes:

| Layer | Class | Purpose |
|-------|-------|---------|
| 1 | Preventive | Remove or block the attack precondition. The attacker cannot perform the attack at all. |
| 2 | Detective | Identify when the attack is occurring or has occurred. Bound the exploitation window. |
| 3 | Responsive | Limit the impact of a successful attack. Contain damage, preserve evidence, restore integrity. |

### Independence Requirement

The three controls must be independent. A control is not independent if:
- Its failure is caused by the same condition that defeats another control
- It relies on the same authentication credential as another control
- It operates in the same enforcement layer (e.g., two controls that both rely on NetworkPolicy enforcement are not fully independent)

### Why Defense in Depth Matters

A control that works in isolation is vulnerable to:
- Misconfiguration (e.g., NetworkPolicy silently not enforced due to plugin version)
- Credential compromise (e.g., Redis password obtained via a separate vector)
- Regression (e.g., a deployment removes a security setting without review)

Defense in Depth ensures that the removal or failure of any one control does not expose the system to undetected exploitation.

---

## 10. Control Classes

### Preventive Controls

A preventive control removes or blocks the conditions that enable an attack. When it works correctly, the attack cannot be executed.

**Examples:**
- Authentication (Redis `requirepass`, JWT validation, mTLS)
- Access control (Kubernetes NetworkPolicy, PostgreSQL Row-Level Security, Redis ACL)
- Input validation (parameterised queries, prompt input isolation, TLS certificate verification enforcement)
- Secret management (secrets manager injection, secret scanning in CI)

**Limitation:** Preventive controls are defeated by misconfiguration, credential compromise, or implementation bugs. They cannot detect attacks that bypass them.

### Detective Controls

A detective control identifies that an attack is occurring or has occurred. It does not block the attack but bounds the window during which it goes unnoticed.

**Examples:**
- Audit logging (append-only structured logs, Redis command audit)
- Anomaly alerting (unusual write rates, keyspace enumeration, off-hours access)
- Monitoring dashboards (request rate anomalies, authentication failure spikes)
- Integrity verification (log hash validation, configuration drift detection)

**Limitation:** Detective controls require a signal to fire. A sophisticated attacker who understands the detection rules may be able to operate below alert thresholds. Detective controls depend on the integrity of the logging infrastructure.

### Responsive Controls

A responsive control limits the impact of a successful attack. It executes after detection and is designed to contain damage, preserve forensic evidence, and restore integrity.

**Examples:**
- Automated session invalidation (flush Redis session namespace on anomaly alert)
- Token revocation (force re-authentication on credential compromise signal)
- Network isolation (apply emergency NetworkPolicy to reduce ingress to zero)
- Forensic snapshot (export data store state before remediation, to an immutable store)
- Incident escalation (automated paging, ticket creation with risk register reference)

**Limitation:** Responsive controls introduce a detection-to-response latency. Customers or systems may be affected during the window between exploitation and response execution. False-positive rate management is necessary to avoid unnecessary service degradation.

---

## 11. Human-Owned Decisions

The following decisions are always owned by a named human. The Skill identifies who must decide and what information they need. It does not decide on their behalf.

| Decision | Minimum Authority | Inputs Required |
|----------|------------------|-----------------|
| Risk acceptance | Named Risk Owner (Engineering Manager or equivalent) | Risk ID, severity, threat summary, blast radius |
| Residual risk sign-off | Security Review Board Chair or equivalent | Residual risk statement, control implementation status, expiry date |
| Production promotion gate | Delivery Lead + Security Lead | All artefacts complete, no unowned Critical risks |
| Regulatory determination | Legal / Compliance | System description, data categories, applicable jurisdiction |
| EU AI Act classification | Designated AI Officer | System description, use case, autonomy level, affected population |
| Penetration test scope and sign-off | Security Lead | Threat model, risk register, scope boundaries |
| Control decommission | Security Lead + Risk Owner | Control description, residual exposure without the control |
| Allowlist addition (secret scanning) | Security Lead | Pattern to be suppressed, justification, duration |

---

## 12. AI Governance

When a system includes an AI or LLM integration, the following governance considerations apply in addition to standard threat modeling.

### Data Sharing with External AI Services

Any customer data — including cart contents, order history, free-text fields, or account identifiers — that is included in a prompt sent to a third-party AI Gateway is subject to the data-sharing agreement with the Gateway operator. The following questions must be answered before production launch:

1. Does the Gateway operator retain prompt data? For how long?
2. Is prompt data used for model training or fine-tuning?
3. Is there cross-customer isolation at the prompt level?
4. What breach notification obligations does the Gateway operator have if prompt data is compromised?

These are Legal / Privacy determinations, not engineering determinations.

### Prompt Content Classification

Prompts that include personally identifiable information (PII) — names, addresses, email addresses, payment references — must be classified at least as HIGH sensitivity (equivalent to AST-005 in this reference system). The data-sharing surface must be minimised: include only the fields required by the LLM to fulfil the feature, and sanitise all customer-supplied free-text fields before inclusion.

### Output Handling

LLM-generated output must be treated as untrusted content from an external source. It must not be:
- Rendered as executable content (no HTML injection, no script tags)
- Used directly in financial calculations without validation
- Presented to customers without output validation for anomalous content

### Rate Limiting

AI API calls are billable and quota-limited. Application-layer rate limiting (per user, per session) is required independently of Gateway-side rate limiting. Gateway rate limits protect the provider's infrastructure; application-layer limits protect the organisation's quota budget and prevent availability degradation.

### EU AI Act Considerations

Systems that use AI to make or influence decisions affecting individuals may be subject to the EU AI Act. The following signals indicate potential applicability:

- The AI output is presented to customers as factual (e.g., a cart summary including pricing)
- The system uses AI to rank, filter, or recommend content to individual users
- The AI output influences a financial transaction
- The system operates in a regulated sector (financial services, healthcare)

These signals do not constitute a legal determination. They must be referred to the designated AI Officer.

---

## 13. Security Review Checklist

Use this checklist when reviewing the artefact chain produced by the Skill before a security review board session.

### DFD Review

- [ ] All architectural components are represented
- [ ] At least two trust boundaries are present and labelled
- [ ] Every data flow is labelled with protocol and data description
- [ ] All AI/LLM integrations are shown with separate trust boundaries
- [ ] The diagram renders correctly in Mermaid Live

### Asset Inventory Review

- [ ] At least 8 assets are documented
- [ ] All HIGH-sensitivity assets are identified
- [ ] Every asset has a named Suggested Owner
- [ ] Assumptions are explicitly labelled

### Threat Catalogue Review

- [ ] At least 8 threats are present
- [ ] STRIDE is applied per element (not per diagram)
- [ ] No STRIDE category is applied outside its permitted element types
- [ ] All threats are concrete (actor, vector, component, consequence)
- [ ] All threats reference at least one asset
- [ ] If AI/LLM is present, at least one prompt injection threat is included

### Risk Register Review

- [ ] Every threat has a corresponding risk entry
- [ ] All risks are scored on Likelihood and Impact with specific rationale
- [ ] Score diversity is present (not all Medium)
- [ ] A Blast Radius Analysis is present for the top Critical risk
- [ ] All Critical risks have a named Risk Owner

### Mitigation Review

- [ ] The mitigation targets the highest-priority Critical risk
- [ ] Three independent control classes are present (Preventive, Detective, Responsive)
- [ ] Each control has a named implementation owner
- [ ] Each control has a target completion date
- [ ] The Residual Risk Acceptance Contract is complete (all 5 fields)
- [ ] The contract is unsigned — pending human approval
- [ ] Post-control residual severity is re-assessed

### Evidence Review

- [ ] An implemented control is documented (files present in repository)
- [ ] Bypass test commands are reproducible and not fabricated
- [ ] All unimplemented capabilities are labelled "Design Intent"
- [ ] Framework mappings use specific control identifiers
- [ ] The residual risk statement references the named Risk Owner from the mitigation

### Governance Review

- [ ] No infrastructure commands appear in any artefact
- [ ] No risk has been accepted or signed off by the Skill
- [ ] All human-authority decisions are escalated with named roles
- [ ] No placeholder text or TODO markers remain
- [ ] All assumptions are numbered and explicitly labelled
- [ ] The run log has been completed for this execution
