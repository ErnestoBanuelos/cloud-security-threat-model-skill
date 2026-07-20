# Risk Register — cart-api

**Service:** cart-api  
**Classification:** Security Artefact  
**Artefact ID:** 02-risk-register  
**Status:** Baseline  
**Last Reviewed:** 2026-07-20  
**Preceding Artefacts:** 00-dfd · 00-assets · 01-threats

---

## Executive Summary

This risk register translates the eleven threats documented in the cart-api threat catalogue (01-threats.md) into scored, prioritised risk entries suitable for engineering governance, security review boards, and delivery planning.

### Risk Distribution

| Severity | Count | Risk IDs |
|----------|-------|----------|
| **Critical** | 3 | RSK-001, RSK-003, RSK-009 |
| **High** | 3 | RSK-004, RSK-008, RSK-010 |
| **Medium** | 4 | RSK-002, RSK-005, RSK-006, RSK-007 |
| **Low** | 1 | RSK-011 |
| **Total** | **11** | |

### Top Engineering Recommendation

The highest-priority item for immediate remediation is **RSK-009** (Unauthenticated Redis Access). Unlike other Critical risks in this register, RSK-009 requires no prior account compromise or authenticated session — it is reachable by any workload within the Kubernetes cluster without credentials. It exposes all active customer sessions, cart contents, and payment token references simultaneously. Redis authentication and a restrictive Kubernetes NetworkPolicy must be applied before the service is promoted to production.

The two remaining Critical risks — RSK-001 (Session Token Replay) and RSK-003 (Prompt Injection) — must be addressed in parallel, as both affect all 3 million monthly AI-assisted checkout interactions and carry direct financial fraud and regulatory exposure.

---

## Scoring Methodology

Risks are scored on two independent axes using engineering judgement applied to the threat description, attack vector, and affected assets in 01-threats.md. No likelihood or impact value is derived automatically from the STRIDE category alone.

### Likelihood Scale

| Rating | Definition |
|--------|-----------|
| **High** | The attack is technically straightforward, requires no specialised access, and targets a condition (misconfiguration, common technique, weak default) likely to exist without explicit countermeasures. |
| **Medium** | The attack requires either a precondition (e.g., internal network access, valid credentials) or a non-trivial technical capability, but neither is prohibitively difficult to obtain. |
| **Low** | The attack requires multiple chained preconditions, significant technical sophistication, or depends on a misconfiguration that modern tooling or cloud defaults would prevent. |

### Impact Scale

| Rating | Definition |
|--------|-----------|
| **High** | Direct and material consequences: bulk customer data exposure, regulatory breach, financial fraud at scale, or loss of system integrity that cannot be immediately detected and corrected. |
| **Medium** | Significant operational or financial consequences, but bounded in scope: feature outage, individual transaction disputes, or internal credential exposure without immediate customer data loss. |
| **Low** | Consequences are indirect or require further exploitation to materialise: degraded investigative capability, reputational risk, or compliance findings without primary data loss. |

### Severity Matrix

| | Impact: Low | Impact: Medium | Impact: High |
|---|---|---|---|
| **Likelihood: High** | Low | High | Critical |
| **Likelihood: Medium** | Low | Medium | High |
| **Likelihood: Low** | Low | Medium | Medium |

### Recommended Priority Bands

| Severity | Recommended Action |
|----------|--------------------|
| **Critical** | Remediate before production promotion. Block release if not addressed. |
| **High** | Remediate within the current delivery sprint or immediately following release. |
| **Medium** | Schedule remediation within 30 days. Include in next architectural review. |
| **Low** | Accept with documented rationale, or schedule for next available hardening sprint. |

---

## Risk Register

---

### RSK-001

| Field | Detail |
|-------|--------|
| **Risk ID** | RSK-001 |
| **Threat ID** | THR-001 |
| **Affected Element** | External User |
| **STRIDE Category** | Spoofing |
| **Threat Summary** | An attacker replays a stolen JWT or session token against cart-api before expiry, gaining full access to the victim's active cart, payment token references, and order history without requiring knowledge of the user's credentials. |
| **Likelihood** | **High** |
| **Likelihood Rationale** | Token theft via phishing and credential-stuffing is a prevalent, well-tooled attack class requiring no specialised access; the surface is exposed to the public internet across a 22-country deployment. |
| **Impact** | **High** |
| **Impact Rationale** | A replayed token grants complete account-level access, enabling financial fraud, checkout manipulation, and exposure of payment token references for the duration of the token's validity window. |
| **Severity** | **Critical** |
| **Risk Owner** | Engineering — Identity & Access Management |
| **Recommended Priority** | Remediate before production promotion |
| **Notes** | Risk is compounded if token expiry windows are long or token revocation is not propagated in real time. mTLS enforcement on the Load Balancer → cart-api segment (Assumption A-5) would reduce the transport-layer attack surface but does not address token theft via phishing. |

---

### RSK-002

| Field | Detail |
|-------|--------|
| **Risk ID** | RSK-002 |
| **Threat ID** | THR-002 |
| **Affected Element** | External User |
| **STRIDE Category** | Repudiation |
| **Threat Summary** | A customer disputes having submitted a checkout action; cart-api cannot produce tamper-evident, identity-bound audit evidence to refute the denial, creating exposure in fraud disputes and regulatory audit. |
| **Likelihood** | **High** |
| **Likelihood Rationale** | New services routinely launch without a complete audit trail; the absence of tamper-evident log controls is the default state, not an exception, unless explicitly engineered. |
| **Impact** | **Low** |
| **Impact Rationale** | The impact of any individual repudiation event is bounded to a single transaction dispute and associated regulatory correspondence; it does not result in bulk data exposure or immediate financial loss at scale. |
| **Severity** | **Medium** |
| **Risk Owner** | Engineering — Backend Platform |
| **Recommended Priority** | Schedule remediation within 30 days |
| **Notes** | The severity of this risk escalates significantly if combined with THR-011 (log manipulation), which would undermine the audit trail relied upon for repudiation defence. The two controls should be implemented together. |

---

### RSK-003

| Field | Detail |
|-------|--------|
| **Risk ID** | RSK-003 |
| **Threat ID** | THR-003 |
| **Affected Element** | cart-api (Process) |
| **STRIDE Category** | Tampering |
| **Threat Summary** | An authenticated user embeds adversarial instructions in a checkout free-text field; cart-api incorporates the input verbatim into the AI prompt, causing the LLM to produce a manipulated cart summary that misrepresents pricing or quantities to the customer at checkout. |
| **Likelihood** | **High** |
| **Likelihood Rationale** | Every authenticated user can submit free-text input to the summarisation feature; prompt injection techniques are publicly documented and require no specialised tooling, making exploitation trivial at the volume of 3 million monthly AI interactions. |
| **Impact** | **High** |
| **Impact Rationale** | Successful injection can present false pricing or quantities to a customer at the point of checkout confirmation, enabling financial fraud, and if system prompt content is disclosed, internal service logic is exposed to further targeted attacks. |
| **Severity** | **Critical** |
| **Risk Owner** | Engineering — AI Features |
| **Recommended Priority** | Remediate before production promotion |
| **Notes** | Prompt injection is a structurally distinct threat requiring input isolation at prompt construction time and output validation before rendering — standard HTML-escaping or SQL parameterisation patterns are insufficient alone. |

---

### RSK-004

| Field | Detail |
|-------|--------|
| **Risk ID** | RSK-004 |
| **Threat ID** | THR-004 |
| **Affected Element** | cart-api (Process) |
| **STRIDE Category** | Information Disclosure |
| **Threat Summary** | An attacker with intra-cluster network access queries an unauthenticated diagnostic endpoint on cart-api and receives a JSON dump of all runtime environment variables, including the AI Gateway API key, PostgreSQL connection string, and Redis password. |
| **Likelihood** | **Medium** |
| **Likelihood Rationale** | Exploiting this threat requires obtaining intra-cluster network access as a precondition; however, framework-default diagnostic endpoints are a well-known misconfiguration frequently found in production Kubernetes workloads. |
| **Impact** | **High** |
| **Impact Rationale** | A single credential dump yields simultaneous access to the AI Gateway (financial exposure at 3M requests/month scale), the PostgreSQL database (all customer records), and Redis (all active sessions), collapsing all application-layer access controls in one step. |
| **Severity** | **High** |
| **Risk Owner** | Engineering — Platform Security |
| **Recommended Priority** | Remediate within the current delivery sprint |
| **Notes** | The precondition of intra-cluster access can be satisfied by compromising any pod in the cluster, including low-privilege workloads; the attack is not limited to the cart-api namespace. |

---

### RSK-005

| Field | Detail |
|-------|--------|
| **Risk ID** | RSK-005 |
| **Threat ID** | THR-005 |
| **Affected Element** | cart-api (Process) |
| **STRIDE Category** | Denial of Service |
| **Threat Summary** | An attacker using one or more authenticated accounts sends automated high-volume requests to the cart summarisation endpoint, exhausting the Enterprise AI Gateway's monthly quota and disabling the summarisation feature for all legitimate users while incurring financial overage charges. |
| **Likelihood** | **Medium** |
| **Likelihood Rationale** | The attack requires a valid authenticated session and a coordinated, automated request volume sufficient to exhaust the monthly quota; achieving this requires deliberate effort beyond opportunistic abuse. |
| **Impact** | **Medium** |
| **Impact Rationale** | Quota exhaustion degrades the summarisation feature and incurs unexpected costs but does not expose customer data or compromise service integrity; the primary consequence is availability loss for a non-critical convenience feature. |
| **Severity** | **Medium** |
| **Risk Owner** | Engineering — AI Features |
| **Recommended Priority** | Schedule remediation within 30 days |
| **Notes** | Redis-based caching of summaries keyed by cart content hash (as suggested in the threat mitigation) provides both a performance optimisation and a natural rate-limiting buffer, making this a high-leverage, low-cost control. |

---

### RSK-006

| Field | Detail |
|-------|--------|
| **Risk ID** | RSK-006 |
| **Threat ID** | THR-006 |
| **Affected Element** | cart-api (Process) |
| **STRIDE Category** | Elevation of Privilege |
| **Threat Summary** | An attacker who has achieved code execution within the cart-api container uses the automatically mounted Kubernetes service account token to authenticate to the API server, exploiting overly broad RBAC permissions to read cluster-wide Secrets, modify workload definitions, or establish persistent cluster access. |
| **Likelihood** | **Low** |
| **Likelihood Rationale** | This attack requires prior remote code execution inside the cart-api container as a precondition — a high-bar exploit chain that depends on a separately exploited vulnerability in the application or its dependencies. |
| **Impact** | **High** |
| **Impact Rationale** | Successful escalation grants access to Kubernetes Secrets across the entire cluster, including credentials for all co-hosted services, and permits workload modification that can establish persistent, difficult-to-detect attacker presence. |
| **Severity** | **Medium** |
| **Risk Owner** | Engineering — Platform Security |
| **Recommended Priority** | Schedule remediation within 30 days |
| **Notes** | While likelihood is Low due to the chained precondition, the remediation (scoping RBAC to least privilege and disabling service account token auto-mounting) is low-effort and eliminates the escalation path entirely; it should be treated as a mandatory Kubernetes hardening baseline. |

---

### RSK-007

| Field | Detail |
|-------|--------|
| **Risk ID** | RSK-007 |
| **Threat ID** | THR-007 |
| **Affected Element** | HTTPS request flow (External User → Cloud Load Balancer) |
| **STRIDE Category** | Information Disclosure |
| **Threat Summary** | A misconfigured Cloud Load Balancer that accepts TLS 1.0/1.1 or weak cipher suites allows a network-positioned attacker to perform a protocol downgrade attack and decrypt HTTPS traffic, exposing customer authentication tokens, cart contents, and payment token references in transit. |
| **Likelihood** | **Low** |
| **Likelihood Rationale** | Modern managed cloud load balancers enforce TLS 1.2+ and strong ciphers by default; this risk requires an explicit misconfiguration or an unreviewed policy override to materialise. |
| **Impact** | **High** |
| **Impact Rationale** | Successful decryption of in-transit traffic exposes authentication tokens and payment token references for every affected session, enabling downstream fraud and constituting a privacy breach at scale. |
| **Severity** | **Medium** |
| **Risk Owner** | Engineering — Backend Platform |
| **Recommended Priority** | Schedule remediation within 30 days |
| **Notes** | Risk is readily mitigated by locking the Load Balancer TLS policy to a named modern profile and including a TLS configuration scan in the CI/CD pipeline; the combination of low remediation effort and high potential impact makes this a straightforward control to implement. |

---

### RSK-008

| Field | Detail |
|-------|--------|
| **Risk ID** | RSK-008 |
| **Threat ID** | THR-008 |
| **Affected Element** | AI prompt flow (cart-api → Enterprise AI Gateway) |
| **STRIDE Category** | Tampering |
| **Threat Summary** | A developer disables TLS certificate verification on cart-api's outbound HTTP client for the AI Gateway connection and the change reaches production; a network-positioned attacker presents a fraudulent certificate, intercepts all AI prompts in transit, and substitutes prompt content before it reaches the legitimate Gateway. |
| **Likelihood** | **Medium** |
| **Likelihood Rationale** | Disabled TLS verification is a common developer shortcut during integration testing that frequently survives code review when security-specific review gates are not enforced in the CI/CD pipeline. |
| **Impact** | **High** |
| **Impact Rationale** | Interception of the AI prompt flow exposes customer cart contents and PII transmitted within approximately 3 million monthly prompts, and allows an attacker to substitute prompt content to produce fraudulent LLM outputs at scale. |
| **Severity** | **High** |
| **Risk Owner** | Engineering — AI Features |
| **Recommended Priority** | Remediate within the current delivery sprint |
| **Notes** | A startup configuration validation check that fails the pod readiness probe if TLS verification is disabled costs negligible development effort and eliminates the risk of this misconfiguration surviving to production. |

---

### RSK-009

| Field | Detail |
|-------|--------|
| **Risk ID** | RSK-009 |
| **Threat ID** | THR-009 |
| **Affected Element** | Redis (Data Store) |
| **STRIDE Category** | Tampering |
| **Threat Summary** | The Redis session cache is reachable within the Kubernetes cluster without authentication; any compromised pod can enumerate all active session keys, read cart contents for every concurrent user, and overwrite cached cart data to manipulate prices, quantities, or discount codes before cart-api reads them on the next cache hit. |
| **Likelihood** | **High** |
| **Likelihood Rationale** | Unauthenticated Redis deployments are a well-documented, high-frequency misconfiguration in Kubernetes environments; no prior compromise of cart-api is required — access from any cluster pod is sufficient. |
| **Impact** | **High** |
| **Impact Rationale** | Unrestricted Redis access simultaneously exposes all active customer session data, enables cross-customer cart manipulation affecting every concurrent checkout, and — if payment token references are cached — creates direct financial fraud exposure across the entire active user base. |
| **Severity** | **Critical** |
| **Risk Owner** | Engineering — Backend Platform |
| **Recommended Priority** | Remediate before production promotion |
| **Notes** | This is the highest-priority risk in the register; see Blast Radius Analysis below. Redis authentication, Redis ACL configuration, and Kubernetes NetworkPolicy are independent controls that must all be applied — any single control in isolation leaves residual exposure. |

---

### RSK-010

| Field | Detail |
|-------|--------|
| **Risk ID** | RSK-010 |
| **Threat ID** | THR-010 |
| **Affected Element** | PostgreSQL (Data Store) |
| **STRIDE Category** | Information Disclosure |
| **Threat Summary** | PostgreSQL tables holding cart contents and order history have no row-level security enforced at the database layer; a SQL injection flaw or ORM misconfiguration in cart-api that omits the customer-scoping predicate causes a query to return or modify records belonging to all customers rather than the authenticated requester. |
| **Likelihood** | **Medium** |
| **Likelihood Rationale** | Query construction bugs and ORM misconfigurations that omit tenant-scoping predicates are a recurring source of vulnerabilities in multi-tenant web services, and the probability is non-trivial without explicit database-layer enforcement. |
| **Impact** | **High** |
| **Impact Rationale** | Successful exploitation causes bulk disclosure of cart contents, order history, and payment token references across the entire customer base, constituting a notifiable privacy breach and enabling large-scale financial fraud. |
| **Severity** | **High** |
| **Risk Owner** | Engineering — Backend Platform |
| **Recommended Priority** | Remediate within the current delivery sprint |
| **Notes** | PostgreSQL Row-Level Security policies provide a defence-in-depth layer that remains effective even when application-layer logic contains bugs; their absence means the database provides no protection below the application boundary. |

---

### RSK-011

| Field | Detail |
|-------|--------|
| **Risk ID** | RSK-011 |
| **Threat ID** | THR-011 |
| **Affected Element** | Observability (Data Store) |
| **STRIDE Category** | Tampering |
| **Threat Summary** | An attacker with code execution inside the cart-api container writes crafted log entries to the Observability pipeline to suppress, overwrite, or fabricate audit records, concealing the evidence trail of their intrusion and undermining the organisation's ability to detect, investigate, and respond to the incident. |
| **Likelihood** | **Low** |
| **Likelihood Rationale** | Exploiting this threat requires prior code execution within the cart-api container as a precondition, and deliberate log manipulation is a sophisticated second-stage technique unlikely to be exercised in opportunistic attacks. |
| **Impact** | **Low** |
| **Impact Rationale** | Log tampering degrades investigative and compliance capability but does not directly expose customer data or enable financial fraud; its consequences are indirect and require the primary compromise to have already occurred. |
| **Severity** | **Low** |
| **Risk Owner** | Engineering — Platform Security / Security Operations |
| **Recommended Priority** | Accept with documented rationale; schedule for next hardening sprint |
| **Notes** | Although rated Low in isolation, this risk has a programmatic multiplier effect: if log integrity fails, the detective controls relied upon across all other risks are undermined. Append-only log store implementation should be included in the platform hardening backlog regardless of this rating. |

---

## Blast Radius Analysis

**Risk:** RSK-009 — Unauthenticated Redis Access  
**Threat:** THR-009 — Cross-Session Cart Manipulation via Unauthenticated Redis Access  
**Severity:** Critical

---

### Why This Is the Highest-Priority Risk

RSK-009 is elevated above the two other Critical risks (RSK-001, RSK-003) for a single decisive reason: **it requires no prior authentication or account compromise**. RSK-001 (token replay) and RSK-003 (prompt injection) both require an attacker to already hold a valid, authenticated session. RSK-009 requires only that an attacker has network reachability to any pod within the Kubernetes cluster — a condition that can be achieved by compromising any workload in the cluster, regardless of its privileges, or by exploiting a misconfigured NetworkPolicy.

Redis operates as the session cache for all concurrent checkout users. Because it holds live, unencrypted session state, it is the single component in the architecture from which the broadest cross-customer data exposure can be achieved in a single, unauthenticated operation.

---

### Data Exposed

| Asset | Exposure Nature |
|-------|----------------|
| AST-001 — Shopping Cart Contents | Full read and write access to all active cart sessions, including line items, quantities, and applied pricing rules |
| AST-002 — Customer Account Identifiers | Session keys and associated user identifiers for every concurrent session, enabling customer enumeration |
| AST-003 — Customer Payment Tokens | Any payment token references cached within active sessions, exposing the ability to initiate or redirect financial transactions |

The `KEYS cart:*` Redis command (or equivalent `SCAN`-based enumeration) returns session identifiers for **all concurrent users** in a single command, with no per-customer access boundary enforced at the data store layer.

---

### Systems Affected

| System | Impact |
|--------|--------|
| Redis | Primary target; entire keyspace readable and writable without authentication |
| cart-api | All cache-hit responses can be poisoned; the application has no mechanism to detect substituted cache values |
| PostgreSQL | Attacker can read Redis to obtain session identifiers and user IDs, then use those values to construct targeted queries against PostgreSQL if application-layer access controls are weak |
| Cloud Load Balancer | No direct impact, but stolen session tokens retrieved from Redis can be replayed through the Load Balancer (intersecting with RSK-001) |
| Enterprise AI Gateway | Cart data extracted from Redis could be used to construct targeted AI prompts outside of normal checkout flows if the API key is also retrieved |

**Number of affected services:** 5 directly within the architecture (Redis, cart-api, PostgreSQL, Cloud Load Balancer, Enterprise AI Gateway)

---

### Approximate Number of Affected Users

The blast radius covers **all users with an active session at the time of exploitation**, not just a subset. In a 22-country retail checkout deployment, concurrent session volume during peak checkout hours can reasonably be estimated in the tens of thousands. Because Redis holds the complete session state and there is no per-customer access boundary, the exposure is not limited to a single user account — it covers the **entire active user population** of the platform at the moment of attack.

_Assumption: specific concurrent session volume is not documented in prior artefacts; the figure above is based on the stated 22-country, checkout-platform deployment context. Precise peak concurrency should be obtained from capacity planning data._

---

### Approximate Number of Affected Services

**5 services** within the documented architecture are directly affected or reachable as a second-order consequence of unauthenticated Redis access (Redis, cart-api, PostgreSQL, Cloud Load Balancer, Enterprise AI Gateway).

---

### Potential Financial Impact

| Vector | Financial Consequence |
|--------|-----------------------|
| Cart price manipulation | An attacker who modifies cached cart pricing can cause customers to be charged incorrect amounts; scale across a 22-country deployment makes this material |
| Payment token misuse | If payment token references are cached in Redis, their exposure creates direct fraud liability per applicable payment scheme rules |
| AI Gateway API key retrieval | If the AI Gateway API key is accessible via the debug endpoint (RSK-004 in a chained scenario), Redis compromise followed by credential extraction removes the rate-limiting boundary on ~3 million requests/month of billable AI usage |
| Regulatory penalties | Bulk cross-customer PII disclosure from Redis is a notifiable breach in most jurisdictions covered by the 22-country deployment; regulatory fines and mandatory breach notification costs apply |
| Incident response | Full forensic investigation, customer notification, and service hardening following a Redis-level breach represent significant unplanned operational expenditure |

---

### Potential Operational Impact

| Area | Impact |
|------|--------|
| Service integrity | Cart data corruption via cache poisoning causes checkout errors, incorrect orders, and customer-facing failures that may not be immediately detectable as a security incident |
| Incident detection | If RSK-011 (log manipulation) is also exploited in the same attack chain, the window before detection is extended significantly |
| Customer trust | A confirmed cross-customer data exposure in a retail checkout platform carries material reputational consequence in a 22-country market |
| Regulatory compliance | Breach notification obligations in multiple jurisdictions must be triggered simultaneously, with differing timelines and reporting requirements across 22 countries |
| Remediation downtime | Applying Redis authentication and NetworkPolicy to a live production cluster requires coordinated deployment; there is a window of operational risk during the remediation activity itself |

---

## Observations

**O-1 — Three Critical risks share a common precondition cluster**  
RSK-001, RSK-003, and RSK-009 are all rated Critical, but their precondition requirements differ materially. RSK-009 requires no authentication; RSK-001 and RSK-003 require a valid authenticated session. Remediating RSK-009 first is correct priority ordering, but all three must be addressed before production promotion.

**O-2 — High-severity risks cluster around the AI integration boundary**  
RSK-003 (prompt injection), RSK-004 (credential exfiltration), and RSK-008 (disabled TLS verification) all involve the AI summarisation feature. This feature introduces a disproportionate share of the service's risk surface relative to its user-facing value. The AI integration boundary deserves a dedicated security design review before the feature scales to its full 3 million monthly request volume.

**O-3 — Four risks are mitigated by a common infrastructure control**  
RSK-004, RSK-006, RSK-009, and RSK-010 are all partially or wholly mitigated by Kubernetes NetworkPolicy enforcement. A single, well-designed NetworkPolicy baseline — restricting which pods can communicate with which endpoints — reduces the attack surface for all four risks simultaneously. This is the highest-leverage single infrastructure control available.

**O-4 — RSK-011 is rated Low but has programme-wide dependencies**  
Log manipulation is a second-stage, Low-likelihood risk in isolation. However, audit log integrity is a prerequisite for the detective controls that underpin the organisation's response to every other risk in this register. The append-only log store control should be implemented as part of the platform baseline rather than deferred purely on the basis of RSK-011's individual severity rating.

**O-5 — Risk ownership is concentrated in two teams**  
Eight of the eleven risks have a suggested owner in either Engineering — Backend Platform or Engineering — Platform Security. Both teams should be formally engaged in the remediation planning cycle to avoid single-team bottlenecks in the critical path to production readiness.

---

## Assumptions

| ID | Assumption |
|----|-----------|
| A-1 | Risk scores are based on the architecture as documented in 00-dfd.mmd. Scores must be reviewed if the architecture changes materially (e.g., microservice decomposition, change of cloud provider, addition of a service mesh). |
| A-2 | Likelihood ratings assume no compensating controls are currently in place. Where a control is known to be deployed, the relevant risk entry should be updated and re-scored accordingly. |
| A-3 | The 22-country deployment context is used as a scaling factor for blast radius estimation. Country-specific regulatory obligations are not enumerated in this document; Legal review is required before production launch (inherited from 00-assets Assumption A-4). |
| A-4 | Concurrent session volume for the Blast Radius Analysis is not available from prior artefacts; the estimate is based on the stated deployment scale. The engineering team should validate against capacity planning data. |
| A-5 | Risk ownership assignments are indicative; final ownership must be confirmed with team leads and recorded in the delivery governance system. |
| A-6 | This register scores inherent risk (without controls). Residual risk after control implementation will be scored in a subsequent review cycle once mitigations have been verified. |

---

## Revision History

| Version | Date | Change |
|---------|------|--------|
| 0.1 | 2026-07-20 | Initial baseline — 11 risks scored from 01-threats.md |
