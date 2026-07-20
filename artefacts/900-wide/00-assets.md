# Asset Inventory — cart-api

**Service:** cart-api  
**Classification:** Security Artefact  
**Artefact ID:** 00-assets  
**Status:** Baseline  
**Last Reviewed:** 2026-07-20

---

## Purpose

This document identifies and classifies the information assets processed, stored, or transmitted by the cart-api service. It provides the foundation for subsequent threat modelling, risk assessment, and control selection activities.

Each asset is rated by sensitivity using a three-tier scale:

| Tier | Meaning |
|------|---------|
| **HIGH** | Unauthorised disclosure or corruption causes direct financial loss, regulatory breach, or material harm to customers. |
| **MEDIUM** | Unauthorised access degrades service integrity, enables privilege escalation, or breaches operational confidentiality. |
| **LOW** | Loss or exposure has limited direct impact but may support wider attacks or compliance findings. |

---

## Asset Register

---

### AST-001 — Shopping Cart Contents

| Field | Value |
|-------|-------|
| **Description** | Line items, quantities, pricing, and session identifiers held in Redis (cache) and PostgreSQL (persistence) for active and recent checkout sessions. |
| **Sensitivity** | HIGH |
| **Business Rationale** | Cart data directly represents pending revenue. Unauthorised modification can alter order totals; unauthorised disclosure exposes customer purchasing intent. |
| **Security Considerations** | Data is stored in two locations (Redis and PostgreSQL) with different security profiles. Redis entries must be scoped to individual sessions and must not be readable across session boundaries. PostgreSQL rows must be protected by row-level access controls. Encryption at rest is required in both stores. |
| **Suggested Owner** | Engineering — Backend Platform |

---

### AST-002 — Customer Account Identifiers

| Field | Value |
|-------|-------|
| **Description** | Authenticated user identifiers (internal user ID, email address) attached to each cart session and passed in JWT or session tokens on inbound requests. |
| **Sensitivity** | HIGH |
| **Business Rationale** | Account identifiers link financial transactions to real individuals. Exposure enables account enumeration, targeted phishing, and downstream fraud. |
| **Security Considerations** | Identifiers must not appear in application logs in plaintext. Token validation (signature, expiry, audience) must be enforced on every request at the cart-api boundary. Token revocation must be honoured. |
| **Suggested Owner** | Engineering — Identity & Access Management |

---

### AST-003 — Customer Payment Tokens

| Field | Value |
|-------|-------|
| **Description** | Payment instrument references (e.g., tokenised card identifiers) associated with a customer's saved payment methods and referenced during checkout. |
| **Sensitivity** | HIGH |
| **Business Rationale** | Payment tokens, even when vaulted externally, represent the ability to initiate financial transactions. Compromise or substitution constitutes fraud. |
| **Security Considerations** | cart-api must never store raw card data. Only opaque payment tokens issued by the payment vault should be persisted. Token scope must be limited to the owning customer. PCI-DSS controls apply to any system that processes, stores, or transmits cardholder data — scope must be formally assessed. |
| **Suggested Owner** | Engineering — Payments |

---

### AST-004 — API Credentials and Service Secrets

| Field | Value |
|-------|-------|
| **Description** | Secrets used by cart-api to authenticate to its dependencies: database connection strings, Redis authentication credentials, and the API key issued by the Enterprise AI Gateway. |
| **Sensitivity** | HIGH |
| **Business Rationale** | Compromise of any credential provides an attacker with authenticated access to a downstream system. The AI Gateway key also controls access to a billable, metered service (~3 million requests/month). |
| **Security Considerations** | Secrets must be injected at runtime from a secrets manager (e.g., Kubernetes Secrets backed by an external vault). They must not appear in container images, source code, or environment variable dumps in logs. Rotation procedures must be defined and tested. Each credential must follow least-privilege scope. |
| **Suggested Owner** | Engineering — Platform Security |

---

### AST-005 — AI Prompts (Cart Summarisation)

| Field | Value |
|-------|-------|
| **Description** | The structured prompts sent from cart-api to the Enterprise AI Gateway as part of the "Summarise my cart" feature. Prompts include cart line items and may include customer-supplied free-text fields (e.g., product notes). |
| **Sensitivity** | HIGH |
| **Business Rationale** | Prompts contain customer PII (purchasing behaviour, potential free-text) and are transmitted to a third-party service. At ~3 million requests per month, prompt data represents a significant ongoing data-sharing surface. |
| **Security Considerations** | Prompts must be sanitised before dispatch to prevent prompt injection attacks that could manipulate LLM behaviour or exfiltrate data. Customer-supplied free-text must be treated as untrusted input. The data-sharing agreement with the AI Gateway operator must address prompt retention, training use, and cross-customer isolation. |
| **Suggested Owner** | Engineering — AI Features / Legal & Privacy |

---

### AST-006 — AI-Generated Summaries

| Field | Value |
|-------|-------|
| **Description** | Natural-language cart summaries returned by the Large Language Model through the Enterprise AI Gateway and delivered to the customer. |
| **Sensitivity** | MEDIUM |
| **Business Rationale** | Summaries are derived from customer cart contents. If manipulated (e.g., via prompt injection), they could present false pricing information or mislead customers at checkout. |
| **Security Considerations** | Summaries must be treated as untrusted output from an external service and must not be rendered as executable content (no HTML injection). Output validation should detect anomalous or unexpectedly long responses before they are surfaced to the customer. Responses must be logged for audit purposes (see AST-007). |
| **Suggested Owner** | Engineering — AI Features |

---

### AST-007 — Audit and Application Logs

| Field | Value |
|-------|-------|
| **Description** | Structured logs produced by cart-api and the Cloud Load Balancer covering request metadata, authentication events, error conditions, and AI Gateway interactions. Forwarded to the Observability platform. |
| **Sensitivity** | MEDIUM |
| **Business Rationale** | Audit logs are the primary evidence source for security incident investigation, compliance reporting, and fraud detection. Tampering or deletion materially impairs the ability to detect and respond to incidents. |
| **Security Considerations** | Logs must be written to an append-only, tamper-evident destination. Log pipelines must be access-controlled so that application workloads can write but cannot overwrite or delete. Logs must be scrubbed of secrets and full PAN data before ingestion. Retention period must satisfy applicable regulatory obligations. _Assumption: regulatory retention period is ≥ 12 months pending legal review._ |
| **Suggested Owner** | Engineering — Platform Security / Security Operations |

---

### AST-008 — Application Configuration

| Field | Value |
|-------|-------|
| **Description** | Runtime configuration for cart-api: feature flags, service endpoint URLs (Redis, PostgreSQL, AI Gateway), timeout and retry parameters, and TLS settings. Delivered via Kubernetes ConfigMaps or environment variables at pod startup. |
| **Sensitivity** | MEDIUM |
| **Business Rationale** | Misconfiguration or unauthorised modification can redirect traffic, disable security controls (e.g., TLS verification), or alter service behaviour in ways that are not immediately visible. |
| **Security Considerations** | Configuration changes must follow the same change-management and code-review process as application code. Configuration must be version-controlled. Any configuration that references a secret value must delegate to the secrets manager (AST-004) rather than embedding the value. |
| **Suggested Owner** | Engineering — Backend Platform |

---

### AST-009 — Order History

| Field | Value |
|-------|-------|
| **Description** | Completed checkout records persisted in PostgreSQL after a cart has been converted to an order. Includes item details, totals, timestamps, and customer account reference. |
| **Sensitivity** | HIGH |
| **Business Rationale** | Order history constitutes a financial and personal data record. It is subject to data-subject access rights under applicable privacy regulations and may be required for dispute resolution and fraud investigation. |
| **Security Considerations** | Access must be restricted to the owning customer and authorised internal roles. Bulk export or enumeration must be rate-limited and audited. Retention and deletion schedules must align with privacy obligations. _Assumption: applicable privacy regulation determined by deployment region, to be confirmed by Legal._ |
| **Suggested Owner** | Engineering — Backend Platform / Legal & Privacy |

---

### AST-010 — Observability Telemetry

| Field | Value |
|-------|-------|
| **Description** | Aggregated metrics, distributed traces, and health-check data exported from cart-api and infrastructure components to the Observability platform. Distinct from raw audit logs (AST-007) in that telemetry is primarily operational rather than evidentiary. |
| **Sensitivity** | LOW |
| **Business Rationale** | Telemetry underpins availability monitoring and performance management. If tampered with, it can mask active attacks or outages and impair incident detection. |
| **Security Considerations** | Telemetry pipelines must be access-controlled to prevent injection of false signals. Trace data must be reviewed to ensure it does not inadvertently capture sensitive payloads (e.g., full request bodies containing PII). Cardinality of labels must be managed to prevent resource exhaustion. |
| **Suggested Owner** | Engineering — Platform Reliability |

---

## Assumptions

| ID | Assumption |
|----|-----------|
| A-1 | Payment tokenisation is handled by an external payment vault; cart-api holds only opaque tokens. |
| A-2 | The Enterprise AI Gateway enforces authentication, rate-limiting, and prompt logging on its side of the boundary. |
| A-3 | Regulatory retention requirements for audit logs are ≥ 12 months; final period to be confirmed by Legal. |
| A-4 | Applicable privacy regulation is determined by the service deployment region; Legal sign-off is required before production launch. |
| A-5 | mTLS is available within the Kubernetes cluster for service-to-service communication; cipher suite configuration is managed by the platform team. |

---

## Revision History

| Version | Date | Change |
|---------|------|--------|
| 0.1 | 2026-07-20 | Initial baseline — pre-threat-model |
