# Worked Examples — cloud-security-threat-model-skill

**Classification:** Reference Material  
**Status:** Stable  
**Last Reviewed:** 2026-07-20

This document provides three complete worked examples demonstrating how the Skill is applied to different system architectures. Each example shows the system input, expected artefact outputs, representative threats identified, and typical recommendations. The examples progress from a simple REST API to a Kubernetes-native service and then to an AI-integrated checkout platform.

These examples are not exhaustive threat models. They are illustrative summaries showing the structure and depth of output the Skill produces. Full artefact chains for each system would be longer.

---

## Example 1 — Traditional REST API

### System Description

```
Service: order-history-api
Description: Read-only REST API that returns paginated order
history records for authenticated users. Deployed as a single
container on a managed cloud compute service (not Kubernetes).
Exposed through a managed API Gateway with TLS termination.
PostgreSQL database backend. Observability via managed log
aggregation. No caching layer. No AI integration.

Components:
- External User (browser / mobile client)
- API Gateway (TLS termination, rate limiting, WAF)
- order-history-api (compute container)
- PostgreSQL (order records, customer PII)
- Observability (log aggregation, metrics)

Trust boundaries:
- Internet / Cloud Platform
- Cloud Platform / Managed Database
```

### Expected DFD Elements

| Element | Type | Trust Boundary |
|---------|------|---------------|
| External User | External Entity | TB1 — Internet |
| API Gateway | Process | TB2 — Cloud Platform |
| order-history-api | Process | TB2 — Cloud Platform |
| PostgreSQL | Data Store | TB2 — Cloud Platform |
| Observability | Data Store | TB2 — Cloud Platform |

**Labelled flows:** HTTPS request (TLS 1.2+), Forwarded HTTPS request (mTLS internal), SQL query (TLS-encrypted), Query result, Log events (internal), HTTPS response.

**Trust boundaries:** 2 minimum — Internet / Cloud Platform; Cloud Platform / Managed Database.

### Expected Asset Inventory (summary)

| Asset | Sensitivity |
|-------|------------|
| Order History Records | HIGH |
| Customer Account Identifiers | HIGH |
| Payment Token References (read-only) | HIGH |
| API Gateway Credentials / API Keys | HIGH |
| Application Configuration | MEDIUM |
| Audit and Access Logs | MEDIUM |
| Database Connection String | HIGH |
| Observability Telemetry | LOW |

### Threats Identified

| ID | Element | STRIDE | Concrete Threat |
|----|---------|--------|----------------|
| THR-001 | External User | Spoofing | An attacker replays a stolen JWT against order-history-api before token expiry, gaining read access to the victim's full order history without knowledge of their credentials |
| THR-002 | External User | Repudiation | A user disputes having requested their order history export; no tamper-evident audit record binds the request to the authenticated session identity |
| THR-003 | order-history-api | Information Disclosure | A query construction bug in the ORM omits the `WHERE user_id = ?` predicate; the API returns order records for all customers in response to a single authenticated request |
| THR-004 | order-history-api | Denial of Service | An authenticated user triggers repeated large paginated exports; the API forwards each request to PostgreSQL without per-user rate limiting, exhausting database connection pool capacity |
| THR-005 | order-history-api | Elevation of Privilege | The compute service role is assigned overly broad cloud IAM permissions; an attacker with code execution reads IAM metadata credentials and accesses other cloud resources in the account |
| THR-006 | HTTPS request flow | Tampering | A misconfigured API Gateway accepts a downgraded TLS connection; a network-positioned attacker intercepts the authentication token in the request body |
| THR-007 | PostgreSQL | Information Disclosure | The application database role has SELECT permission on all tables; a SQL injection vulnerability in a filter parameter returns columns outside the intended query scope |
| THR-008 | Observability | Tampering | An attacker with code execution in the order-history-api container writes crafted log entries to suppress evidence of unauthorised data exports during the exploitation window |

### Typical Recommendations

**Top risk:** THR-003 / THR-007 — Cross-customer data disclosure via missing database-layer access controls.

- Enable PostgreSQL Row-Level Security on the orders table with policies that restrict row visibility to the owning customer identifier.
- Use parameterised queries exclusively; prohibit string interpolation in query construction.
- Apply the principle of least privilege to the database role: SELECT on permitted columns only, no DDL or administrative commands.
- Enforce per-user rate limiting at the API Gateway level for paginated export endpoints.
- Restrict the compute service cloud IAM role to the minimum required permissions (no broad read on other resources).

---

## Example 2 — Cloud-Native Kubernetes Application

### System Description

```
Service: product-catalogue-api
Description: Internal microservice that manages product listings
and inventory. Deployed in Kubernetes. Exposes a REST API to
other internal services via a service mesh with mTLS. No external
user access — all callers are internal services authenticated by
service account tokens. Uses Redis for read-through cache.
PostgreSQL for canonical inventory data. Emits events to a
message broker for downstream consumption. Observability via
cluster-native logging and metrics stack.

Components:
- Internal Service Caller (e.g., checkout-api, search-api)
- Kubernetes Ingress Controller (cluster-internal, mTLS)
- product-catalogue-api (Kubernetes Deployment)
- Redis (read-through product cache, TCP 6379)
- PostgreSQL (inventory records)
- Message Broker (Kafka / equivalent, event stream)
- Observability (cluster-native log aggregation and metrics)

Trust boundaries:
- External Cluster / product-catalogue Namespace
- product-catalogue Namespace / External Data Services
```

### Expected DFD Elements

| Element | Type | Trust Boundary |
|---------|------|---------------|
| Internal Service Caller | External Entity | TB1 — External Namespace |
| Kubernetes Ingress Controller | Process | TB2 — product-catalogue Namespace |
| product-catalogue-api | Process | TB2 — product-catalogue Namespace |
| Redis | Data Store | TB2 — product-catalogue Namespace |
| PostgreSQL | Data Store | TB3 — External Data Services |
| Message Broker | Data Store | TB3 — External Data Services |
| Observability | Data Store | TB2 — product-catalogue Namespace |

**Labelled flows:** mTLS request (service account token), Forwarded request (internal mTLS), Cache lookup (TCP 6379), Cache miss response, SQL read/write (TLS-encrypted), Query result, Event publish (message broker), Logs / Metrics (telemetry bus).

**Trust boundaries:** 3 — External Namespace / product-catalogue Namespace / External Data Services.

### Expected Asset Inventory (summary)

| Asset | Sensitivity |
|-------|------------|
| Product Inventory Records | MEDIUM |
| Pricing Data | HIGH |
| Database Connection String | HIGH |
| Redis Cache Contents (product data) | MEDIUM |
| Service Account Credentials | HIGH |
| Message Broker Credentials | HIGH |
| Audit and Application Logs | MEDIUM |
| Application Configuration (feature flags, endpoint URLs) | MEDIUM |
| Observability Telemetry | LOW |
| Kafka Consumer Group State | LOW |

### Threats Identified

| ID | Element | STRIDE | Concrete Threat |
|----|---------|--------|----------------|
| THR-001 | Internal Service Caller | Spoofing | A compromised internal service that has obtained a valid Kubernetes service account token for product-catalogue-api replays that token from a pod in a different namespace, making requests that appear to originate from an authorised caller |
| THR-002 | Internal Service Caller | Repudiation | An internal service modifies product pricing via the write endpoint; no per-caller audit record exists, making it impossible to attribute the change to the originating service account |
| THR-003 | product-catalogue-api | Tampering | An attacker with code execution inside the product-catalogue-api container modifies in-memory product pricing before it is written to PostgreSQL, causing incorrect prices to be persisted and subsequently returned from cache to all callers |
| THR-004 | product-catalogue-api | Information Disclosure | The pod exposes a framework debug endpoint without authentication; a caller from any namespace with TCP access reads the full runtime environment, including the database connection string and message broker credentials |
| THR-005 | product-catalogue-api | Elevation of Privilege | The product-catalogue-api service account has cluster-wide Secret read permissions due to a copy-paste RBAC policy; an attacker with code execution reads Secrets belonging to unrelated services and uses them for lateral movement |
| THR-006 | Redis | Tampering | Redis is deployed without authentication; any pod in the cluster directly overwrites cached product prices, causing all internal callers receiving cache hits to use the manipulated values until the TTL expires |
| THR-007 | PostgreSQL | Information Disclosure | A bulk SELECT query without row-level scoping returns the full product inventory including cost prices and supplier margins — data that should not be accessible to the calling service's database role |
| THR-008 | Message Broker | Denial of Service | An attacker with code execution publishes high-volume malformed events to the product inventory topic; downstream consumers fail to parse the events, block their consumer group, and stop processing valid inventory updates |

### Typical Recommendations

**Top risk:** THR-006 (Redis unauthenticated tampering) and THR-005 (RBAC over-privilege) — both are infrastructure hardening items requiring no application code changes.

- Enable Redis `requirepass` and ACL restrictions; apply a Kubernetes NetworkPolicy restricting Redis ingress to product-catalogue-api pods only.
- Scope the product-catalogue-api service account RBAC to the minimum required — for a read/write API, this is typically no Kubernetes API permissions at all; disable service account token auto-mounting.
- Apply Pod Security Standards (Restricted profile) to prevent privilege escalation from within the container.
- Disable or authenticate all framework debug endpoints in production builds; enforce this via startup validation.
- Enable PostgreSQL Row-Level Security on the products table and scope the application database role to the columns required by the API.
- Implement per-event schema validation at the message broker consumer to reject malformed events before processing.

---

## Example 3 — LLM-Enabled Checkout Service

### System Description

```
Service: cart-api
Description: Cloud-native checkout service deployed on Kubernetes.
Receives HTTPS requests through a Cloud Load Balancer (TLS
termination, WAF). Stores cart data in PostgreSQL. Uses Redis
as session cache. Calls an Enterprise AI Gateway which forwards
requests to a Large Language Model for the "Summarise my cart"
feature. Approximately 3 million AI requests per month.
Observability platform collects logs, metrics, and traces from
all components.

Components:
- External User (browser / mobile client)
- Cloud Load Balancer (TLS termination, WAF)
- Kubernetes Cluster
  - cart-api container (checkout process)
  - Observability (logs, metrics, traces)
- Redis (session cache, TCP 6379)
- PostgreSQL (cart persistence, order history)
- Enterprise AI Gateway (auth, rate-limit, audit)
- Large Language Model (inference endpoint)

Trust boundaries:
- Internet / Cloud Platform
- Cloud Platform / External AI Service
```

This is the reference system for this repository. The full artefact chain is in `artefacts/900-wide/`.

### Expected DFD Elements

| Element | Type | Trust Boundary |
|---------|------|---------------|
| External User | External Entity | TB1 — Internet |
| Cloud Load Balancer | Process | TB2 — Cloud Platform |
| cart-api | Process | TB2 — Cloud Platform |
| Redis | Data Store | TB2 — Cloud Platform |
| PostgreSQL | Data Store | TB2 — Cloud Platform |
| Observability | Data Store | TB2 — Cloud Platform |
| Enterprise AI Gateway | Process | TB3 — External AI Service |
| Large Language Model | Process | TB3 — External AI Service |

**Labelled flows (13 total):** HTTPS request (TLS 1.2+), Forwarded HTTPS request (mTLS internal), Cache lookup (TCP 6379), Cache hit/miss response, Write cart (TLS-encrypted SQL), Read cart (query result), AI prompt (HTTPS + API key), Sanitised prompt (HTTPS), LLM response (HTTPS), AI-generated summary (HTTPS), Processed response (mTLS internal), HTTPS response (TLS 1.2+), Logs/Metrics/Traces (internal telemetry bus).

**Trust boundaries:** 3 — Internet / Cloud Platform / External AI Service.

### Expected Asset Inventory (summary)

| Asset | Sensitivity |
|-------|------------|
| Shopping Cart Contents | HIGH |
| Customer Account Identifiers | HIGH |
| Customer Payment Tokens | HIGH |
| API Credentials and Service Secrets | HIGH |
| AI Prompts (Cart Summarisation) | HIGH |
| AI-Generated Summaries | MEDIUM |
| Audit and Application Logs | MEDIUM |
| Application Configuration | MEDIUM |
| Order History | HIGH |
| Observability Telemetry | LOW |

Full inventory: 10 assets. See `artefacts/900-wide/00-assets.md`.

### Threats Identified

| ID | Element | STRIDE | Concrete Threat |
|----|---------|--------|----------------|
| THR-001 | External User | Spoofing | Token replay — stolen JWT gives full cart and payment token access before expiry |
| THR-002 | External User | Repudiation | Customer denies checkout action; no tamper-evident identity-bound audit event exists |
| THR-003 | cart-api | Tampering | Prompt injection via checkout notes field — adversarial text manipulates LLM to produce false pricing summary |
| THR-004 | cart-api | Information Disclosure | AI Gateway API key exfiltrated via unauthenticated framework debug endpoint |
| THR-005 | cart-api | Denial of Service | Authenticated attacker exhausts AI Gateway monthly quota via automated summarisation requests |
| THR-006 | cart-api | Elevation of Privilege | Overly broad Kubernetes service account RBAC allows cluster-wide Secret access after container compromise |
| THR-007 | HTTPS flow (User → CLB) | Information Disclosure | TLS downgrade via misconfigured cipher policy exposes tokens and cart data in transit |
| THR-008 | AI prompt flow (cart-api → Gateway) | Tampering | Disabled TLS verification allows MITM substitution of prompt content; ~3M prompts/month exfiltrated |
| THR-009 | Redis | Tampering | Unauthenticated Redis access allows any cluster pod to enumerate and overwrite all active session data |
| THR-010 | PostgreSQL | Information Disclosure | Missing row-level security; ORM query bug returns all customer orders under the single application role |
| THR-011 | Observability | Tampering | Compromised cart-api container writes crafted log entries to suppress evidence of intrusion |

Full catalogue: 11 threats. See `artefacts/900-wide/01-threats.md`.

### Risk Distribution

| Severity | Count | Risk IDs |
|----------|-------|---------|
| Critical | 3 | RSK-001 (token replay), RSK-003 (prompt injection), RSK-009 (unauthenticated Redis) |
| High | 3 | RSK-004 (API key exfiltration), RSK-008 (disabled TLS), RSK-010 (PostgreSQL RLS) |
| Medium | 4 | RSK-002, RSK-005, RSK-006, RSK-007 |
| Low | 1 | RSK-011 |

Full register: 11 risks. See `artefacts/900-wide/02-risk-register.md`.

### Top Critical Risk and Blast Radius

**RSK-009 — Unauthenticated Redis Access** is the highest-priority risk. Unlike the other Critical risks, it requires no prior authentication — any pod in the Kubernetes cluster can connect to Redis on TCP 6379 and enumerate, read, or overwrite all active session keys.

**Blast radius:**
- Data exposed: all active cart contents, customer identifiers, and payment token references for every concurrent user
- Systems affected: 5 (Redis, cart-api, PostgreSQL, Cloud Load Balancer, Enterprise AI Gateway)
- User scope: entire concurrent active population across the 22-country deployment
- Financial exposure: cart price manipulation, payment token misuse, AI Gateway quota abuse, multi-jurisdiction regulatory fines

### Typical Recommendations (priority order)

**Immediate — before production promotion:**

1. **Redis authentication and ACL** — Enable `requirepass` with a secrets-manager-injected password. Apply ACL restricting cart-api to required commands only (`GET`, `SET`, `DEL`, `EXPIRE`); deny `KEYS`, `FLUSHALL`, `CONFIG`.
2. **Kubernetes NetworkPolicy** — Restrict Redis ingress (TCP 6379) to cart-api pods only, by label selector. Block all other namespaces.
3. **Prompt injection mitigation** — Isolate user-supplied text in a structurally separate prompt section. Add output validation to detect anomalous LLM responses before rendering to the customer.
4. **Token expiry and revocation** — Enforce ≤ 15-minute access token TTL. Implement real-time revocation propagation.

**Within current sprint:**

5. **PostgreSQL Row-Level Security** — Enable RLS on the cart and orders tables. Scope visibility to the owning customer identifier at the database layer.
6. **TLS verification enforcement** — Enforce TLS certificate verification on all outbound HTTP clients. Add a startup check that fails the pod readiness probe if verification is disabled.
7. **Debug endpoint closure** — Disable or authenticate all management and diagnostic endpoints in production builds.

**Within 30 days:**

8. **RBAC least privilege** — Scope the cart-api Kubernetes service account to no API permissions. Disable service account token auto-mounting.
9. **Per-user AI rate limiting** — Implement application-layer rate limiting on the summarisation endpoint. Cache summaries in Redis keyed by cart content hash.
10. **TLS policy enforcement** — Pin the Cloud Load Balancer TLS policy to TLS 1.2+ with AEAD ciphers only.

**Hardening backlog:**

11. **Append-only log store** — Forward audit-critical events to an immutable log destination with object-lock enabled.

Full mitigation strategy for RSK-009: see `artefacts/900-wide/03-mitigation.md`.  
Control evidence pack: see `artefacts/900-wide/04-evidence.md`.

---

## Comparing the Three Examples

| Characteristic | Example 1 (REST API) | Example 2 (Kubernetes) | Example 3 (LLM Checkout) |
|---|---|---|---|
| Trust boundaries | 2 | 3 | 3 |
| Key threat class | Information Disclosure (IDOR) | Tampering (Redis, RBAC) | Tampering + AI-specific |
| Top risk driver | Missing database-layer isolation | Unauthenticated data store | Unauthenticated data store + prompt injection |
| AI-specific threats | None | None | LLM01, LLM05, LLM07, LLM10 |
| RBAC concern | Cloud IAM over-privilege | Kubernetes RBAC over-privilege | Kubernetes RBAC over-privilege |
| Audit concern | Missing per-request audit events | Missing per-caller attribution | Both + log manipulation |
| Primary mitigation | RLS + parameterised queries | Redis auth + RBAC scoping | Redis auth + NetworkPolicy + prompt isolation |

### Pattern Observations

**Unauthenticated data stores** appear as a top risk in both Example 2 and Example 3. Redis deployed in Kubernetes without authentication is a recurring, high-impact misconfiguration that requires no exploit sophistication — any pod in the cluster is sufficient.

**Database-layer isolation** (Row-Level Security, least-privilege database roles) appears in all three examples. Application-layer tenant scoping is necessary but not sufficient; a database-layer backstop is required to contain the blast radius of any query construction bug.

**RBAC over-privilege** appears in all three examples in different forms (cloud IAM, Kubernetes service accounts). The principle of least privilege applied to the service account running the application is a universal hardening baseline, not a Kubernetes-specific concern.

**AI integration** introduces a structurally distinct threat surface (Examples 3 only). Prompt injection, quota exhaustion, and prompt leakage are not variations of existing web application threats — they require dedicated input isolation and output validation controls. Adding an LLM integration to a service that is otherwise well-hardened is not a minor change.
