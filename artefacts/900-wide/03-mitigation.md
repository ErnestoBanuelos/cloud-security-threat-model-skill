# Mitigation Strategy — RSK-009

**Service:** cart-api  
**Classification:** Security Artefact  
**Artefact ID:** 03-mitigation  
**Status:** Baseline  
**Last Reviewed:** 2026-07-20  
**Preceding Artefacts:** 00-dfd · 00-assets · 01-threats · 02-risk-register

---

## Executive Summary

This document defines the mitigation strategy for **RSK-009** — the highest-priority Critical risk in the cart-api risk register. RSK-009 describes unauthenticated access to the Redis session cache from within the Kubernetes cluster, enabling any compromised pod to enumerate, read, and overwrite active cart sessions for the entire concurrent user population without requiring prior authentication.

The strategy applies **Defense-in-Depth** across three independent control classes:

1. **Preventive** — Redis authentication and network access restriction, eliminating the two independent paths through which the attack can be executed.
2. **Detective** — Redis command audit logging and anomaly alerting, bounding the exploitation window for any residual exposure that persists after preventive controls are applied.
3. **Responsive** — Automated session invalidation and incident escalation, limiting the persistence and customer-visible impact of tampered cache entries if detection fires.

No single control is sufficient in isolation. The three controls are designed to be independent — failure of any one does not remove the protection provided by the remaining two.

The document closes with a formal Residual Risk Acceptance Contract, which records the risk owner, approval authority, and conditions under which the accepted residual risk must be re-evaluated.

---

## Selected Risk

The following values are copied directly from 02-risk-register.md without modification.

| Field | Value |
|-------|-------|
| **Risk ID** | RSK-009 |
| **Threat ID** | THR-009 |
| **Affected Element** | Redis (Data Store) |
| **STRIDE Category** | Tampering |
| **Severity** | Critical |
| **Likelihood** | High |
| **Impact** | High |
| **Threat Summary** | The Redis session cache is reachable within the Kubernetes cluster without authentication; any compromised pod can enumerate all active session keys, read cart contents for every concurrent user, and overwrite cached cart data to manipulate prices, quantities, or discount codes before cart-api reads them on the next cache hit. |

### Blast Radius Summary (from 02-risk-register.md)

- **Data exposed:** All active customer cart contents (AST-001), customer account identifiers (AST-002), and payment token references (AST-003) for every concurrent session.
- **Systems affected:** 5 — Redis, cart-api, PostgreSQL, Cloud Load Balancer, Enterprise AI Gateway.
- **Affected users:** The entire concurrent active user population across the 22-country deployment at the moment of exploitation; no per-customer access boundary exists at the Redis layer.
- **Financial exposure:** Cart price manipulation, payment token misuse, potential AI Gateway quota abuse, multi-jurisdiction regulatory penalties, and incident response costs.
- **Operational exposure:** Cart data corruption causing checkout failures, extended detection window if log manipulation is chained, simultaneous breach notification obligations across multiple jurisdictions.

---

## Defense-in-Depth Controls

### Why One Control Is Insufficient

A single control applied to RSK-009 leaves material residual exposure regardless of which control is chosen:

- **Redis authentication alone** removes unauthenticated access but does not prevent a pod that has legitimately obtained the Redis password (e.g., through RSK-004 credential exfiltration) from connecting. Nor does it provide any signal when an anomalous connection attempt occurs.
- **Kubernetes NetworkPolicy alone** restricts the network path but is only as strong as the cluster's network plugin and policy enforcement. A misconfigured policy, a policy regression introduced during a routine deployment, or a network plugin vulnerability could silently re-open access. NetworkPolicy also provides no protection against access from an already-authorised source (e.g., a compromised cart-api pod).
- **Audit logging alone** is a detective control: it identifies exploitation after it has occurred but does nothing to prevent access or bound the window during which tampered data persists in the cache and is served to customers.

The three controls are therefore complementary by design:

| Layer | Addresses | Does Not Address |
|-------|-----------|-----------------|
| Preventive — Redis auth + ACL | Unauthenticated access; command-scope overreach | Network-path bypass; access from authorised-but-compromised pod |
| Preventive — NetworkPolicy | Network reachability from unauthorised pods | Access from authorised source (cart-api pod) if compromised |
| Detective — Audit logging + alerting | Silent exploitation window; post-incident forensics | Prevention of access; tampered entries already served |
| Responsive — Session invalidation | Persistence of tampered cache entries; customer impact window | Preventing the initial read of tampered data before detection fires |

The overlap between layers is intentional: each control provides protection that the others cannot, and together they reduce the probability of a successful, undetected, persistent attack to a level below the current Critical baseline.

---

### Control 1 — Preventive: Redis Access Restriction

| Field | Value |
|-------|-------|
| **Control Name** | Redis Authentication, ACL Enforcement, and Kubernetes NetworkPolicy |
| **Control Class** | Preventive |
| **Implementation Priority** | Critical |
| **Implementation Owner** | Jordan Kim — Platform Engineer |
| **Target Completion Date** | 2026-07-27 |
| **Expected Residual Risk Reduction** | Eliminates the unauthenticated-access vector and the lateral-movement path from unauthorised cluster pods; reduces Likelihood from High to Low for network-originating attacks. |

#### Description

This control applies access restriction at two independent layers — the Redis data store itself, and the Kubernetes network fabric — so that neither layer alone is a single point of failure.

**Layer A: Redis Authentication and ACL Configuration**

Enable Redis `requirepass` with a strong, randomly generated password (minimum 32 characters, stored in the platform secrets manager and injected at pod startup via a Kubernetes Secret backed by an external vault). This ensures that any connection to Redis must present valid credentials before any command is accepted.

In addition, configure a Redis ACL entry for the cart-api service account that restricts the permitted command set to the minimum required for session cache operation. Specifically:

- **Permit:** `GET`, `SET`, `DEL`, `EXPIRE`, `TTL`, `EXISTS`, `SCAN` (with cursor-based iteration only)
- **Deny:** `KEYS` (full keyspace enumeration), `FLUSHDB`, `FLUSHALL`, `CONFIG`, `DEBUG`, `MONITOR`, `SLAVEOF`, `REPLICAOF`

This ACL constraint means that even if the cart-api service account credentials are compromised, an attacker using those credentials cannot enumerate the full keyspace in a single operation or destroy all session data.

**Layer B: Kubernetes NetworkPolicy**

Apply an ingress NetworkPolicy to the Redis pod that restricts inbound TCP connections on port 6379 to only the cart-api pods, identified by their pod label selector within the designated namespace. All other pods — including those in other namespaces and workloads within the same namespace that are not cart-api — must be denied at the network layer before a connection can be attempted.

```yaml
# Illustrative NetworkPolicy — exact labels must match deployment configuration
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: redis-allow-cart-api-only
  namespace: cart
spec:
  podSelector:
    matchLabels:
      app: redis
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: cart-api
      ports:
        - protocol: TCP
          port: 6379
```

The NetworkPolicy and Redis authentication are applied as a pair in the same deployment change. Applying NetworkPolicy without Redis authentication leaves the service open to compromise from any future pod that is legitimately scheduled with the `app: cart-api` label, including attacker-controlled pods if RBAC and admission controls are insufficient. Applying Redis authentication without NetworkPolicy leaves the service reachable for brute-force or credential-stuffing attacks from within the cluster.

#### Threat Property Addressed

The root attack property for RSK-009 is **unauthorised write access to a shared data store with no authentication or network boundary**. This control directly removes that property by:

1. Requiring credentials for every connection, making unauthenticated enumeration and modification impossible.
2. Restricting the network surface so that only the legitimate application process can reach the store, reducing the pool of potential attackers from every pod in the cluster to only a compromised cart-api pod.

#### Why This Control Matches the STRIDE Tampering Category

Tampering requires the ability to modify data. In RSK-009, the ability to tamper with Redis session keys is entirely contingent on being able to connect to Redis and execute write commands. This control removes the connection (NetworkPolicy) and the command execution capability (authentication + ACL) simultaneously, targeting the attack's preconditions rather than its consequences.

---

### Control 2 — Detective: Redis Command Audit Logging and Anomaly Alerting

| Field | Value |
|-------|-------|
| **Control Name** | Redis Command Audit Logging and Enumeration Anomaly Alerting |
| **Control Class** | Detective |
| **Implementation Priority** | High |
| **Implementation Owner** | Alex Morgan — Platform Security Lead |
| **Target Completion Date** | 2026-08-03 |
| **Expected Residual Risk Reduction** | Reduces mean time to detect exploitation from unbounded (currently undetectable) to minutes via alert-triggered response; bounds the window during which tampered cache entries persist undetected. |

#### Description

Even after the preventive controls in Control 1 are applied, a residual detection gap remains: if the cart-api pod itself is compromised, its Redis credentials are legitimately available to the attacker, and Redis authentication will not prevent access. Without audit logging, an attacker operating through a compromised cart-api pod can read and modify session data indefinitely with no observable signal.

This control enables structured logging of Redis command activity and routes it to the Observability platform for real-time anomaly detection.

**Redis Slow Log and Command Logging**

Enable Redis `slowlog` with a threshold of 0 milliseconds to capture all commands, or use the Redis `MONITOR` command output captured by a log forwarding agent (e.g., a sidecar container or a Redis-compatible audit proxy). Structured log records must include: timestamp, client IP and port, authenticated username, command name, and key pattern (where applicable, with value payloads redacted to prevent PII leakage into the log store).

Forward structured Redis command logs to the Observability platform alongside existing cart-api application logs.

**Anomaly Alert Rules**

Define the following alert conditions in the Observability platform's alerting engine:

| Alert | Trigger Condition | Severity |
|-------|------------------|----------|
| Redis keyspace enumeration | Any `KEYS` or `SCAN` command that returns more than 100 keys in a single operation within a 60-second window | High |
| Bulk session overwrite | More than 50 `SET` commands against distinct session keys within a 30-second window from a single client IP | High |
| Unauthenticated connection attempt | Any connection attempt to Redis port 6379 that fails authentication | Medium |
| Off-hours Redis write spike | `SET`/`DEL` command rate exceeding 3× the rolling 7-day average for the same hour-of-day window | Medium |
| Unknown client IP | Any connection to Redis from an IP address that is not in the known cart-api pod CIDR range | High |

All alerts must route to the on-call security channel and create a ticket in the incident management system with RSK-009 as the associated risk reference.

**Operational Constraint**

Redis `MONITOR` mode has a known performance impact at high command rates and must not be run continuously in production. The preferred approach is structured command logging via a dedicated audit proxy or a Redis module that supports selective command auditing without the overhead of MONITOR. If neither is available, sampling-based logging at 10% of commands is an acceptable interim measure provided the alert thresholds above are scaled accordingly. This assumption must be documented in the implementation plan and reviewed at the first post-implementation security review.

#### Threat Property Addressed

Tampering that is detected rapidly has a bounded impact window. Without this control, an attacker who has achieved access to Redis through a compromised cart-api pod could manipulate session data across an indefinite number of checkout sessions before any alert fires. This control converts an unbounded dwell-time scenario into a time-bounded incident by generating a signal within the first anomalous operation pattern.

#### Why This Control Matches the STRIDE Tampering Category

Tampering threats are uniquely dependent on dwell time: the longer modified data persists undetected, the greater the number of customers who receive corrupted cart summaries or incorrect prices. A detective control that fires on the first bulk write anomaly bounds the number of sessions affected. It also provides the forensic evidence needed to determine which session keys were modified and during which window — information essential for customer notification and remediation scoping.

---

### Control 3 — Responsive: Automated Session Invalidation and Incident Escalation

| Field | Value |
|-------|-------|
| **Control Name** | Automated Redis Session Invalidation and Incident Escalation Runbook |
| **Control Class** | Responsive |
| **Implementation Priority** | High |
| **Implementation Owner** | Casey Rivera — Site Reliability Engineer |
| **Target Completion Date** | 2026-08-10 |
| **Expected Residual Risk Reduction** | Reduces the customer-impact window of tampered cache entries from indefinite to ≤ 5 minutes after alert firing; ensures compromised session data is cleared before additional customers are affected. |

#### Description

When the anomaly alerts defined in Control 2 fire, the response must be immediate and automated for the highest-severity conditions. Manual response alone is insufficient given that tampered session data is served to customers on every cache hit — each second of delay corresponds to additional customers receiving manipulated cart summaries or incorrect pricing.

**Automated Response Pipeline**

Implement an automated response pipeline triggered by the High-severity Redis anomaly alerts defined in Control 2. The pipeline must execute the following steps in order, with a maximum end-to-end execution time of 5 minutes from alert trigger:

1. **Snapshot the Redis keyspace** — Export the current state of all `cart:*` keys to an append-only, tamper-evident object store for forensic preservation before any modifications are made.
2. **Flush the affected session namespace** — Execute a targeted `DEL` of all `cart:*` keys. This forces cart-api to re-populate session data from PostgreSQL on the next request, eliminating any tampered cache entries. Customers will experience a cache miss (slightly increased response latency) but will not receive corrupted data.
3. **Invalidate active JWTs** — Trigger a token revocation event in the identity provider to force re-authentication for all active sessions. This step ensures that if session tokens were read from Redis and are being replayed elsewhere (intersecting with RSK-001), those tokens are immediately invalidated.
4. **Isolate the Redis pod** — Apply an emergency NetworkPolicy that reduces the allowed ingress to zero connections until the incident is confirmed as contained. Cart-api will degrade to PostgreSQL-only mode during the isolation window.
5. **Page the on-call security engineer** — Escalate to a named on-call contact with a pre-populated incident record containing the alert type, time of first anomalous command, client IP, and the forensic snapshot reference.

**Incident Runbook**

Document a step-by-step incident runbook covering:

- How to confirm whether the alert is a true positive or a false positive (e.g., a legitimate bulk cache warm operation following a deployment).
- How to safely restore Redis from a known-clean state after isolation.
- How to assess which customer sessions were affected by examining the forensic snapshot against the audit log.
- Criteria and process for customer notification under applicable breach notification obligations across the 22-country deployment.
- Criteria for escalating to the Security Review Board and triggering the re-evaluation clauses in the Residual Risk Acceptance Contract below.

The runbook must be stored in the operational runbook repository, linked from the alert definition, and reviewed at each quarterly security review cycle.

**False-Positive Rate Management**

The automated flush-and-invalidate action has a direct customer-visible impact (forced re-authentication and a cache miss on the next request). To prevent false positives from degrading customer experience, the automated pipeline must require confirmation of at least two independent alert conditions firing within the same 5-minute window before executing steps 2–4. Step 1 (forensic snapshot) and step 5 (paging) execute on the first alert, regardless of confirmation.

#### Threat Property Addressed

A responsive control addresses the consequence of a successful attack rather than its preconditions. For RSK-009, the consequence is tampered session data persisting in the Redis cache and being served to customers. This control ensures that when tampering is detected, the tampered data is expunged before the next cache hit, bounding both the number of affected customers and the window of exposure.

#### Why This Control Matches the STRIDE Tampering Category

Tampering in a cache-layer data store has a naturally bounded impact if the cache can be invalidated quickly. This control exploits that property: by automating the cache flush as the primary response action, it converts a potentially unbounded data-integrity failure into a bounded service degradation event. The forensic snapshot taken in step 1 ensures that the response action does not destroy evidence, preserving the ability to scope the incident and satisfy breach notification requirements.

---

## Residual Risk Acceptance Contract

After all three controls are implemented and verified, a residual risk remains: an attacker who has compromised the cart-api container with full process-level access holds the Redis credentials in memory and can make authenticated Redis connections indistinguishable from legitimate cart-api traffic. The preventive controls cannot block this vector; the detective controls provide the only protection layer against it.

This contract formally records the acceptance of that residual risk.

---

**Risk Statement**

| Field | Detail |
|-------|--------|
| **Cause** | The cart-api process holds Redis credentials in its runtime environment; a compromise of the cart-api container grants an attacker authenticated Redis access that is identical in form to legitimate application traffic and cannot be blocked by authentication or NetworkPolicy controls alone. |
| **Threat Event** | A threat actor who has achieved code execution within the cart-api container uses the in-memory Redis credentials to read, modify, or delete active session keys, manipulating cart contents for concurrent users before the anomaly detection thresholds in Control 2 fire. |
| **Business Consequence** | Customers may receive manipulated cart summaries or incorrect pricing for a window of up to 5 minutes (the automated response SLA), affecting an unquantified subset of the concurrent session population; the incident triggers multi-jurisdiction breach notification obligations if session identifiers or payment token references are read. |
| **Named Risk Owner** | Sam Okafor — Engineering Manager, Backend Platform |
| **Expiry Date** | 2027-07-20 |
| **Re-evaluation Triggers** | This acceptance must be re-evaluated upon any of the following events: (1) A security incident or alert that fires any of the Control 2 anomaly rules; (2) Any change to the Redis deployment model (version upgrade, migration to a managed Redis service, or addition of a Redis cluster mode); (3) Any change to the Kubernetes network plugin or cluster network architecture that may affect NetworkPolicy enforcement; (4) Any new external exposure of the Kubernetes cluster control plane or Redis port; (5) Discovery of a critical vulnerability in Redis or the Kubernetes network plugin that affects authentication or network isolation; (6) Expansion of the deployment to additional countries beyond the current 22 beyond what is documented in 00-assets.md. |
| **Approver** | Morgan Patel — Security Review Board Chair |

---

## Residual Risk Discussion

### Remaining Residual Exposure

After all three controls are implemented, the following residual exposure remains:

**Primary residual vector:** An attacker with code execution inside the cart-api container. At that point, Redis authentication credentials are accessible in the process environment, NetworkPolicy permits the connection, and the attacker's Redis commands are structurally identical to those of the legitimate application. The only protection at this stage is the anomaly detection in Control 2 (which fires on volume and pattern anomalies, not on the content of individual legitimate-looking commands) and the responsive pipeline in Control 3 (which bounds the time window but cannot prevent the initial tampered reads).

**Secondary residual vector:** A Redis ACL misconfiguration or credential rotation failure that silently reverts the Redis password to an empty string or a default value. This is mitigated by including a startup validation check in cart-api that refuses to connect to Redis unless authentication is confirmed to be required by the server, and by including Redis authentication status in the Observability platform's health monitoring.

**Quantified residual likelihood (post-control):** The likelihood of exploitation via the primary residual vector is assessed as Low — it now requires prior remote code execution within cart-api, which is a high-bar precondition. The overall post-control severity is therefore reduced from **Critical (High × High)** to **Medium (Low × High)** under the scoring model defined in 02-risk-register.md. This assessment is contingent on all three controls being implemented, verified, and maintained.

### Operational Impact of the Controls

| Control | Operational Impact |
|---------|-------------------|
| Redis authentication | Zero customer-visible impact. A one-time operational effort to rotate the Redis password and update the secrets manager entry; cart-api pods must be restarted to pick up the new credentials. |
| Kubernetes NetworkPolicy | Zero customer-visible impact during normal operation. Introduces a risk of service disruption during future deployments if new pods require Redis access and are not included in the NetworkPolicy selector — this must be explicitly tested in the CI/CD pipeline. |
| Audit logging | Marginal performance overhead depending on logging implementation. If Redis MONITOR is used, production throughput may be reduced under high command rates; sampling or a purpose-built audit proxy is preferred. No customer-visible impact. |
| Automated session invalidation | Customer-visible: forces re-authentication and a cache miss on trigger. Scoped to true-positive alert confirmations only; false-positive guard (two corroborating signals within 5 minutes) limits unnecessary customer disruption. |

### Monitoring Requirements

The following monitoring conditions must be active and verified before RSK-009 is considered mitigated:

| Requirement | Verification Method |
|-------------|-------------------|
| Redis `requirepass` is enabled | Automated startup check in cart-api that fails the pod readiness probe if the server responds to an unauthenticated `PING` |
| Redis ACL for cart-api service account is active | Daily automated test that confirms the `KEYS *` command is rejected for the cart-api ACL entry |
| NetworkPolicy is in force | Weekly automated connectivity test that confirms a test pod outside the cart-api namespace cannot reach Redis port 6379 |
| Anomaly alert rules are active | Monthly alert rule validation run in the Observability platform confirming all five alert definitions are in-force and routed to the correct channel |
| Automated response pipeline is functional | Quarterly game-day exercise simulating a bulk Redis write anomaly and confirming the pipeline executes within the 5-minute SLA |

---

## Implementation Timeline

| Step | Control | Owner | Target Date | Status |
|------|---------|-------|-------------|--------|
| 1 | Enable Redis `requirepass` and inject password via secrets manager | Jordan Kim — Platform Engineer | 2026-07-27 | Pending |
| 2 | Define and apply Redis ACL for cart-api service account | Jordan Kim — Platform Engineer | 2026-07-27 | Pending |
| 3 | Apply Kubernetes NetworkPolicy restricting Redis ingress to cart-api pods | Jordan Kim — Platform Engineer | 2026-07-27 | Pending |
| 4 | Add cart-api startup validation check for Redis authentication enforcement | Jordan Kim — Platform Engineer | 2026-07-27 | Pending |
| 5 | Enable structured Redis command audit logging and forward to Observability | Alex Morgan — Platform Security Lead | 2026-08-03 | Pending |
| 6 | Define and activate the five anomaly alert rules in the Observability platform | Alex Morgan — Platform Security Lead | 2026-08-03 | Pending |
| 7 | Implement automated session invalidation pipeline | Casey Rivera — Site Reliability Engineer | 2026-08-10 | Pending |
| 8 | Write and publish incident response runbook | Casey Rivera — Site Reliability Engineer | 2026-08-10 | Pending |
| 9 | Execute post-implementation verification (connectivity test, ACL test, alert validation) | Alex Morgan — Platform Security Lead | 2026-08-14 | Pending |
| 10 | Re-score RSK-009 in risk register and update status to Mitigated (Residual) | Sam Okafor — Engineering Manager, Backend Platform | 2026-08-17 | Pending |

All steps in the preventive tier (1–4) must be completed and verified before the service is promoted to any environment that is accessible from the public internet.

---

## Observations

**O-1 — Control ordering matters for the deployment window**  
Steps 1–4 (preventive controls) must be applied as a single atomic deployment change, not incrementally. Applying the Kubernetes NetworkPolicy before Redis authentication is enabled could cause a brief window in which cart-api cannot connect to Redis if the NetworkPolicy selector is misconfigured. Applying Redis authentication before the NetworkPolicy has the inverse issue. The recommended order is: (a) update the secrets manager with the new Redis password, (b) apply the NetworkPolicy, (c) enable `requirepass` on Redis, (d) restart cart-api pods. This sequence ensures Redis authentication is active before cart-api pods attempt reconnection.

**O-2 — The preventive controls for RSK-009 partially mitigate RSK-004**  
The Kubernetes NetworkPolicy applied in Control 1 (Layer B) restricts intra-cluster access to Redis port 6379. This is the same network isolation recommended for RSK-004 (AI Gateway API key exfiltration). While RSK-004 requires separate remediation, the NetworkPolicy baseline established here reduces the pool of pods from which RSK-004's debug endpoint attack can be launched.

**O-3 — Redis ACL command restriction complements RSK-005**  
The ACL entry that denies `FLUSHALL` and `FLUSHDB` to the cart-api service account also limits the blast radius of RSK-005 (quota exhaustion) in the event that a compromised pod attempts to destroy the summary cache to force full AI Gateway re-queries.

**O-4 — Automated session invalidation must be tested before reliance**  
The 5-minute response SLA for Control 3 is only achievable if the pipeline has been exercised end-to-end in a staging environment before production deployment. A game-day exercise that simulates the full alert-to-flush sequence should be a mandatory sign-off criterion before the control is recorded as active.

**O-5 — Residual risk re-scoring is a formal obligation**  
The Residual Risk Acceptance Contract above records an expiry date of 2027-07-20. The risk register (02-risk-register.md) records inherent risk. Once all controls are verified as implemented, RSK-009 must be re-scored as residual risk in the risk register and the change recorded in that document's revision history. The present document should be updated at the same time to record implementation status.

---

## Assumptions

| ID | Assumption |
|----|-----------|
| A-1 | The Kubernetes cluster uses a network plugin that supports and enforces NetworkPolicy resources (e.g., Calico, Cilium, or equivalent). If the cluster uses a network plugin that does not enforce NetworkPolicy, Control 1 Layer B provides no protection and must be replaced with an alternative network isolation mechanism. |
| A-2 | The platform secrets manager is already provisioned and capable of injecting secrets into Kubernetes pods at startup. If this infrastructure does not exist, its provisioning is a prerequisite to Control 1 and is out of scope for this document. |
| A-3 | Redis is deployed as a single-instance or primary-replica cluster within the Kubernetes namespace. If Redis is replaced with a managed cloud Redis service (e.g., ElastiCache, Cloud Memorystore), the authentication and ACL configuration steps apply but the NetworkPolicy steps must be replaced with equivalent VPC security group or private endpoint controls. |
| A-4 | The Observability platform can ingest structured log records from Redis command logging and supports alerting rule definitions. The specific implementation of the alert rules in step 6 is Observability-platform-dependent and must be adapted by the implementation owner. |
| A-5 | The automated session invalidation pipeline (Control 3) has access to the identity provider's token revocation API. If the identity provider does not support programmatic token revocation, step 3 of the pipeline (JWT invalidation) must be replaced with a short-expiry enforcement mechanism (reducing token TTL to ≤ 5 minutes). |
| A-6 | Residual risk is assessed assuming all three controls are implemented and verified. If any control is deferred or partially implemented, the residual risk assessment must be revisited and the Residual Risk Acceptance Contract must not be signed until the scope of partial implementation is formally acknowledged by the approver. |

---

## Revision History

| Version | Date | Change |
|---------|------|--------|
| 0.1 | 2026-07-20 | Initial baseline — Defense-in-Depth strategy for RSK-009 |
