# Evidence Pack — Secret Detection Control

**Service:** cart-api  
**Classification:** Security Artefact  
**Artefact ID:** 04-evidence  
**Status:** Baseline  
**Last Reviewed:** 2026-07-20  
**Preceding Artefacts:** 00-dfd · 00-assets · 01-threats · 02-risk-register · 03-mitigation

---

## Executive Summary

This evidence pack documents the implementation of a CI-based secret detection control using [Gitleaks](https://github.com/gitleaks/gitleaks). The control scans every push and pull request to this repository for credential patterns — API keys, connection strings, and access tokens — and fails the CI pipeline if any unallowlisted secret is detected.

The control directly addresses the attack precondition that enables **RSK-004** (AI Gateway API key exfiltration) and contributes a preventive layer to **RSK-008** (disabled TLS verification via misconfigured application configuration): both threats depend on secrets or security-relevant configuration values reaching production through the repository. It also reduces the likelihood of the RSK-009 (Unauthenticated Redis Access) residual vector described in 03-mitigation.md, because a Redis password or database connection string committed inadvertently to the repository would be detected and blocked before it could be read by an attacker.

Three files were added to the repository:

| File | Purpose |
|------|---------|
| `.gitleaks.toml` | Gitleaks configuration — extends the upstream default ruleset; allowlists the demonstration artefact path |
| `.github/workflows/security.yml` | GitHub Actions workflow — runs Gitleaks on every push and pull request |
| `test-secret.txt` | Demonstration artefact — contains syntactically valid but entirely fake AWS credentials to verify detection behaviour |

---

## Control Identity

| Field | Value |
|-------|-------|
| **Control Name** | CI Secret Detection — Gitleaks |
| **Purpose** | Prevent credentials, API keys, and connection strings from being committed to the repository and propagated into build artefacts, container images, or deployed environments |
| **Control Type** | Preventive |
| **Framework Mapping — SOC 2** | CC6.1 — Logical and Physical Access Controls: the organisation implements controls to prevent unauthorised access to information assets; secret scanning prevents credentials from becoming accessible via version control history |
| **Framework Mapping — ISO 27001 Annex A** | A.8.12 (Data Leakage Prevention): technical measures are applied to detect and prevent the transmission of sensitive information through unauthorised channels; A.8.25 (Secure Development Life Cycle): security is integrated into the software development process through automated pipeline checks |
| **Scope** | All branches and all pull requests in this repository; scans the full commit history on each run (`fetch-depth: 0`) |
| **Owner** | Alex Morgan — Platform Security Lead |

---

## Implementation

### Files Added

#### `.gitleaks.toml`

Located at the repository root. This file configures Gitleaks by extending the upstream default ruleset (`useDefault = true`), which includes patterns for over 150 secret types including AWS keys, GCP service account credentials, database URLs, bearer tokens, and private keys.

A single allowlist entry permits `test-secret.txt`. This allowlist exists exclusively so that the demonstration artefact does not cause the repository's own CI pipeline to fail on every push. The entry must be removed — and the demonstration file deleted — before this repository structure is used as a template for an application source repository.

No custom rules are added. The default ruleset is the appropriate starting point for a repository of this type; custom rules should be added only when the default ruleset generates persistent false positives on domain-specific patterns.

#### `.github/workflows/security.yml`

Located at `.github/workflows/security.yml`. The workflow defines a single job (`gitleaks`) that:

1. Checks out the repository with full commit history (`fetch-depth: 0`). Full history is required so that Gitleaks can scan every commit in a push event, not only the most recent snapshot. A secret committed and then overwritten in a subsequent commit remains in the repository history and must be detected.
2. Runs the official `gitleaks/gitleaks-action@v2` action. This action reads `.gitleaks.toml` from the repository root automatically.
3. Exits with a non-zero status code if any unallowlisted secret is detected, causing the workflow check to fail. GitHub branch protection rules can be configured to require this check to pass before a pull request can be merged.

The workflow is triggered on:
- `push` to any branch
- `pull_request` targeting any branch

The `permissions` block restricts the workflow to `contents: read`, following the principle of least privilege for GitHub Actions tokens.

#### `test-secret.txt`

Located at the repository root. Contains two fake AWS credential values:

- `AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE`
- `AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`

These values match the AWS key patterns defined in the Gitleaks default ruleset. They are not real credentials; they cannot authenticate to any AWS service. They are present only to provide a reproducible demonstration of Gitleaks detection behaviour. The file is covered by the `.gitleaks.toml` allowlist so that the repository's own CI pipeline is not blocked.

The file contains a detailed header explaining its purpose, the warning against copying it to other repositories, and step-by-step reproduction instructions.

### How the Control Works

On every push or pull request, GitHub Actions starts the `gitleaks` job on an `ubuntu-latest` runner. The full repository history is checked out. Gitleaks loads `.gitleaks.toml`, builds the combined ruleset (upstream defaults merged with the repository-level allowlist), and scans every file and every commit in the event's scope for patterns that match any rule.

If a match is found that is not covered by the allowlist:

- Gitleaks exits with code 1.
- The GitHub Actions step reports a failure.
- The workflow check is marked as failed.
- If branch protection is configured to require the `Detect Secrets (Gitleaks)` check, the pull request cannot be merged until the finding is resolved.

If no unallowlisted match is found:

- Gitleaks exits with code 0.
- The workflow check is marked as passed.

### Why This Control Mitigates the Identified Threat

The threat chain for RSK-004 (AI Gateway API key exfiltration via debug endpoint) requires the API key to be present in the cart-api process environment. The most common route by which secrets enter the process environment in a Kubernetes deployment is through ConfigMaps or environment variable definitions that were committed to the application repository and subsequently applied to the cluster.

By scanning every commit before it enters the main branch, this control intercepts the most common vector through which credentials reach the deployment pipeline. It does not replace secrets manager injection (which remains the required runtime control), but it provides an independent preventive layer that catches developer errors — such as accidentally committing a `.env` file or hardcoding a connection string — before they propagate downstream.

The control also reduces the residual risk documented in 03-mitigation.md. The primary residual vector for RSK-009 is a cart-api container compromise in which the Redis password is extracted from the process environment. If that password was previously committed to the repository and the repository history is accessible, an attacker who reads the history can recover the credential without requiring process-level access. Secret scanning prevents the password from entering the history in the first place.

---

## Bypass Test

### Test Objective

Confirm that Gitleaks correctly detects the AWS credential patterns in `test-secret.txt` when the allowlist is not applied, and correctly suppresses the finding when the allowlist is applied. This demonstrates both that the detection rule fires and that the allowlist mechanism works as intended.

### Test File

`test-secret.txt` — contains `AKIAIOSFODNN7EXAMPLE` (AWS Access Key ID pattern) and `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY` (AWS Secret Access Key pattern).

### Commands to Reproduce

**Prerequisite:** Install Gitleaks. Binary releases are available at https://github.com/gitleaks/gitleaks/releases. The version used should match the version bundled with `gitleaks/gitleaks-action@v2` at the time of implementation.

**Test 1 — Confirm detection fires without the allowlist:**

```sh
# Copy the demonstration file to a path outside the allowlist
cp test-secret.txt /tmp/cart-api-leaked-config.txt

# Run Gitleaks against the temporary directory, without the repository allowlist
gitleaks detect --source /tmp --no-git

# Expected: Gitleaks exits with code 1 and reports findings for
# aws-access-token and aws-secret-access-key rule IDs.
# The exit code can be confirmed with:
echo "Exit code: $?"
```

**Test 2 — Confirm the allowlist suppresses the finding in this repository:**

```sh
# Run Gitleaks from the repository root with the repository configuration
gitleaks detect --source . --config .gitleaks.toml

# Expected: Gitleaks exits with code 0 because test-secret.txt is
# explicitly permitted in the allowlist paths.
# The exit code can be confirmed with:
echo "Exit code: $?"
```

**Test 3 — Confirm full history scan mode (mirrors CI behaviour):**

```sh
# Run Gitleaks in git log scan mode (scans all commits, not just working tree)
# This mirrors the behaviour of the GitHub Actions workflow with fetch-depth: 0
gitleaks detect --source . --config .gitleaks.toml --log-opts="HEAD"

# Expected: Exits with code 0 if test-secret.txt has not been modified
# since the allowlist was applied.
echo "Exit code: $?"
```

### Expected Result

| Test | Expected Exit Code | Expected Behaviour |
|------|-------------------|-------------------|
| Test 1 — no allowlist | 1 | Gitleaks reports findings for both AWS key patterns |
| Test 2 — with allowlist | 0 | Gitleaks suppresses findings for `test-secret.txt`; no other findings |
| Test 3 — full history scan | 0 | Gitleaks scans full commit history; `test-secret.txt` allowlisted throughout |

### Observed Result

_The commands above have not been executed in a live environment at the time this document was written. The expected results are derived from the Gitleaks documentation and the known behaviour of the AWS credential patterns included in the Gitleaks default ruleset. To record observed results, execute the commands above in an environment with Gitleaks installed and append the actual exit codes and terminal output to this section._

_The GitHub Actions workflow will produce observable results on the first push to the remote repository. The workflow run log at `.github/workflows/security.yml` will record the Gitleaks output for each triggered event. Those logs should be linked here once the first workflow run completes._

---

## Monitoring

> **Design Intent** — The monitoring capabilities described in this section are not yet implemented. They represent the intended operational state once the repository is connected to a CI/CD observability platform.

### Alert

**Design intent:** Configure a GitHub Actions workflow status notification to the engineering security channel whenever the `Detect Secrets (Gitleaks)` check fails. Failure of this check on a pull request indicates that a potential credential has been committed and requires immediate triage.

### Owner

Alex Morgan — Platform Security Lead

### Threshold

Any single Gitleaks finding that is not covered by an allowlist entry constitutes a threshold breach and must be triaged within one business day. There is no acceptable tolerance level; all findings are treated as requiring investigation until confirmed as a false positive.

### Future Dashboard

**Design intent:** In a mature implementation, the following operational visibility would be provided:

| Metric | Source | Purpose |
|--------|--------|---------|
| Weekly scan pass/fail rate | GitHub Actions API | Track trend of secret detection events over time |
| Count of allowlist entries | `.gitleaks.toml` | Alert on growth of the allowlist, which may indicate suppression of real findings |
| Time-to-triage for failed checks | Issue tracker | Measure responsiveness to detection events |
| Gitleaks rule version in use | Workflow pin | Ensure the ruleset is kept up to date with new secret patterns |

These metrics are not yet collected. They should be implemented as part of the broader Observability platform onboarding described in 02-risk-register.md (RSK-004 and RSK-009 monitoring requirements).

---

## Audit Trail

### Workflow File Location

`.github/workflows/security.yml` — version-controlled in this repository. Every change to the workflow definition is recorded in git history with author, timestamp, and commit message. The workflow file is subject to the same code-review process as application code.

### Log Location

**Design intent:** GitHub Actions workflow run logs are accessible at:

```
https://github.com/<org>/<repo>/actions/workflows/security.yml
```

Each run produces a structured log containing the Gitleaks command output, including any findings, the exit code, and the runner environment details. Logs are retained by GitHub for 90 days by default.

_The exact URL will be available once the repository is pushed to GitHub and the first workflow run completes._

### Evidence Location

| Artefact | Location |
|----------|----------|
| Gitleaks configuration | `.gitleaks.toml` (repository root) |
| Workflow definition | `.github/workflows/security.yml` |
| Demonstration test file | `test-secret.txt` (repository root) |
| This evidence pack | `artefacts/900-wide/04-evidence.md` |

### Retention Recommendation

GitHub Actions logs should be retained for a minimum of 90 days (GitHub default). For compliance purposes, workflow run outcomes (pass/fail, timestamp, commit SHA, triggered by) should be exported to the Observability platform's append-only audit log store on a daily basis and retained for a minimum of 12 months, consistent with the audit log retention requirement in 00-assets.md (AST-007, Assumption A-3).

### Access Control

**Design intent:** Access to the GitHub Actions workflow run logs and to the ability to modify `.gitleaks.toml` should be restricted:

- Workflow run logs: readable by all repository collaborators; no modification is possible (GitHub-managed immutability).
- `.gitleaks.toml` modifications: must require a pull request with at least one approving review from a member of the platform security team. Direct push to the default branch must be prohibited by branch protection rules.
- Allowlist additions: any addition to the `paths` or `regexes` allowlist in `.gitleaks.toml` must be approved by Alex Morgan — Platform Security Lead or equivalent role before merge.

### Immutability

GitHub Actions workflow run logs are append-only and cannot be modified after a run completes. They can be deleted by repository administrators. **Design intent:** Exporting run outcomes to an immutable log store (object storage with object-lock) provides a tamper-evident record that survives repository deletion or log purge actions.

---

## Residual Risk

This control reduces but does not eliminate the risk of secrets reaching the deployment environment. The following residual exposure remains after the control is applied:

**Residual vector 1 — Secrets not matched by the ruleset.** Gitleaks detects patterns it has rules for. A novel secret format, a custom internal token scheme, or an obfuscated credential (e.g., base64-encoded, split across lines, or stored in a binary file) may not match any default rule and will pass undetected. Custom rules must be added as new secret formats are introduced.

**Residual vector 2 — Secrets injected outside the repository.** This control only scans files and commits within the git repository. Secrets injected into the environment through external CI variables, cloud provider metadata services, or operator-applied Kubernetes Secrets are outside its scope. The secrets manager controls defined in 03-mitigation.md (Control 1) address this vector independently.

**Residual vector 3 — Repository history before control adoption.** If secrets were committed to the repository before this workflow was introduced, they remain in the git history and are not retroactively remediated by this control. A one-time `gitleaks detect --source . --log-opts="--all"` scan of the full history should be performed and any findings addressed (credential rotation and history rewriting or repository replacement) before the repository is considered clean.

**Residual vector 4 — Allowlist abuse.** The allowlist in `.gitleaks.toml` is a suppression mechanism. If allowlist entries are added carelessly or under time pressure, real secrets may be suppressed. The access control requirement for allowlist modifications (Alex Morgan — Platform Security Lead approval) is designed to prevent this; it is a design intent until branch protection is configured.

**Residual risk owner:** Sam Okafor — Engineering Manager, Backend Platform, as recorded in the Residual Risk Acceptance Contract in 03-mitigation.md.

The residual vectors above are consistent with the residual risk statement in 03-mitigation.md, which acknowledges that the primary residual exposure for RSK-009 is a cart-api container compromise in which in-memory credentials are extracted. Secret scanning is a complementary preventive control that reduces the probability of credentials entering the environment through the repository pipeline; it does not address runtime credential extraction.

---

## Assumptions

| ID | Assumption |
|----|-----------|
| A-1 | The repository is hosted on GitHub and has access to GitHub Actions. If the repository is hosted on a different platform (GitLab, Bitbucket, Azure DevOps), the workflow file must be replaced with an equivalent pipeline definition for that platform; `.gitleaks.toml` is platform-agnostic. |
| A-2 | `gitleaks/gitleaks-action@v2` is pinned to a major version tag. For production use, the action should be pinned to a specific commit SHA to prevent supply-chain attacks via tag mutation. This is a design intent pending implementation of a SHA-pinning policy. |
| A-3 | The Gitleaks default ruleset correctly identifies the AWS credential patterns used in `test-secret.txt`. This is based on the documented behaviour of the upstream ruleset; it has not been verified by a live scan at the time of document creation. |
| A-4 | Branch protection rules requiring the `Detect Secrets (Gitleaks)` check to pass before merge are not yet configured. Until branch protection is enabled, the control can be bypassed by pushing directly to the default branch. Enabling branch protection is a prerequisite for this control to be effective as a preventive gate. |
| A-5 | `test-secret.txt` contains values from the AWS documentation examples (`AKIAIOSFODNN7EXAMPLE`, `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`). These are the canonical fake AWS keys published in AWS documentation and are widely recognised as non-functional test values. |

---

## Revision History

| Version | Date | Change |
|---------|------|--------|
| 0.1 | 2026-07-20 | Initial baseline — Gitleaks secret detection control implementation and evidence pack |
