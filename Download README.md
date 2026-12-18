# VulnTracker

A two-service prototype for recording vulnerability scan results, tracking remediation, and notifying downstream systems.

- **FastAPI (`app/`)**: REST API for vulnerability scan records and shared reports.
- **Node.js (`notify/`)**: Express notification service used by the API.
- **Docker**: Container packaging for the Python API.
- **Helm (`helm/vulntracker/`)**: Kubernetes deployment configuration.

> **Assessment status:** This README documents the intended implementation and validation commands. It does not assert that a Docker build, Kubernetes deployment, secret integration, or security scan has passed. Record actual execution results and resolve remaining issues before submitting.

## 1. Prerequisites

| Tool | Purpose |
| --- | --- |
| Python 3.11 | Run the API and Python tests |
| Node.js 20+ and npm | Run the notification service and its tests |
| Docker Desktop | Build and run the API container |
| Helm | Lint and render Kubernetes manifests |
| Kubernetes cluster | Optional: deploy the Helm chart |
| Trivy | Dependency and image vulnerability scanning |
| Semgrep | Static application security testing |
| Checkov | Helm infrastructure-as-code checks |

Verify the available tools in Windows Command Prompt:

```cmd
docker --version
helm version
trivy --version
semgrep --version
checkov --version
```

Create the reports directory if necessary:

```cmd
if not exist reports mkdir reports
```

## 2. Run the services locally

From the repository root, set up the Python environment:

```cmd
py -3.11 -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
```

Start the API **from inside `app/`**, because its modules use local imports:

```cmd
cd app
uvicorn main:app --reload --host 127.0.0.1 --port 8000
```

In a second terminal, use the project root and start the notification service:

```cmd
cd notify
npm install
npm start
```

| Component | Local address |
| --- | --- |
| API | http://localhost:8000 |
| Swagger UI | http://localhost:8000/docs |
| OpenAPI JSON | http://localhost:8000/openapi.json |
| Notification service | http://localhost:3001 |

Run tests from the appropriate directories:

```cmd
pytest tests/ -v
```

```cmd
cd notify
npm test
```

Stop the manually started notification service before running its test suite if tests bind to the same port.

## 3. Shared report links (Task 1)

The proposed feature provides a time-limited link for stakeholders to access one scan result.

| Method | Endpoint | Access | Purpose |
| --- | --- | --- | --- |
| POST | `/scans/{scan_id}/share` | Bearer token | Generate a share URL; optional password |
| GET | `/share/{token}` | Public token | Retrieve the shared scan if valid and unexpired |

Required behavior: share links expire after **24 hours**; password-protected links require a password query parameter. The URL base should be documented in the implementation: use either the incoming request host or the prototype's fixed `http://localhost:8000` base URL. Avoid trusting arbitrary forwarded-host headers. Implement secure random tokens, authorize share creation, store password hashes rather than plaintext, limit information disclosure, and consider rate limiting and log redaction.

> The required password query parameter can leak into history and access logs. Use HTTPS for any nonlocal deployment and suppress sensitive query parameters from logs. Confirm that the code actually implements these controls before marking them complete.

## 4. Docker containerization (Task 4)

### Build

From the **repository root**, with Docker Desktop running:

```cmd
docker build -t vulntracker:1.0 .
```

Confirm the image exists:

```cmd
docker images
```

The repository-root `Dockerfile` should use a minimal, version-pinned Python 3.11 base image, run as a non-root user, contain a `HEALTHCHECK`, and avoid embedded secrets. A `.dockerignore` should exclude local databases, `.env` files, virtual environments, and repository metadata.

### Run

```cmd
docker run -d --name vulntracker-app -p 127.0.0.1:8000:8000 vulntracker:1.0
```

Check the container and view logs:

```cmd
docker ps -a
docker logs vulntracker-app
```

Open **http://localhost:8000/docs** to check reachability. To inspect the health state:

```cmd
docker inspect --format "{{.State.Health.Status}}" vulntracker-app
```

To stop and remove the test container:

```cmd
docker stop vulntracker-app
docker rm vulntracker-app
```

> Do not expose the prototype service to the public internet. The starter application contains hardcoded credentials, and the API's database configuration uses local SQLite. Those issues require remediation before production use.

## 5. Kubernetes deployment using Helm (Task 4)

The proposed chart lives at `helm/vulntracker/` and should include:

```text
helm/
  vulntracker/
    Chart.yaml
    values.yaml
    templates/
      deployment.yaml
      service.yaml
      networkpolicy.yaml
      externalsecret.yaml
```

The chart is intended to provide a `ClusterIP` service, a restricted ingress `NetworkPolicy`, resource requests and limits, and security contexts (non-root UID, no privilege escalation, dropped capabilities, and `RuntimeDefault` seccomp). Confirm these controls in the rendered manifests, not only the values file.

Validate and render the chart from the repository root:

```cmd
helm lint helm/vulntracker
helm template vulntracker helm/vulntracker
```

Using an accessible registry image and a configured Kubernetes cluster, deploy with:

```cmd
helm upgrade --install vulntracker helm/vulntracker --namespace vulntracker --create-namespace
```

Inspect deployment status:

```cmd
kubectl -n vulntracker get pods,svc
kubectl -n vulntracker get events --sort-by=.lastTimestamp
```

**Cluster prerequisites:** a working Kubernetes context; an image registry accessible to cluster nodes; a compatible network plugin that enforces `NetworkPolicy`; appropriately scoped ingress-controller traffic; and a working secret integration. The local `vulntracker:1.0` image is not automatically available on remote cluster nodes. The sample manifests do not, by themselves, establish TLS termination or durable database storage.

## 6. Secrets management

The proposed `ExternalSecret` resource obtains a secret from **AWS Secrets Manager** through **External Secrets Operator**, with a `ClusterSecretStore` named `aws-secrets-manager`.

Before deployment:

1. Install External Secrets Operator and verify its CRDs.
2. Configure a `ClusterSecretStore` with least-privilege AWS IAM access.
3. Provision the remote secret path (for example, `vulntracker/prod`) with the expected `secret_key` property.
4. Verify synchronization to the Kubernetes Secret named `vulntracker-secrets`.
5. Update `app/config.py` to load runtime credentials securely and fail when required secrets are missing. Remove **all** starter hardcoded application secrets, not just the JWT secret.

The deployment uses a Kubernetes Secret reference, not a literal credential in the Helm manifest. Protect the backing Kubernetes Secret with RBAC and encryption at rest. Never commit secret values, `.env` files, or cloud access keys.

## 7. Security scanning (Task 2)

Run scans against the actual project and retain unmodified JSON artifacts in `reports/`. The results must not be fabricated or manually rewritten.

### SAST: Semgrep

```cmd
semgrep scan --config p/owasp-top-ten --json --output reports/sast.semgrep.json app/ notify/
```

### Dependency/SCA: Trivy filesystem scan

```cmd
trivy fs --scanners vuln --format json --output reports/sca.trivy.json .
```

Commit relevant package lockfiles so dependency analysis can inspect resolved versions. Check the output for skipped manifests and incomplete coverage.

### Container image: Trivy

Build the image first, then run:

```cmd
trivy image --scanners vuln,misconfig --format json --output reports/container.trivy.json vulntracker:1.0
```

For a Trivy version that does not support a listed flag, inspect `trivy image --help` and document the exact command actually used.

### IaC: Checkov

Complete the Helm chart before scanning:

```cmd
checkov -d helm/vulntracker --framework helm -o json > reports/iac.checkov.json
```

Checkov output and exit behavior can vary by version; verify `reports/iac.checkov.json` contains **valid JSON** and genuine checks before committing it. Keep diagnostic messages out of the JSON artifact.

### Required reports

```text
reports/
  sast.semgrep.json
  sca.trivy.json
  container.trivy.json
  iac.checkov.json
```

Review tool findings along with manual checks of authorization, share-link entropy, token expiry, password hashing, credentials, and business-specific exposure. Scanner severity is only one input to prioritization.

## 8. Findings, remediation and risk decisions (Tasks 2–3)

- `docs/findings.md`: Prioritized findings with source/tool, verified evidence, assessed severity and justification, VulnTracker-specific business impact, and whether the issue is starter code or the new feature.
- `docs/remediation-plan.md`: Unfixed findings, residual risk, remediation effort, compensating controls, and ownership or next steps.
- `docs/executive-summary.md`: Business-oriented before/after assessment, top three residual risks, and prioritized next steps.

Fix at least **three validated High or Critical issues** in code, including at least **one in the new share feature**. Include tests that demonstrate the fixes. Do not report a vulnerability as fixed unless the code change and verification support that claim.

## 9. Outstanding production limitations

| Limitation | Risk | Recommended action |
| --- | --- | --- |
| Hardcoded starter credentials | Unauthorized access if source or image leaks | Remove them, rotate exposed values, and use managed secrets |
| Local SQLite storage | Data loss across container recreation; limited concurrency | Migrate to a managed persistent database |
| Local-only image | Kubernetes nodes cannot pull the image | Publish to a controlled registry and ideally pin by digest |
| Missing confirmed TLS/ingress | Sensitive reports or tokens could be intercepted | Configure TLS termination and a constrained ingress path |
| Partial network isolation | Unnecessary lateral movement or outbound access | Restrict both ingress and egress; test policy enforcement |
| External secret integration not verified | Application may fail to start or secret access may be misconfigured | Verify operator, IAM, store, sync and rotation |
| Health endpoint approach | `/docs` may not represent application readiness | Add dedicated `/health` and `/ready` endpoints as appropriate |
| Deployment/scans not yet validated | Security posture and deployability are unproven | Record successful builds, tests, lint, scan and cluster checks |
| Manual security work | Regressions may reach main branch | Add SAST, SCA, image and IaC checks to CI with reviewed gates |

## 10. Submission checklist

- [ ] Shared report endpoints are implemented and tested.
- [ ] Dockerfile builds and container is reachable on port 8000.
- [ ] Non-root user and HEALTHCHECK are verified.
- [ ] No secrets are embedded in the image or tracked files.
- [ ] Helm chart lints and renders; prerequisites are documented.
- [ ] Secrets are retrieved from a configured secrets manager.
- [ ] Resource limits, pod security contexts and network controls are validated.
- [ ] Four real JSON security reports are committed to `reports/`.
- [ ] `docs/findings.md` contains verified, prioritized findings.
- [ ] Three High/Critical findings, including one new-feature finding, are remediated and tested.
- [ ] `docs/remediation-plan.md` documents remaining risks.
- [ ] `docs/executive-summary.md` communicates outcomes for leadership.
- [ ] The final work is committed and pushed to the assessment repository.

## 11. Project structure

```text
VulnTracker/
  app/
  notify/
  tests/
  Dockerfile
  .dockerignore
  requirements.txt
  helm/
    vulntracker/
  reports/
    sast.semgrep.json
    sca.trivy.json
    container.trivy.json
    iac.checkov.json
  docs/
    findings.md
    remediation-plan.md
    executive-summary.md
  README.md
```

The tree describes the **target submission structure**; confirm each item exists before submitting.
