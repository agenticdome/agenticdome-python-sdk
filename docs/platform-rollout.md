# Platform rollout

This guide covers the Stage 5 platform rollout paths for the SDK connection
method of the Action Firewall. These instructions are for customer-controlled
workloads and keep the default mode at observe.

## Per-platform guides

| Platform | Guide |
|---|---|
| Kubernetes | [Kubernetes admission rollout](platforms/kubernetes.md) |
| AWS Lambda | [AWS Lambda wrapper layer](platforms/aws-lambda.md) |
| Docker and Compose | [Docker and Compose rollout](platforms/docker-compose.md) |
| Cloud Run | [Cloud Run rollout](platforms/cloud-run.md) |
| Azure Functions | [Azure Functions rollout](platforms/azure-functions.md) |

Use these guides when preparing a rollout review. Each path keeps observe-first evidence review and avoids baking tenant keys into images or code.

## Kubernetes

Install Runtime Grid with the admission webhook enabled and platform injection
explicitly enabled in the chart. Label the namespace for broad rollout:

```bash
kubectl label namespace agent-workloads agenticdome.io/protect=true
```

Or label only the workloads that should be injected:

```yaml
metadata:
  labels:
    agenticdome.io/protect: "true"
```

For namespace rollout, label or annotate an incompatible pod with
`agenticdome.io/protect=false` to leave that pod unchanged. This opt-out does
not disable an explicit `agenticdome.io/runtime-grid=enabled` workload.

For Python and Node containers with a direct command such as `python app.py` or
`node server.js`, the webhook rewrites the process to:

```bash
agenticdome run -- <original command>
```

It also adds observe-first environment variables and Stage 2 workload identity
wiring:

```bash
AGENTICDOME_PLATFORM_ROLLOUT=kubernetes-admission
AGENTICDOME_EXECUTION_BROKER_MODE=observe
AGENTICDOME_IDENTITY_DEPLOYMENT=<approved deployment uuid>
AGENTICDOME_IDENTITY_PROVIDER=kubernetes-service-account
AGENTICDOME_WORKLOAD_TOKEN_FILE=/var/run/agenticdome/workload/token
AGENTICDOME_API_BASE=<assigned runtime>
AGENTICDOME_TENANT_ID=<tenant id>
```

Unlabelled pods are left unchanged. The admission webhook fails open; Kubernetes
should not block pod creation if the webhook is unavailable.

The Helm chart exposes the provider as
`platformInjection.identityProvider`. Its default is
`kubernetes-service-account`, matching the Stage 2 projected-token exchange
fixture. Changing it is a selector change only; it does not create a tenant
trust rule or a workload proof.
If `platformInjection.bootstrapMountPath` changes, Helm derives the default
`NODE_OPTIONS` preload from that mount path and trims a trailing slash for the
derived preload. Set `platformInjection.nodeOptions` only for an explicit
`--require` or `--import` override that points at the same canonical bootstrap
mount.

The webhook records its local mutation result on selected pods:

```text
agenticdome.io/platform-injection-result=injected|partial
agenticdome.io/platform-injection-reason=agenticdome_run_wrapped|already_wrapped|platform_injection_disabled|missing_workload_identity_audience|invalid_bootstrap_image|reserved_name_conflict|invalid_bootstrap_mount_path|invalid_workload_token_file|invalid_node_preload|reserved_mount_path_conflict|credential_env_conflict|bootstrap_env_conflict|unsupported_entrypoint|no_application_containers
```

`partial` is not an enforcement state. It tells the operator the pod was allowed
to start but did not receive complete platform injection. Reasons ending in
`_conflict`, invalid configuration reasons, a missing workload-identity audience,
unsupported entrypoints and empty application-container sets leave the pod spec
unchanged. For `unsupported_entrypoint` on the existing Runtime Grid opt-in path,
the webhook may still add Runtime Grid bootstrap wiring while recording the
partial result.

Use `deploy/platform/kubernetes/namespace-rollout.yaml` as a fixture template.
It contains fake image and namespace names only.
The isolated acceptance fixtures
`deploy/platform/kubernetes/acceptance-fixtures/namespace-protect.yaml` and
`deploy/platform/kubernetes/acceptance-fixtures/pod-opt-out.yaml` cover the
namespace label and pod opt-out contracts with fake images and a fixture service
account. They are static rollout fixtures, not a kind or envtest replacement.
`deploy/platform/instructions.json` maps this path to the required offline
evidence: Runtime Grid admission Go tests, Helm template artifacts and both
namespace fixtures. A live claim still needs kind or envtest execution, a real
startup hook report, a workload identity exchange record and workload
decision-path proof.

## AWS Lambda

Package the local layer fixture from `deploy/platform-injection/lambda` and
configure the function:

```bash
AWS_LAMBDA_EXEC_WRAPPER=/opt/agenticdome-lambda-wrapper
AGENTICDOME_PLATFORM_ROLLOUT=lambda-layer
AGENTICDOME_EXECUTION_BROKER_MODE=observe
AGENTICDOME_AGENT_FRAMEWORK=lambda
AGENTICDOME_IDENTITY_PROVIDER=aws-iam-role
AGENTICDOME_AWS_REGION=$AWS_REGION
AGENTICDOME_API_BASE=https://runtime.fixture.invalid
```

The wrapper prepends `/opt/agenticdome/python` to `PYTHONPATH` for Python
functions and adds the `/opt/agenticdome/node/auto.cjs` Node preload. Federation
uses the function IAM role through the Stage 2 AWS workload identity path.
`AGENTICDOME_AWS_REGION` is a non-secret selector for the commercial STS region
used by the AWS role proof. This repository fixture does not contact AWS.
`deploy/platform/instructions.json` maps Lambda to the layer-build log, wrapper
and Python/Node canary handlers as required offline evidence. A live claim still
needs Lambda runtime-interface execution, a deployed-function startup hook
report, an IAM-role workload identity exchange record and deployed-function
decision proof.

## Docker

Reference base images live under:

```text
deploy/platform/docker/python/Dockerfile
deploy/platform/docker/node/Dockerfile
```

They install the SDK and set:

```bash
ENTRYPOINT ["agenticdome", "run", "--"]
AGENTICDOME_PLATFORM_ROLLOUT=docker-base
AGENTICDOME_IDENTITY_PROVIDER=generic-oidc
AGENTICDOME_AGENT_FRAMEWORK=docker-base
AGENTICDOME_WORKLOAD_IDENTITY_ISSUER=https://issuer.example.invalid
AGENTICDOME_WORKLOAD_IDENTITY_AUDIENCE=https://runtime.example.invalid/identity
AGENTICDOME_WORKLOAD_TOKEN_FILE=/var/run/agenticdome/workload/token
```

Use `deploy/platform/docker/compose.override.yml` for Compose workloads that
already have an image. Set `AGENTICDOME_PLATFORM_ROLLOUT=docker-compose`, set `AGENTICDOME_AGENT_FRAMEWORK=docker-compose` and
`AGENTICDOME_IDENTITY_PROVIDER=generic-oidc` for projected-token tests, provide
the approved issuer and audience, mount the workload token read-only at
`/var/run/agenticdome/workload/token`, mount only a
fake or customer-managed workload-token file in local tests, and keep the token
outside the image. Do not bake tenant API keys into an image.
The fixture Compose secret pins `mode: 0400` so the example token mount is
explicitly private and read-only.

Docker local canary behavior is covered by inert canary probes. The isolated fixture also includes `deploy/platform-injection/docker/canary_probe.py`
and `deploy/platform-injection/docker/canary_probe.mjs`. Run them with fake
generic-OIDC environment to verify the Docker/Compose environment can start
Python and Node canary code and produce blocked decisions without using a
Docker daemon or a real workload token. `deploy/platform/instructions.json`
maps Docker and Compose to Compose override, reference Compose file and both canary probes as required offline evidence. A live claim still needs a local
Docker daemon build/run, a container startup hook report, a mounted-token
workload identity exchange record and container decision proof.

## Federation contract fixture

`deploy/platform/federation-contracts.json` records the inert Stage 5 federation
wiring that the offline acceptance suite checks for Kubernetes, AWS Lambda,
Docker/Compose, Cloud Run and Azure Functions. `deploy/platform/instructions.json`
records the matching fixture instruction manifest for copy-paste commands and
environment variables. `deploy/platform/status-fixtures.json` records the
fixture-only status interpretation for Kubernetes, Lambda, Docker/Compose,
Cloud Run and Azure Functions so operators can distinguish rollout-ready
evidence from protected or enforcing claims. `deploy/platform/rollout-checklist.json`
records the operator checklist for those same five rollout paths, including
injected signals, federation signals, rollback and required evidence before any
protected, proven or enforcing label. These files contain provider names, proof-source labels and fixture
audiences, resource names or region selectors only. They are not tenant trust
rules, credentials or live workload identity exchanges.
`deploy/platform/local-proof-fixtures.json` records the isolated verification
commands and the optional tooling boundary for Go, Helm, Docker, kind/envtest and
Lambda RIE so missing tools stay documented as unrun live acceptance.
Every platform proof targets the held runtime workload identity exchange at
`/identity/v1/workload`. The rollout fixture requires
platform proof only; no tenant runtime API key, asynchronous refresh before identity expiry and no additional network or Redis I/O on the decision path.
For Kubernetes, Lambda and Docker/Compose, the instruction manifest also records
rollback evidence. Rollback must remove only the platform label, wrapper, layer
or Compose/base-image hook and leave workload source, handler code and
application commands unchanged.

| Platform | Identity provider | Proof source | Exchange | Default mode | Acceptance boundary |
|---|---|---|---|---|---|
| Kubernetes | `kubernetes-service-account` | projected service-account token | `/identity/v1/workload` | observe | offline admission and manifest shape only |
| AWS Lambda | `aws-iam-role` | function IAM role | `/identity/v1/workload` | observe | local wrapper and simulator canary only |
| Docker and Compose | `generic-oidc` | mounted OIDC token file | `/identity/v1/workload` | observe | local simulator canary, Docker base-image shape and Compose shape only |
| Cloud Run | `gcp-compute-engine` | service-account identity token | `/identity/v1/workload` | observe | static Cloud Run recipe fixture shape only |
| Azure Functions | `azure-managed-identity` | managed-identity token | `/identity/v1/workload` | observe | static Azure Functions app-settings fixture shape only |

Treat this table as provisional while the held Stage 1 auto-instrumentation and
Stage 2 workload identity contracts are integrated.

## Console evidence boundary

The Onboarding Hub includes a "Recent startup reports" list for platform rollout.
It reads existing signed SDK startup hook reports, counts attached, skipped/off
and not-found hook states, and links to Verified Actions for review. Startup
metadata does not prove a real action path; use the linked decision evidence
before relying on a workload.

## Cloud Run and Azure Functions

For Cloud Run, use the Docker path and configure workload identity federation
for the service account. Keep observe mode until the workload has decision
evidence and reviewed enforcement rules.

For Azure Functions, use the platform startup hook or container image path with
the Stage 2 Azure Managed Identity proof helper. Configure the approved resource
or audience explicitly. Do not copy tenant API keys into application settings.

Static recipe fixtures live at:

```text
deploy/platform/cloud-run/service.yaml
deploy/platform/azure-functions/app-settings.json
```

The Cloud Run fixture uses `agenticdome run --`, observe mode and the
`gcp-compute-engine` workload identity selector with a fixture audience. The
Azure Functions fixture uses observe mode and the `azure-managed-identity`
selector with a fake managed-identity client ID. These files do not contact Google Cloud or Azure and are not live provider acceptance.

## What this proves

Run the isolated platform acceptance check from the repository root:

```bash
nice -n 10 flock /home/cybersecai/ux-baseline/phase10/build/heavy.lock \
  scripts/phase11-platform-acceptance.sh
```

These assets prove local injection semantics, status annotation shape, Lambda wrapper packaging, Python and Node local Lambda canaries, Docker configuration shape, Python and Node local Docker canaries, the federation contract fixture and Cloud Run/Azure Functions recipe shape. Live cloud provider acceptance, Lambda RIE canary blocking, Docker image execution, image publishing, live Cloud Run/Azure Functions rollout and tenant-specific rollout approval stay outside this fixture.

The offline evidence map ties each platform to the named local logs:
`platform-acceptance.log`, `platform-assets.log` and `static-style-secret.log`;
Kubernetes also requires `runtime-grid-go.log`. Those logs are not enough for a
protected or proven label unless the workload also has a startup hook report, a
workload identity exchange record and a decision-path proof.
