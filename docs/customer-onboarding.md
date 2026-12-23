# Customer onboarding: a simple path from code to evidence-backed runtime protection

Start in **Customer Control Panel → Activate Action Firewall → Core
Config**. Core Config confirms the common foundation—subscription, assigned
runtime and the workload's credential (a Runtime/SDK key, or federated
workload identity on Kubernetes, Lambda, Cloud Run or Azure)—then asks which
outcomes you want:

- **Developer Integration** for Python, TypeScript, MCP, agent-framework or
  custom application code;
- **Microsoft Discovery Scan** for Microsoft estate discovery; and/or
- **Copilot Studio External Protection** for Microsoft's external runtime
  protection path.

The Microsoft paths are optional and independent. Developer Integration is
required only for workloads where you need to attach the AgenticDome SDK or
middleware to code you control.

The Integration Assistant deliberately separates customer source code,
customer tenant configuration and AgenticDome runtime operations. No single
screen or operator silently controls all three.

## Ownership

| Surface | Owner | What belongs there |
|---|---|---|
| Customer repository and CI | Customer developer | Local source parsing, framework discovery, source-free IR generation, generated patch review and application tests. Source is not uploaded by the CLI. |
| Customer Control Panel | Customer tenant administrator | Core Config pathway choice, business purpose, sensitive-tool inventory, managed-region or sovereign request, secret-free inspection evidence and tenant-scoped runtime verification. |
| AgenticDome Admin | AgenticDome platform operator | Managed sidecar allocation, sovereign provisioning coordination, configuration propagation, fleet health and operational exceptions. |
| SDK Harness | AgenticDome release operator | Full SDK/framework release qualification and package publication. This is not exposed as a customer deployment control. |
| Assigned sidecar and private Copilot Core | AgenticDome security boundary | Browser-approved or scoped-key proof, rate limiting, signed hook-catalog binding, private flow/dominance/bypass reasoning and signed-plan verification. The reasoning code is not shipped in the public SDK or sidecar image. |

Customers cannot change tenant-to-sidecar assignments from onboarding. An
AgenticDome operator fulfils a managed-region request in Runtime Sidecars. For
a sovereign deployment, the customer infrastructure team supplies the agreed
customer environment and AgenticDome records and verifies the provisioned
runtime before activation.

## Recommended SDK path

Run these commands as the service account in the application folder and its virtual environment. Test the SDK version before changing a deployed service.

```bash
python -m pip install agenticdome-python-sdk
python -m pip check
agenticdome connect --help
```

Check that the help lists both `--fixed-startup` and `--plan`. For guided onboarding, use a version that includes both options. Use your portal URL and choose the correct environment. Keep the same private project folder and key when reassessing.

```bash
agenticdome connect --portal https://www.agenticdome.io --environment staging
```

A tenant manager approves the code in the browser. Check the metadata and confirm in the terminal. Configure the assigned runtime and credentials before starting the service. If the recommendation is to use the launcher, replace `python app.py` with the real command.

```bash
agenticdome run -- python app.py
```

Keep one startup method. If the application already calls `agenticdome.protect()` before importing agent frameworks, start it normally. For Gunicorn, call `agenticdome_sdk.auto.report_worker_startup()` in the existing `post_worker_init(worker)` callback when supported by your SDK. Compare reporting execution workers with your service configuration. Newer launchers identify the Gunicorn parent separately.

Then run
`agenticdome status` and review the hook report. A hook report confirms attachment only.
A real tool decision, canary proof or retained runtime verdict is
required before the portal labels a decision path proven.
Zero-code setup covers supported automatic hooks and routed Gateway traffic; plain custom tool functions still need a reviewed decorator or Gateway route.
The running process needs `AGENTICDOME_API_BASE`, `AGENTICDOME_TENANT_ID` and
`AGENTICDOME_API_KEY` (from your secret manager), or, on Kubernetes, Lambda,
Cloud Run or Azure, an approved workload federation rule instead of the key.
Use the portal URL displayed in Connect. On a regional deployment include
`--portal` with that URL. For a headless server add `--no-browser`.
Review the assessment in the terminal and follow its scoped link to Assess.
Keep custom guards and use AI Instruction only for identified gaps. If you
want a private integration plan and review patch, add `--plan`.

To name the workload, use `agenticdome connect --workload-name "<workload-name>"` with the same portal and environment options. Replace the placeholder with the application name. Use **Reassess workload** to refresh evidence after changes. A new launch needs fresh verification.
`agenticdome login --scope workload:login --workload <workload-uuid>` records a
browser-approved developer session for the same workload. It is connection
evidence only: it does not give the running process a credential and does not
replace hook, runtime decision or canary proof evidence.

## Recommended Gateway path

Use the Gateway when MCP, API, GraphQL or A2A calls can be routed through an
assigned sidecar without adding SDK hooks inside the application process:

```bash
agenticdome login --scope gateway:deploy
agenticdome gateway up
```

The console checklist then waits for a signed sidecar heartbeat, caller identity
evidence, a reviewed route, one forwarded request and a retained Gateway
decision. The Gateway self-test proves the sidecar decision path, not every customer route.
Per-route enforcement still needs replay, canary and manager approval. Each customer route needs its own traffic and enforcement
evidence before the portal can call that route proven or enforcing. Callers that
cannot send approved workload identity use a Runtime API key. Either credential
is identity evidence only, not proof that a route or SDK hook is protected.
For a Gateway deployment session that should only enrol a sidecar, use
`agenticdome login --scope gateway:deploy` before `agenticdome gateway up`.
That scoped login proves deployment intent for the assigned tenant; route
traffic, Gateway decisions and self-test proof remain separate evidence rows.
Route drafts, stable route URLs and discovery records are planning evidence
until a reviewed route record, forwarded request and Gateway decision are
retained for the exact route.

## Unified evidence checklist

The onboarding page shows SDK and Gateway as two connection methods for the
same Action Firewall. Use the SDK checklist for evidence produced inside the
application process. Use the Gateway checklist for evidence produced by routed
MCP, API, GraphQL or A2A traffic. A customer may use both, but evidence from
one path does not satisfy the other.

Each checklist row has one next action and one evidence source:

| Checklist row | Evidence required before it is complete |
|---|---|
| Connected | Browser-approved login, federation, or assigned runtime evidence for the selected path. |
| Identity verified / Identity set | Workload proof or caller identity evidence. API-key fallback is recorded separately. |
| Hooks active | A startup hook report for the SDK path. |
| Tools observed | Retained SDK runtime decision telemetry for one or more real tool calls. Static boundary counts are planning evidence only. |
| Gateway deployed and healthy | A signed sidecar heartbeat for the Gateway path. |
| First route created | A reviewed Gateway route record. A draft, stable URL or discovery record does not complete this row. |
| Traffic reaching Gateway | Forwarding evidence from a request sent through the exact route. A route draft or URL is not traffic evidence. |
| First decision | A retained runtime or Gateway decision from the real workload or route. Offline simulator, preview and static evidence do not complete this row. |
| Decision path proven | A signed SDK canary proof or Gateway self-test proof for that path. |
| First real tool or route enforced | Replay, canary and human approval evidence for that exact tool or route. |

The checklist panel gives Ask Abi the next evidence-backed step to discuss.
The page also shows the current SDK and Gateway next steps near the track choice,
so a mixed deployment does not hide which path is waiting for evidence.
Failed SDK canary or Gateway self-test evidence appears there as an issue, not
as an ordinary setup step, and the row keeps the evidence boundary visible.
Do not label this path protected, proven or enforcing until the failed evidence is resolved and replaced by retained passing evidence.
When retained Gateway route evidence includes an inspection level, the Traffic
reaching Gateway row carries that level into the next-step guidance. Full action
check can support argument-aware route review; destination control only can
support host, port, SNI when supplied and identity review, not request-body or
tool-argument inspection.
Stage 3-7 and G2-G5 contracts remain provisional until retained evidence is
present for the exact SDK workload or Gateway route.
Stage 0 baseline is the comparison point for full gate failures. Stage 1,
Stage 2 and G1 reports are in progress unless their retained evidence is
present.
Abi uses the existing onboarding topic, activation snapshot and approval-flow
guidance; it does not deploy a Gateway, edit customer code, change CI, enforce
a tool or route, relax policy or bypass the existing approval flows.

The page also includes an evidence-review disclosure before the advanced paths.
Use it as the claim boundary before rollout:

| Path | Artifact family | What it can support | What it does not prove |
|---|---|---|---|
| SDK | Startup hook report | Which supported SDK entry points attached or were skipped. | A real runtime decision, block proof or enforcement rollout. |
| SDK | Discovered action paths | Planning which tools or boundaries need traffic and tests. | The Tools observed row; that needs retained runtime decision telemetry. |
| SDK | Runtime decision and signed proof | The real workload path reached the decision engine, and a canary or equivalent proof verified. | Offline simulator or static preview evidence; the First decision row needs retained real-runtime decision evidence. |
| SDK | Replay, canary and manager approval evidence | The exact real tool is eligible to be labelled enforcing. | Any other tool or route that has not gone through the same flow. |
| Gateway | Signed sidecar heartbeat | The assigned sidecar is deployed and reporting for the tenant. | Customer route traffic or a customer route decision. |
| Gateway | Route record | A reviewed route exists for the selected Gateway sidecar. | Forwarded traffic or a Gateway decision. Route drafts, stable URLs and discovery records are planning evidence only. |
| Gateway | Forwarding, decision and self-test evidence | A route received traffic, and the Gateway decision path is proven for the sidecar self-test. | Proof that every customer route is proven. A route draft, stable URL or discovery record is not traffic or decision evidence. |
| Gateway | Route replay, canary and manager approval evidence | The exact route is eligible to be labelled enforcing. | SDK hook coverage or SDK tool enforcement. |

Enforcement requires replay, canary and manager approval evidence.

The evidence handoff disclosure is the operator-facing bundle for rollout and
Abi review. For the SDK, keep connection and identity evidence, the startup hook
report, retained real runtime decisions, canary proof and exact-tool approval
evidence together. For the Gateway, keep the signed sidecar heartbeat, caller
identity, route record, forwarded request, Gateway decision, self-test proof and
exact-route approval evidence together. Do not reuse one bundle for the other
connection method, and do not treat setup receipts as protected, proven or
enforcing labels.

## Discovery source boundary

Discovery can start the same checklist from inventory evidence. Shipped sources
include Bedrock and AgentCore, Foundry, Vertex AI, Copilot Studio, Agentforce,
ServiceNow, Entra, Defender, the laptop collector and eBPF observations.
Treat those records as a way to choose an SDK, Gateway or platform rollout path.
They do not prove protection until the selected connection method records
runtime action evidence on the real workload or route.

## Related guides

Use these guides for the advanced paths behind the unified checklist:

The platform rollout guide covers Kubernetes, Lambda, Docker and Compose, Cloud
Run and Azure Functions as evidence-bound rollout recipes. The coding assistant
and CI guide keeps generated changes on a review branch, uses OIDC federation
where the CI system supports it, and follows the rule: never push, merge or deploy.

| Guide | When to use it |
|---|---|
| [Workload federation](workload-federation.md) | Configure keyless runtime identity for SDK workloads, Gateway sidecars and Gateway callers. |
| [Platform rollout](platform-rollout.md) | Roll out `agenticdome run` semantics through Kubernetes, Lambda, Docker, Cloud Run or Azure Functions recipes. |
| [Kubernetes rollout](platforms/kubernetes.md) | Use namespace or workload labels to attach `agenticdome run` semantics with observe mode and projected service-account identity. |
| [AWS Lambda rollout](platforms/aws-lambda.md) | Use the wrapper layer with IAM-role federation, proof boundaries and observe-first evidence review. |
| [Docker and Compose rollout](platforms/docker-compose.md) | Use reference base images, SDK entrypoints or a Compose override without baking tenant keys into images. |
| [Cloud Run rollout](platforms/cloud-run.md) | Use the Docker entrypoint path with Google service-account identity and static recipe evidence before live provider acceptance. |
| [Azure Functions rollout](platforms/azure-functions.md) | Use a startup hook or container image with Azure Managed Identity and app-settings recipe evidence before live provider acceptance. |
| [MCP integration](mcp-integration.md) | Route MCP host traffic or use `agenticdome mcp wrap` for reviewed laptop MCP config changes; `agenticdome mcp unwrap` restores the selected fixture config backups, without claiming protection for unwrapped transports. |
| [Coding assistant and CI integration](coding-assistant-integration.md) | Let a coding assistant or CI dry run prepare review-branch evidence without merging, pushing or deploying. |

## What is required

For a Developer Integration using the older guided edit flow:

1. **Required — initialise locally.** Discover frameworks and likely prompt,
   tool, delegation, retrieval and output boundaries without uploading source.
2. **Required — confirm workload intent.** Record business purpose, sensitive
   actions and deployment preference in the Customer Control Panel.
3. **Required signed Copilot preview; optional guided apply.** Run
   `agenticdome integrate preview` with the tenant-bound Copilot key. Review
   the exact local diff and manual-review items. Apply only a supported,
   approved edit; attach all other boundaries manually.
4. **Required — verify before production.** Recheck coverage, run application
   tests, import the evidence and prove exact tenant/runtime binding.

The same discovery logic feeds the guided preview, optional advanced scaffold
and final verification. It does not silently apply code changes.

### Already integrated with your coding assistant?

The AI instruction first identifies the workload's actual local interpreter,
package manager and dependency manifest, checks the latest stable compatible
published SDK, and reconciles an older installation or mismatched SDK pin.
It records the tested exact SDK version and preserves unrelated pins, existing
hooks and configuration. An already aligned SDK is not reinstalled. The shared
production interpreter/image remains a separate operator installation target.

On a rerun, show current local tests, fresh validation and production activation
separately. Missing planning configuration means **AWAITING CONFIGURATION**, with
fresh readiness **NOT RUN**; a saved `ready=false` is historical rather than a
new code rejection. Replace current report sections in place and keep one
historical evidence section. Use only fresh matching JSON for the current verdict.
If the workload provides a reviewed local verification runner, use it for these
steps. An explicit planning-file option may load only the planning fields without
printing them; the CLI itself does not automatically load the application `.env`.
The Runtime / SDK key cannot replace the separately scoped Copilot key.

The alternative AI Instruction path does not require repeating `init`,
`integrate preview` or guided apply. From the root of the one deployable
application workload, create and review the canonical
`AgenticDome_Integration.md` with all eight interception categories and an
explicit `Workload scope:`. Import it under Onboarding > Discover. Its counts
are displayed as **AI-reported**, not independently verified. Then set the
assigned `AGENTICDOME_API_BASE`, `AGENTICDOME_TENANT_ID` and dedicated
`AGENTICDOME_COPILOT_API_KEY` in your local shell and run:

```bash
agenticdome validate-report --report AgenticDome_Integration.md
```

This does not edit the application. It checks current source-free structure,
requests the tenant-bound semantic assessment and runs detected workload tests.
The command replaces a local `.agenticdome/RECONCILIATION.md` worklist in place.
Give it to your coding assistant. The assistant owns code investigation, repairs
and tests; you review its short change summary, intended routes and deployment
location. You do not have to interpret scanner line numbers. High-severity findings, uninspected source, missing hooks and failing tests block local readiness. Lower-severity static candidates and review-only paths are optional tenant observations in `.agenticdome/DISCLAIMER.md`. They do not block onboarding or require an acknowledgement, scanner-count cleanup or AgenticDome clearance. The tenant may investigate these observations later if they wish; no manual source classification is required solely for them. A tested protected path still flagged at lower severity remains an optional observation; add no duplicate guard and do not repeat validation solely to clear it. High-severity findings still need a repair or verified path explanation. The
worklist is not uploaded and cannot waive a finding. You may import both
generated files, `agenticdome-inspection.json` and
`.agenticdome/verification.json`, together in the same onboarding workload even
when validation is incomplete. The portal records this as partial evidence and
can run fixed tenant-policy diagnostics, but it does not grant full verification
or activation readiness. Rerun and reimport after closing the gaps.
Their hashes bind them to the exact Markdown report. A changed report requires
rerunning validation. The portal then performs its separate assigned-runtime
check; test the actual customer action path before activation. MCP and
OpenClaw workloads use their specialist onboarding journeys rather than this
application shortcut. The validation command cannot turn an AI report or a
fixed synthetic decision into proof that real customer traffic is intercepted.

Record current source scope separately from operator activation:

```markdown
## Source assessment scope

| Scope | Status | Owner / evidence |
|---|---|---|
| Runtime source paths | ASSESSED | Assistant: real routes and tests reviewed |
| Production activation | PENDING | Service operator: exact runtime handoff |
```

Use `NOT ASSESSED` for genuinely uninspected current source; it still blocks.
Known application read sites with pending running-process configuration checks
belong in `Runtime configuration handoff`; numbered operator steps belong in
`MUST Do Steps to Activate Firewall`. Their pending status is tracked separately
as `ai_report_scope.activation_pending`. An unknown code read site or uninspected
source prose cannot be hidden in an operator section. Retain old evidence under
`Preserved historical baseline and unique evidence`; do not append another full
report on each run. `ready=true` means required local checks passed; `onboarding_policy=pass_with_observations_v1` keeps raw finding counts and reports optional totals in `onboarding_observations`. Explicit valid high-severity classification is required; absent or malformed counts cannot silently pass. The portal recognizes this policy only in fresh bound evidence; legacy results keep their original strict readiness. The portal retains
pending deployment checks and tenant verification before activation; no source
report or SDK import proves that workers loaded the reviewed release.

The local Integration Assistant collects source-free structure and prepares a
reviewable local diff. Guided `integrate preview` obtains a signed, tenant-bound
plan through the assigned sidecar; only source-free structural IR reaches the
private Integration Copilot Core. `verify` is the required evidence gate rather
than a code generator. The Customer Control Panel explains and records the
journey; it does not inspect the repository.

## Step 1: start the local Integration Assistant

Run these commands from the root of **one deployable workload**:

```bash
cd /path/to/one-deployable-agent-workload
python -m pip install --upgrade agenticdome-python-sdk
agenticdome init
agenticdome inspect --output agenticdome-inspection.json
```

Keep this initial inspection local and continue to the tenant-bound plan below.
Upload the refreshed `agenticdome-inspection.json` produced after that plan.
The JSON printed to the terminal by `agenticdome init` and the local
`.agenticdome/config.json` are not upload evidence.

The workload root is the directory built, tested and deployed as one
application. It normally contains that service's `pyproject.toml`,
`requirements.txt`, `package.json` or `Dockerfile`. In a monorepo, run the
assistant separately inside each independently deployed agent service; do not
scan the top-level monorepo unless it genuinely represents one deployment.
Each workload keeps its own `.agenticdome` evidence beside its own CI tests.
Run verification only after Step 3 has produced a tenant-bound, catalog-checked
Integration Copilot plan and the application attachment tests exist.

For large repositories, choose the deployable subdirectory with `--path` or
run the commands from that subdirectory. The local scan skips known generated
caches and dependency folders, including `.harness_runtime_ts`, `node_modules`
and virtual environments. The inspection records a scope fingerprint and
whether the selected scope was fully collected. If the file or symbol limit is
reached, planning stops and asks you to narrow the workload; unexamined code
is never labelled protected. The exported inspection is compact: the full
source-free call graph stays local rather than being included in portal upload
evidence. For a large but complete structural graph, the SDK analyzes bounded
parts sequentially through the assigned sidecar. Completed parts are cached
locally and reused on retry, so a later failure does not restart the entire
analysis. Each part receives tenant-bound private analysis; the SDK merges the
results and inventories resolvable calls between parts. This does not prove
cross-part guard coverage. With pass_with_observations_v1, that limitation is an optional note in .agenticdome/DISCLAIMER.md and does not require a review form or acknowledgement. Legacy evidence retains its original cross-part review gate. Workload tests and real runtime checks remain required.
Source text is not uploaded. A plan remains a static proposal, not proof that
a customer action is intercepted. A single source file over 2 MB or a scope
that exceeds the collection limits remains an explicit gap; do not exclude a
required agent path merely to pass onboarding.

`agenticdome init` creates `.agenticdome/config.json` and
`.agenticdome/inspection.json`. The scanner:

- reads supported Python and TypeScript/JavaScript project files locally;
- excludes `.env` and secret- or credential-named files;
- reports relative file paths, line numbers and candidate boundary categories;
- never includes source snippets, environment values or absolute paths; and
- marks the output with `source_upload: false` and an integrity digest.

Importing `agenticdome-inspection.json` automatically adds detected frameworks to the
Control Panel workload. It does not overwrite business purpose, sensitive
actions or deployment choice: those are organisational decisions that source
inspection cannot determine reliably.

The offline verification uses fixed allowed and blocked examples and runs
detected `pytest` and `npm test` suites when `--run-tests` is supplied. Test
output and source are not placed in the evidence JSON. The fixed decisions do
not instantiate the selected framework; the application tests remain the
evidence for the customer's actual attachment points.

## Step 2: confirm the workload

In **Customer Control Panel → Activate Action Firewall → Developer
Integration**, the tenant administrator records:

- every agent framework in the workload;
- the business purpose;
- sensitive tools and state-changing actions; and
- either a managed geographic preference or a sovereign/customer-hosted
  deployment request.

Managed customers normally receive an appropriate regional sidecar as part of
tenant provisioning. The customer does not deploy or reassign that managed
sidecar. If assignment is pending, it is an AgenticDome operational task. For
a sovereign deployment, provisioning is coordinated inside the customer's
agreed environment.

The Control Panel returns the assigned API base when provisioning is complete.
Runtime/SDK API keys remain in the key-management path and secret managers;
they are never included in the downloadable onboarding configuration.

## Step 3: preview, review and approve integration changes

```bash
python -m pip install --upgrade agenticdome-python-sdk
export AGENTICDOME_API_BASE="https://your-assigned-sidecar.example"
export AGENTICDOME_TENANT_ID="your_tenant_id"
export AGENTICDOME_COPILOT_API_KEY="your_dedicated_copilot_key"
agenticdome integrate preview
# Review .agenticdome/scaffold/guided-integration.patch and
# .agenticdome/scaffold/proposed/AGENTICDOME-CHANGES.md
agenticdome integrate status
# Only after reviewing a supported proposed edit: agenticdome integrate apply
agenticdome inspect --output agenticdome-inspection.json
agenticdome verify --run-tests --output .agenticdome/verification.json
```

Create the dedicated Integration Copilot key from the tenant API Keys page.
It has a single purpose and is rejected by ordinary sidecar runtime APIs.
The local collector sends only relative structural metadata through the
assigned sidecar. The sidecar proves tenant and key scope, rate-limits the
request, supplies its signed SDK Harness catalog, and verifies the private
Core's signed response. The CLI rejects a catalog digest that differs from its
installed SDK and binds cached results to the tenant, sidecar origin and IR.

The tenant-bound plan is required for catalog-bound verification. Guided preview
writes the detected application/MCP path and any existing Python SDK call-site
candidates into its local summary. On mixed workloads it defaults to the
application path and points to `--target mcp` for a separate MCP-forwarder
review; an OpenClaw-only workload uses `agenticdome openclaw protect` instead.
Repeating `agenticdome init` keeps the existing config and prior inspection,
but reports current local detections rather than saying it created a new
configuration. `integrate preview` rescans the selected workload and includes
newly detected frameworks in the current hook plan without silently editing
that config; it also flags configured frameworks with no current scan evidence.
`integrate status` shows the saved recommended next path, and a fresh `inspect`
exports that path for the tenant onboarding page. A manually written SDK call is a candidate hook, not proof that
all action paths are guarded; the CLI does not overwrite a file where it finds
one of these hooks. Review the listed paths and semantic gaps, then test the
actual executor with allowed and blocked cases.

It also writes an exact local diff, file-by-file before/after hashes and manual-review
list under `.agenticdome/scaffold`; it does not edit application source or
send source to Copilot. Apply asks for the displayed approval code and requires
a Git working tree with no tracked workload changes. It creates a local review
branch, checks the source hashes again and edits only a catalog-qualified,
unambiguous attachment pattern: CrewAI bootstrap, PydanticAI `Agent(...)`,
LangChain `create_agent(...)`, Google ADK agent construction, Claude options,
Agno `Agent(...)`, direct LlamaIndex `FunctionTool.from_defaults(...)`, direct
OpenAI Agents `FunctionTool(...)` handlers, explicit custom-Python tool
dispatchers, or smolagents `agent.run(task)`
with an explicit `session_id`. It skips
ambiguous and already handwritten integration paths. Unrelated
tracked source edits must be committed or stashed first; preview-generated
`.agenticdome` artifacts do not count as a source conflict. It also
adds reviewed, secret-free integration files. The CLI does not commit, push
or deploy. For other frameworks or indirect paths, attach protection manually
at the real prompt ingress, final tool executor, receiving delegation,
retrieval and output/stream egress boundaries. If no safe existing-source edit
is found for an application target, apply refuses rather than presenting
generated files as protection. The explicit MCP target below can add review
files, but does not claim an existing forwarder was protected.
Before making later edits, `agenticdome integrate undo` can restore only the
unchanged files it applied; it refuses to overwrite subsequent customer work.
If you preview the workload again after an approved edit, the CLI archives the
earlier local record and preserves its backup. Use
`agenticdome integrate undo --revision <earlier-approval-code>` to target that
older revision; a newer edit touching the same file must be reviewed and
undone first.
The older `agenticdome plan` and `agenticdome scaffold` commands remain as
advanced, unapplied review-only options.

| Workload path | Current guided result |
| --- | --- |
| Bespoke Python tool dispatcher with explicit `tool_name`, `tool_args`, trusted `agent_id` and `session_id` | Exact decorator proposal; sync and async handlers supported. It gates that function only. |
| CrewAI, PydanticAI, LangChain `create_agent`, Google ADK, Claude, Agno, direct LlamaIndex `FunctionTool`, direct OpenAI Agents `FunctionTool`, exact smolagents run | Exact edit only where the local AST and signed catalog agree. Other paths in the same workload still need review. |
| Microsoft Agent Framework, AutoGen, Microsoft AI Foundry, AWS Bedrock | Framework-specific hook plan, but no generic source rewrite: registration and tool-executor contracts depend on the customer's wiring. |
| Python MCP hosts/gateways, TypeScript MCP, generic TypeScript | Review files and protocol-specific steps; the customer must route the actual forwarder or handler through the boundary. |
| OpenClaw | Use the native plugin installation, consent and runtime verification path, not a Python source edit. |

This table describes onboarding automation, **not** total SDK protocol support or
production protection. No static edit can certify that all raw tool routes,
delegation receivers, outputs and customer permissions are guarded.

### Prove one real action path

Use a safe test fixture, never a real payment, deletion, or production tool.
Install `ExecutionSpy` around the actual business handler **in your test
setup**, and invoke the normal application route. For example, if your app
allows its refund handler to be injected in a test:

```python
from agenticdome_sdk.action_path_proof import ExecutionSpy

def test_blocked_refund_reaches_firewall(app_factory, test_client):
    spy = ExecutionSpy("billing.refund")
    app = app_factory(refund_handler=spy.wrap(lambda **kwargs: None))
    response = test_client(app).post("/refund", json={"order_id": "fixture-only"})
    assert response.status_code == 403  # Adapt to your application's contract.
    spy.assert_calls(0)
```

The test must really reach the selected framework adapter and assigned
sidecar. Set the **Runtime / SDK** key, not the Copilot key, then run:

```bash
agenticdome verify-action --tool billing.refund --expect-verdict BLOCKED --expect-executed no -- pytest -q tests/test_blocked_refund.py
```

Run a separate allowed fixture with `--expect-verdict ALLOWED
--expect-executed yes` and `spy.assert_calls(1)`. The command emits no prompt,
arguments, test stdout, token or source. `passed` requires exactly one live-mode
SDK tool decision through a recognised adapter and a matching assertion from
the handler spy. A direct SDK call, missing spy, failed test, mismatched
verdict or multiple matching calls reports `incomplete`. This is
customer-operated integration evidence, not proof that *every* production
route is covered; confirm the corresponding retained sidecar decision and
repeat for consequential routes, A2A/MCP delegation and output boundaries.

### MCP: same review flow, different attachment boundary

From one deployable MCP workload, run `agenticdome mcp protect`, then
`agenticdome integrate preview --target mcp`. Review the exact local patch and
`AGENTICDOME-CHANGES.md`. After explicit approval, `agenticdome integrate
apply` creates a Git branch and adds only missing MCP registry, wrapper and
review files; it does not edit an existing client/server forwarder. If no new
MCP review file remains, apply refuses. Use `agenticdome integrate undo` only
before changing those files yourself; it will not remove changed customer work.

Manually connect the reviewed wrapper to the real MCP request and response
forwarder, provide authenticated identity and genuine purpose, route clients
through it, and test allowed and blocked calls. Then run `agenticdome inspect
--output agenticdome-inspection.json` and `agenticdome mcp verify`. Neither
the added files nor a passing packaged transport rehearsal alone prove that
every customer MCP path is intercepted.

### OpenClaw: native plugin rather than a source patch

OpenClaw protection is installed and enabled through the official OpenClaw
plugin/config commands in its onboarding page. Those commands change the
active gateway configuration; plan a safe restart window. `agenticdome
openclaw protect` checks plugin registration, consent and hook contract in a
separate CLI process, while `agenticdome openclaw verify` adds workload and
SDK-to-sidecar decision evidence. Check the serving Gateway with
`openclaw gateway status --require-rpc`, then exercise a safe tool call
through it and inspect the corresponding AgenticDome runtime decision. CLI-local
registration and sidecar probes alone do not prove a Gateway hook fired.
`agenticdome integrate apply` does not install, configure or undo the active
OpenClaw plugin. Native hooks need no source rewrite; custom skill paths that
bypass them require a reviewed `protectedExecute()` attachment and tests.

The separate Control Panel download, `agenticdome-onboarding.json`, is a tenant
connection reference. It contains confirmed Step 2 choices, tenant ID,
assigned API base and environment-variable names. It contains no key, source
or executable patch and is not consumed automatically by the CLI. Store the
real Runtime/SDK key separately in an environment variable or secret manager.

Import the refreshed `agenticdome-inspection.json` and the generated
`.agenticdome/verification.json` into Developer Integration. These contain
bounded metadata and pass/fail evidence only; they do not upload the
repository, include test output or apply the patch.

## Step 4: verify before production

Verification has four distinct evidence classes:

1. Static discovery finds the required prompt, tool and output categories.
2. Customer application tests exercise the real framework attachment points.
3. Customer tenant verification proves the hidden managed Runtime/SDK key is
   bound to the exact tenant and checks fixed allowed/blocked decisions on the
   assigned sidecar without executing either tool.
4. AgenticDome Admin confirms allocation, configuration synchronisation and
   runtime readiness. A sovereign operator also provides the agreed
   customer-environment evidence.

The local command consumes the workload's configuration, a fresh static scan
and any detected `pytest`/`npm test` suite. It writes
`.agenticdome/verification.json` with fixed decision outcomes, boundary gaps,
test runner exit status, readiness and a digest; source and test output are not
included. After that file is imported, the Control Panel calls
`/tools/mesh/topology` and `/tools/guardrail/validate` on the assigned sidecar
to prove exact tenant binding and one allowed/redacted plus one blocked result.
It does not execute a customer tool or instantiate the selected framework.

This onboarding gate does **not** depend on the central AgenticDome Workforce
sandbox. Local tests run on the customer machine or CI, and tenant proof calls
the sidecar assigned by the current control plane. The same flow works on a
regional control plane once the onboarding release and migration are deployed,
the sidecar is reachable, a tenant Runtime/SDK key exists and desired/applied
runtime configuration matches. Sovereign tenants use the recorded
customer-hosted endpoint after provisioning is ready.

For a developer-side live check after credentials have been placed in the
customer secret manager:

```bash
unset AGENTICDOME_MODE
export AGENTICDOME_API_BASE="https://your-assigned-sidecar.example"
export AGENTICDOME_API_KEY="your_runtime_sdk_key"
export AGENTICDOME_TENANT_ID="your_tenant_id"
agenticdome verify --live
```

`agenticdome verify --live` uses fixed policy payloads. It complements—rather
than replaces—the customer application's own test suite and the platform's
full release qualification.
