# Workload federation guide

Use workload federation when a runtime can prove who it is with an identity it already has. This keeps long-lived Runtime API keys out of new SDK and Gateway deployments.

Federation does not make a workload protected by itself. The portal still needs retained hook, route, decision, canary or enforcement evidence before it can label a path protected, proven or enforcing.

## What the tenant approves

Each trusted workload source is tenant configured. A manager records:

| Field | Purpose |
|---|---|
| Issuer | The identity provider that signs the workload proof. |
| Audience | The AgenticDome audience expected in the proof. |
| Subject or claim pattern | The exact service account, job, role or workload allowed to exchange proof. |
| Deployment or workload mapping | The AgenticDome workload, sidecar or route that may use the exchanged identity. |

The exchange validates signature, issuer, audience, validity time and the configured claims. Reusing the same proof inside its validity window is rejected by the exchange ledger. The issued AgenticDome identity is short lived and renewed in the background, not on the decision hot path.

## SDK path

Federation applies to workloads that start with a platform identity: Kubernetes
service accounts, AWS IAM roles (Lambda), Google Cloud Run service accounts,
Azure Managed Identity, or generic OIDC tokens. Set the identity variables from
your platform rollout (`AGENTICDOME_IDENTITY_DEPLOYMENT` and the provider or
token file) together with `AGENTICDOME_API_BASE` and `AGENTICDOME_TENANT_ID`,
then start the workload as usual:

```bash
agenticdome run -- python app.py
```

When federation is configured, the SDK uses the workload proof instead of a Runtime API key for guarded runtime calls.
Outside those platforms (a laptop, VM or plain server), the running process
needs `AGENTICDOME_API_KEY`. `agenticdome login --scope workload:login` records
a browser-approved developer session for a workload; it does not supply the
running process with a credential. If the proof source is missing or rejected, follow the tenant's configured fail mode and keep the app in observe unless the tenant explicitly chose a stricter posture.

## Gateway path

For a sidecar:

```bash
agenticdome login --scope gateway:deploy
agenticdome gateway up
```

Gateway callers should send approved platform identity where available. Callers without one use a Runtime API key, which is recorded separately from keyless identity evidence.

## Provider notes

| Provider | Fixture-backed status in this worktree | Customer setup |
|---|---|---|
| Kubernetes service account | Exchanged through the managed identity endpoint in local fixtures. | Project a token with the AgenticDome audience and bind the exact service account subject to the deployment. |
| GitHub Actions OIDC | Exchanged through local signed fixture tokens. | Set `permissions: id-token: write`, use the approved audience, and bind the expected repository, ref or environment subject. |
| AWS IAM role | Covered by the local AWS role proof implementation and fixture tests in this branch. | Bind the expected account, role ARN and audience. Use signed AWS proof for the workload or Gateway sidecar. |
| Google Compute Engine | Covered by the local Compute Engine identity fixture from Stage 2. | Attach a dedicated service account to the VM and bind that service account subject to the deployment. |
| Generic OIDC | Covered by local signed fixture tokens. | Configure issuer, audience and exact subject or claim patterns for the workload source. |
| Azure Managed Identity | Recipe only in this worktree; final provider acceptance remains open in the Stage 2 report. | Do not mark Azure keyless runtime access proven until the tenant has a tested provider rule and retained exchange evidence. |

## Evidence checklist

Before using keyless copy in product or onboarding claims, check:

- The trusted source rule is saved for the tenant and exact workload or sidecar.
- The latest exchange succeeded and records the proof type without storing the proof token.
- SDK or Gateway traffic produced a retained decision on the real path.
- Any enforcement claim has replay, canary and manager approval evidence for the exact tool or route.

Do not paste live tokens into reports, screenshots or issue trackers. Use the portal's test box only with fixture or customer-approved proof material, and never store the pasted token.
