# Kubernetes rollout guide

Use this path when a platform team wants SDK attachment through Kubernetes
admission rather than changing each workload command by hand.

## Recommended path

1. Install Runtime Grid with the admission webhook enabled.
2. Configure the tenant-approved workload identity rule for the service account
   that will run the workload.
3. Label the namespace or workload explicitly:

```bash
kubectl label namespace agent-workloads agenticdome.io/protect=true
```

4. Keep the default execution broker mode at observe.
5. Start with one fixture workload and review the startup hook report before a
   wider namespace rollout.

The webhook rewrites supported Python and Node entrypoints to:

```bash
agenticdome run -- <original command>
```

Unlabelled pods stay unchanged. Pods can opt out with
`agenticdome.io/protect=false` unless they also request the explicit
Runtime Grid path.

## Evidence to keep

Keep the mutated-pod annotation, projected service-account identity proof,
startup hook report, retained real runtime decision and canary proof together.
Do not label the workload protected, proven or enforcing from the mutation
annotation alone.

## Fixture boundary

The repository fixtures prove manifest shape, label selection, safe entrypoint
rewriting and fail-open behavior. They do not prove live cluster admission,
tenant trust-rule approval or production traffic.
