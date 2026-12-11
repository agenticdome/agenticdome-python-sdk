# Cloud Run rollout guide

Use this path when a Cloud Run service can run the SDK container entrypoint and
use a Google service-account identity token for workload federation.

## Recommended path

1. Build from the Docker path or apply the same `agenticdome run --` entrypoint
   in the service image.
2. Configure observe-first environment:

```bash
AGENTICDOME_PLATFORM_ROLLOUT=cloud-run
AGENTICDOME_EXECUTION_BROKER_MODE=observe
AGENTICDOME_IDENTITY_PROVIDER=gcp-compute-engine
```

3. Approve the service account and audience in the workload federation setup.
4. Deploy to a test service first and review the startup hook report.
5. Keep enforcement off until retained real runtime decisions and canary proof
   exist for the service.

## Evidence to keep

Keep the reviewed service manifest, service-account proof, startup hook report,
retained runtime decision and canary proof. A deployed revision alone is rollout
evidence, not proof that the decision path is proven.

## Fixture boundary

`deploy/platform/cloud-run/service.yaml` is a static recipe fixture. It proves
configuration shape only. It does not contact Google Cloud, publish images or
prove live Cloud Run traffic.
