# Docker and Compose rollout guide

Use this path when the workload already runs in a container or Compose stack
and the platform team can control the image or override file.

## Recommended path

For base-image rollout, use the reference Dockerfiles under:

```text
deploy/platform/docker/python/Dockerfile
deploy/platform/docker/node/Dockerfile
```

For an existing image, use `deploy/platform/docker/compose.override.yml` and
mount a workload identity token read-only:

```bash
AGENTICDOME_IDENTITY_PROVIDER=generic-oidc
AGENTICDOME_WORKLOAD_IDENTITY_ISSUER=https://issuer.example.invalid
AGENTICDOME_WORKLOAD_IDENTITY_AUDIENCE=https://runtime.example.invalid/identity
AGENTICDOME_WORKLOAD_TOKEN_FILE=/var/run/agenticdome/workload/token
AGENTICDOME_EXECUTION_BROKER_MODE=observe
```

Keep tenant API keys out of images. Use a fake local token only in fixture tests.

## Evidence to keep

Keep the image or Compose override review, mounted identity proof source,
startup hook report, retained real runtime decision and canary proof. A built
image or changed entrypoint does not prove a runtime decision.

## Fixture boundary

The repository fixture proves Compose shape and local simulator canary behavior.
It does not prove a Docker daemon run, image publishing, registry policy or
tenant rollout approval.
