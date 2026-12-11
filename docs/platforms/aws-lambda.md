# AWS Lambda rollout guide

Use this path when a Lambda function should load the SDK without editing the
handler source.

## Recommended path

1. Package the local wrapper fixture from `deploy/platform-injection/lambda`.
2. Attach the layer to a test function.
3. Configure the function with observe-first settings:

```bash
AWS_LAMBDA_EXEC_WRAPPER=/opt/agenticdome-lambda-wrapper
AGENTICDOME_PLATFORM_ROLLOUT=lambda-layer
AGENTICDOME_EXECUTION_BROKER_MODE=observe
AGENTICDOME_AGENT_FRAMEWORK=lambda
AGENTICDOME_IDENTITY_PROVIDER=aws-iam-role
AGENTICDOME_AWS_REGION=$AWS_REGION
```

4. Approve the function IAM role as the workload identity proof source.
5. Run one harmless invocation and review the startup hook report plus runtime
   decision evidence.

The wrapper prepends the Python SDK path or Node preload supplied by the layer.
It does not change the handler source.

## Evidence to keep

Keep the layer version or package digest, function IAM role proof, startup hook
report, retained runtime decision and canary proof. A successful cold start is
not a protected or proven decision path.

## Fixture boundary

The repository fixture proves wrapper packaging and simulator canary behavior.
It does not prove Lambda RIE blocking, live AWS identity exchange or a published
layer.
