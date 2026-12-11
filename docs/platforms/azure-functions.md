# Azure Functions rollout guide

Use this path when an Azure Functions app can use a startup hook or container
image and Azure Managed Identity for workload federation.

## Recommended path

1. Choose the platform startup hook or container image path.
2. Configure observe-first app settings:

```bash
AGENTICDOME_PLATFORM_ROLLOUT=azure-functions
AGENTICDOME_EXECUTION_BROKER_MODE=observe
AGENTICDOME_IDENTITY_PROVIDER=azure-managed-identity
```

3. Approve the managed identity, tenant and resource or audience explicitly in
   the workload federation setup.
4. Run one harmless invocation and review startup hook plus retained runtime
   decision evidence.

Do not copy tenant API keys into application settings for the recommended path.
Retained legacy credential evidence is a fallback identity signal only.

## Evidence to keep

Keep the reviewed app settings, managed-identity proof, startup hook report,
retained runtime decision and canary proof. A configured managed identity alone
does not prove SDK attachment or a runtime decision.

## Fixture boundary

`deploy/platform/azure-functions/app-settings.json` is a static recipe fixture.
It proves configuration shape only. It does not contact Azure, publish function
code or prove live Azure Functions traffic.
