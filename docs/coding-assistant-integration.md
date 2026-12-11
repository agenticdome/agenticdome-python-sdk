# AgenticDome Coding-Assistant Integration

Use these local tools when a developer asks a coding assistant to protect a workload with AgenticDome. The tools inspect the repository, preview the integration, apply reviewed edits only to a local `agenticdome/*` branch, write CI templates only on a local `agenticdome/*` branch, run verification, prove the inert canary and export `AgenticDome_Integration.md`.

## Local MCP server

Point coding assistants that support MCP stdio servers at the workload root and run:

```bash
agenticdome --path . coding-assistant mcp-server
```

The server exposes `inspect_workload`, `get_integration_plan`, `apply_plan_to_review_branch`, `run_verification`, `prove_canary`, `run_ci_dry_run`, `export_integration_report` and `write_ci_templates`. It does not upload source, push, merge or deploy. Mutating calls still use the same local review-branch checks as the CLI.

The server also exposes read-only `agenticdome://assistant-instructions/{codex,claude-code,cursor,copilot}` resources and matching MCP prompts named `codex`, `claude-code`, `cursor` and `copilot`. They contain the same local safety instructions written by `write_ci_templates`: inspect and plan first, apply edits only through a local `agenticdome/*` review branch, never push, merge, deploy or print credentials.

```bash
agenticdome coding-assistant manifest
agenticdome coding-assistant inspect_workload
agenticdome coding-assistant get_integration_plan
agenticdome integrate preview
agenticdome coding-assistant apply_plan_to_review_branch --arguments '{"approval_code":"<code from preview>"}'
agenticdome coding-assistant run_verification --arguments '{"run_tests":true}'
agenticdome coding-assistant prove_canary
agenticdome coding-assistant run_ci_dry_run --output .agenticdome/ci-dry-run-summary.json
agenticdome --path services/agent-api coding-assistant run_ci_dry_run --output .agenticdome/ci-dry-run-summary.json
agenticdome coding-assistant export_integration_report
```

Rules for assistants:

- Do not push, merge, deploy, read `.env` files or print secrets.
- Use `apply_plan_to_review_branch` for any generated edit. It must leave the worktree on a local `agenticdome/*` branch.
- Use `write_ci_templates` only in a Git worktree. It creates or reuses a local `agenticdome/*` review branch before writing workflow files.
- `run_ci_dry_run` runs the inert canary proof by default. If the local runtime is unavailable, the summary records `needs_attention` for the canary proof instead of claiming proof.
- The packaged CI templates render `.agenticdome/ci-dry-run-summary.json` into `.agenticdome/ci-dry-run-summary.md` and validate `.agenticdome/ci-dry-run-manifest.json` before commenting or uploading artifacts. That validation requires the review-only flags for source upload, push, merge and deploy to stay false, checks the guided preview patch digest and byte count, checks the markdown summary digest and byte count, and writes `.agenticdome/ci-upload-artifacts.txt` from the validated manifest paths before using any item in a PR or MR comment or artifact bundle. The local dry run writes the same upload-list path for offline review. GitHub uses that rendered summary for the step summary and pull request comment; GitLab prints it and uploads it as an artifact. The dry run also writes `.agenticdome/integration-plan.json` so reviewers can inspect the catalogue-bound plan used for the report. The inspection and verification JSON are bound to the generated `AgenticDome_Integration.md` digest, and the CI summary records the matching report-manifest digest, so the reviewed bundle can be imported together after human review.
- Treat Stage 1 launcher, Stage 2 identity, Stage 4 canary and Stage 6 discovery contracts as the installed SDK's current contract until those Phase 11 branches are merged.
- Import the generated `agenticdome-inspection.json`, `.agenticdome/integration-plan.json`, `.agenticdome/scaffold/guided-integration.patch`, `.agenticdome/verification.json`, `.agenticdome/canary-proof.json`, `.agenticdome/report-manifest.json`, `.agenticdome/ci-dry-run-summary.json`, `.agenticdome/ci-dry-run-summary.md`, `.agenticdome/ci-dry-run-manifest.json` and `AgenticDome_Integration.md` in the portal only after reviewing them.

## CI Dry Run

Generate the review workflow files from the workload root:

```bash
agenticdome coding-assistant write_ci_templates
```

`write_ci_templates` writes:

- `.github/workflows/agenticdome-integration.yml`
- `.gitlab/agenticdome-integration.yml`
- `.agenticdome/assistant-instructions/{claude-code,codex,copilot,cursor}.md`
- `.agenticdome/ci-template-manifest.json`

The generated templates are review-only. They require OIDC federation, fail if legacy `AGENTICDOME_API_KEY`, `AGENTICDOME_RUNTIME_API_KEY` or `AGENTICDOME_TOKEN` environment variables are present, run `agenticdome --path "$AGENTICDOME_WORKLOAD_PATH" coding-assistant run_ci_dry_run --output .agenticdome/ci-dry-run-summary.json`, render `.agenticdome/ci-dry-run-summary.md`, validate the CI dry-run manifest digest and review-only flags, write `.agenticdome/ci-upload-artifacts.txt` from the validated manifest paths, then upload the complete artifact bundle listed above.

GitHub posts the rendered summary to the job summary and, on same-repository pull requests, updates a bounded `<!-- agenticdome-integration-preview -->` comment. Fork or cross-repository pull requests skip commenting and keep the downloadable artifacts. It only opens a review pull request when a human manually starts `workflow_dispatch` with `open_review_pr=true` and provides `AGENTICDOME_REPOSITORY_CONNECTION_UUID`.

GitLab prints the rendered summary and, on same-project merge-request pipelines, updates the merge request note through the job token. Fork or cross-project merge requests skip commenting and keep the downloadable artifacts. It only opens a review merge request from a manual web pipeline with `AGENTICDOME_OPEN_REVIEW_MR=true` and `AGENTICDOME_REPOSITORY_CONNECTION_UUID`.

The optional PR/MR path reuses AgenticDome Connect's repository-review flow. It does not merge, push to protected branches or deploy.
