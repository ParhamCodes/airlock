# 🔐 Airlock

**See what each pull request grants your CI.**

Airlock reads the workflow files a PR changes and comments with a map of the new trust and privilege it introduces: third-party actions, permission escalations, dangerous triggers, and secrets exposed to outside code. The risk a diff hides and code review skims past.

![License](https://img.shields.io/badge/license-MIT-0f6b4f?style=flat-square) ![GitHub Action](https://img.shields.io/badge/type-GitHub_Action-33415c?style=flat-square) ![No SaaS](https://img.shields.io/badge/backend-none-7d3c98?style=flat-square)

## The problem

One line in a `.github/workflows` file can hand your repository secrets to a third party, give a token write access, or make CI run untrusted code from a fork. In a diff these look harmless. The `tj-actions/changed-files` compromise in 2025 leaked secrets from thousands of repositories through exactly this blind spot.

Reviewers read application code closely and skim the YAML. Airlock reads the YAML.

## What it does

On every PR that touches a workflow file, Airlock posts one comment covering:

- **New third-party actions**, and whether they are pinned to a commit SHA or a mutable tag that can be swapped under you.
- **Permission escalations** when the workflow or a job gains write access.
- **Dangerous triggers** like `pull_request_target` and `workflow_run` that run privileged, with secrets in scope.
- **Secret exposure** when a secret becomes reachable by a job that runs third-party code.

It draws the change as a trust map so the new edges are obvious at a glance.

## Example

A PR flips `pull_request` to `pull_request_target`, broadens permissions, and adds an unpinned vendor action that reads two secrets. Airlock comments:

> **5 findings** · 🔴 5 high
>
> | | Finding |
> |--|--|
> | 🔴 | **Dangerous trigger `pull_request_target` added** — runs with write access and secrets even for fork PRs. |
> | 🔴 | **New third-party action `some-vendor/deploy-action@v3` is not pinned** — the code it runs can change at any time. |
> | 🔴 | **Workflow now grants write access to `contents`** — a broader token widens the blast radius of a compromised step. |
> | 🔴 | **Workflow now grants write access to `id-token`** — enables cloud OIDC federation from CI. |
> | 🔴 | **Secrets reachable by third-party code in job `publish`** — `NPM_TOKEN`, `AWS_ACCESS_KEY_ID` sit in a job that runs a third-party action. |

```mermaid
graph LR
  t0["push"]:::ok
  t1["pull_request_target ⚠"]:::danger
  j_publish(["publish"]):::job
  t0 --> j_publish
  t1 --> j_publish
  j_publish_a0["some-vendor/deploy-action @v3 ⚠"]:::danger
  j_publish --> j_publish_a0
  j_publish_a0 -.->|reads| j_publish_s
  j_publish_s[["🔑 NPM_TOKEN, AWS_ACCESS_KEY_ID"]]:::secret
  classDef ok fill:#e8f0eb,stroke:#0f6b4f,color:#1c2320
  classDef danger fill:#fde2e1,stroke:#c0392b,color:#1c2320
  classDef job fill:#eef1f6,stroke:#33415c,color:#1c2320
  classDef secret fill:#f3e8f6,stroke:#7d3c98,color:#1c2320
```

## Install

```yaml
# .github/workflows/airlock.yml
name: Airlock
on:
  pull_request:
permissions:
  contents: read
  pull-requests: write
jobs:
  airlock:
    runs-on: ubuntu-latest
    steps:
      - uses: ParhamCodes/airlock@v1
```

That is the whole setup. Airlock needs `pull-requests: write` to post its comment, and nothing else. To block a merge on high-severity changes, add `with: { fail-on: high }`.

## What Airlock flags

| Check | Severity |
|-------|----------|
| `pull_request_target` / `workflow_run` trigger added | high |
| New third-party action, unpinned | high |
| Workflow-level write permission granted | high |
| Secret reachable by a third-party action | high |
| New third-party action, pinned to a SHA | medium |
| Job-level write permission granted | medium |
| Existing third-party action still unpinned | low |

## Why it is different

- **PR-native.** The answer shows up in review, where the decision is made, not in a dashboard nobody opens.
- **Deterministic.** It parses workflow structure. No model, no guessing, no false-positive noise.
- **No account, no SaaS.** It runs in your CI and talks only to GitHub.

## How it works

Airlock fetches the before and after version of each changed workflow file, parses triggers, permissions, `uses:` references, and secret usage, then diffs the two so the comment shows only what the PR introduces. First-party actions (`actions/*`, `github/*`, and your own org) are treated as trusted.

## Local use

Preview the comment for any change without opening a PR:

```bash
npm install
npx tsx src/cli.ts fixtures/before.yml fixtures/after.yml
```

## Roadmap

- Resolve reusable workflows and composite actions
- Detect egress and `curl | bash` patterns in `run:` steps
- Policy file for an allowed-action list and required pinning

## License

MIT
