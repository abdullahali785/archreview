<p align="center">
  <img src="docs/logo.svg" width="88" height="88" alt="ArchReview logo">
</p>

<h1 align="center">ArchReview</h1>

<p align="center"><b>Design and architecture review for Python pull requests, in your own GitHub Actions.</b></p>

<p align="center">
  <a href="https://github.com/abdullahali785/archreview/releases"><img src="https://img.shields.io/github/v/release/abdullahali785/archreview?label=release" alt="Latest release"></a>
  <a href="https://github.com/marketplace/actions/archreview"><img src="https://img.shields.io/badge/Marketplace-ArchReview-2f6feb?logo=github" alt="GitHub Marketplace"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
</p>

<p align="center">
  <a href="https://abdullahali785.github.io/archreview/">Website</a> ·
  <a href="https://github.com/abdullahali785/Food-Delivery/pull/1">Live example</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="SECURITY.md">Security</a>
</p>

ArchReview reads each pull request and comments only on **design** problems: a change that
breaks its callers, code that copies or bypasses what already exists, a layer importing what it
shouldn't, a new import cycle, state shared by accident. Facts like broken calls, cycles and rule
breaks are worked out **by code**; the AI explains the rest. The merge confidence score is also
computed by code. About **$0.02 a review**, and **the PR's code never runs**.

<p align="center">
  <a href="https://github.com/abdullahali785/Food-Delivery/pull/1"><img src="docs/readme-summary.png" width="720" alt="ArchReview's summary comment on a pull request: merge confidence 0/10, then two critical breaking changes (eta_minutes and PricingService.quote, with the callers that still use the old form), refund logic in the wrong place and a new import cycle, each with its fix"></a>
  <br><sub>A real review on the public demo repository <a href="https://github.com/abdullahali785/Food-Delivery/pull/1">Food-Delivery, PR #1</a>.</sub>
</p>

## Quick start

1. Add your Anthropic API key as a repository secret named `AI_API_KEY` (Settings → Secrets and variables → Actions).
2. Copy [`templates/archreview.yml`](templates/archreview.yml) to `.github/workflows/archreview.yml`.
3. Run it once by hand (Actions → **ArchReview** → Run workflow) to index your default branch.

That's it: every pull request is now reviewed.

<details>
<summary><b>Show the workflow file</b> (<code>.github/workflows/archreview.yml</code>)</summary>

```yaml
# ArchReview. Copy this file to .github/workflows/archreview.yml and add an AI_API_KEY secret
# (Settings -> Secrets and variables -> Actions). Then run it once by hand (Actions tab ->
# ArchReview -> Run workflow): it indexes your default branch and reviews the code already there.
# After that, every pull request is reviewed. Change `main` below if your default branch has
# another name. If you change review-label, change it in the review job's `if:` line too.
# PRs from forks: also add archreview-forks.yml (optional).
name: ArchReview
run-name: >-
  ${{ github.event_name == 'pull_request' && format('Review PR #{0}', github.event.pull_request.number)
  || github.event_name == 'workflow_dispatch' && 'Index + baseline of main' || 'Index main' }}

on:
  pull_request:
    types: [opened, synchronize, reopened, labeled]
  push:
    branches: [main]
  workflow_dispatch:
    inputs:
      full-review:
        description: "Baseline: also review every file (costs more; skipped if over max-cost)"
        type: boolean
        default: false
  # Caches are deleted after 7 days unread; a run every ~5 days keeps the index on quiet repos.
  schedule:
    - cron: "17 6 */5 * *"

permissions: {}

jobs:
  # Pull requests. Checks out the BASE branch (trusted code): never the PR's code.
  review:
    if: github.event_name == 'pull_request' && (github.event.action != 'labeled' || github.event.label.name == 'ai-review')
    runs-on: ubuntu-latest
    timeout-minutes: 10
    permissions:
      contents: read
      pull-requests: write
    concurrency:
      group: archreview-pr-${{ github.event.pull_request.number }}
      cancel-in-progress: true
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
        with:
          ref: ${{ github.base_ref }}
          persist-credentials: false
      - uses: abdullahali785/archreview@v1
        with:
          mode: review
          api-key: ${{ secrets.AI_API_KEY }}

  # Index of the default branch (similar-code search): on every push, every ~5 days, and first
  # thing in a by-hand run.
  index:
    if: github.event_name != 'pull_request'
    runs-on: ubuntu-latest
    timeout-minutes: 30
    permissions:
      contents: read
    concurrency:
      group: archreview-index
      cancel-in-progress: false
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
        with:
          persist-credentials: false
      - uses: abdullahali785/archreview@v1
        with:
          mode: index

  # Baseline: a by-hand run reviews the code already on the default branch, after the index.
  baseline:
    if: github.event_name == 'workflow_dispatch'
    needs: index
    runs-on: ubuntu-latest
    timeout-minutes: 60
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
        with:
          persist-credentials: false
      - uses: abdullahali785/archreview@v1
        with:
          mode: setup
          api-key: ${{ secrets.AI_API_KEY }}
          full-review: ${{ inputs.full-review }}
```

</details>

To review pull requests from forks too, also copy [`templates/archreview-forks.yml`](templates/archreview-forks.yml).

## What it catches

- **Breaking changes:** a function gains a required parameter, but callers still use the old form.
- **Import cycles** and **layer breaks** (from your rules file).
- **Duplicated logic** and **bypassed abstractions**, citing the existing code.
- **Misplaced responsibility**, **hidden shared state**, coupling and testability problems.
- **Breaks of your team's rules** in `AGENTS.md`, `CLAUDE.md` or `ARCHITECTURE.md`.

Each problem gets an inline comment on the line, with a fix:

<p align="center">
  <a href="https://github.com/abdullahali785/Food-Delivery/pull/1"><img src="docs/readme-inline.png" width="720" alt="An inline review comment on the changed quote() signature: PricingService.quote now requires region, but two callers still use the old signature; with the fix"></a>
</p>

## How it works

<p align="center">
  <img src="docs/how-it-works.svg" width="820" alt="How ArchReview works: the pull request (read as data, never run) and your default branch (index, rules file, team guidelines) go into ArchReview in your Actions runner: facts by code, AI review with your key, then checked by code. Out come a summary comment and inline comments.">
</p>

Code finds the facts, the AI reviews the design, and code checks the result before anything is posted.

## Settings

All optional, set under `with:` in the workflow file.

| Input | Default | What it does |
|---|---|---|
| `model` | `claude-sonnet-5-5` | AI model |
| `max-calls` | `1` | AI calls per review (1–8). Raise it for big PRs |
| `note-findings` | `folded` | Where note findings show: `folded`, `summary` or `off` (the old name `low-findings` still works) |
| `trusted-authors` | `OWNER,MEMBER,COLLABORATOR` | Reviewed automatically. Anyone else needs the `ai-review` label |
| `footer-link` | `true` | Link to ArchReview in the comment's last line |

## Architecture rules (optional)

Add `.architecture-review.yml` to your default branch:

```yaml
layers:              # top to bottom: a layer may import only layers below it
  - shop.api
  - shop.orders
  - shop.db
forbidden:
  - from: shop.api
    import: sqlite3
    why: "API code must go through OrderRepository"
```

## Cost

You pay your AI directly. No subscription.

## Tested

Before every release, it reviews 19 test pull requests with known answers. [See the results](EVAL.md).

## Security

The PR's code is never run, your key only reaches the AI step, and your code goes only to your AI. Details: [SECURITY.md](SECURITY.md).

## Badge

Using ArchReview? Show it in your README: [![Reviewed by ArchReview](https://img.shields.io/badge/reviewed%20by-ArchReview-0d2a4f)](https://github.com/marketplace/actions/archreview)

```markdown
[![Reviewed by ArchReview](https://img.shields.io/badge/reviewed%20by-ArchReview-0d2a4f)](https://github.com/marketplace/actions/archreview)
```

## License

[MIT](LICENSE). Found a problem? [Open an issue](https://github.com/abdullahali785/archreview/issues). Want to help? See [CONTRIBUTING.md](CONTRIBUTING.md).

<sub>ArchReview is an independent project, not affiliated with GitHub.</sub>
