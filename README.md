# Hermes Security Review

Automated diff and Git-operation security reviews with a dedicated Hermes auxiliary model.

## Purpose and use cases

Add a security-focused review layer to engineering work at turn boundaries and selected Git operations. Use configured review credentials, existing project rules and the native verification flow; this supplements, rather than replaces, deterministic security tests.

Typical use cases:

- Review an authentication or authorization change before publishing it.
- Inspect successful commits and pushes for security-relevant regressions; run an explicit review before publishing.
- Investigate suspicious changes with the bundled security-review skill and review status commands.

## Installation

Requires [Hermes Agent](https://github.com/NousResearch/hermes-agent) 1.0.0 or a compatible later 1.x release with the native plugin manager.

```bash
hermes plugins install isyuricunha/hermes-security-review --no-enable
hermes plugins doctor security-review --ci
```

Configure the auxiliary model route below before enabling with `hermes plugins enable security-review`. Automated reviews may consume model quota.

## Migrating an existing installation

The installed plugin ID is now `security-review`. Existing installations using `ella-security-review` must be migrated explicitly: the native Git updater does not rename non-catalog installations. Back up any plugin-local files, state and configuration first. Stop or disable the old instance using the native plugin manager, migrate its configuration entry and state to the new ID, and install the new name with the instructions above. Do not enable both names at once. Preserve existing state and permissions; do not use a forced reinstall to overwrite a different plugin.

## Update and removal

```bash
hermes plugins update security-review
hermes plugins disable security-review
```

Use the activation information printed by Hermes. Start a new session when required; restart an existing gateway only when idle if Hermes reports that it is necessary.

## Review availability

The system prompt and `/security-review status` reflect the effective review settings. A zero `agent.max_verify_nudges` prevents Hermes from calling `pre_verify`. With that budget the plugin skips turn-end snapshots and reports that layer as off. Git event reviews and project patterns keep their own settings. On older hosts without a budget reader, eligibility depends on actual hook dispatch. Use `/security-review status` for recent outcomes. The `last` subcommand shows the latest delivered findings, not the reviewed SHA or a clean verdict. Correlate the outcome with the actual diff or revision independently. A silent hook cannot certify a change.

## Verification

Run `hermes --run-module unittest discover -s . -p test_compat.py` with Hermes 1.0 installed. Review the plugin and its permissions before enabling it.

## Configuration

Configure the native `auxiliary.security_review` model route before enabling automated reviews. Reviews can consume provider quota. For example, to use Git-event reviews and project rules without automatic turn-end reviews, merge the following into the active profile configuration:

```yaml
plugins:
  entries:
    security-review:
      settings:
        stop_review: false
        commit_review: true
        push_review: true
        project_patterns: true
```

Commit and push reviews are triggered after a successful Git operation observed by the plugin; they do not block publication. Use the bundled security-review skill and appropriate checks before publishing when a pre-publication review is required. Check `/security-review status` after changing settings. The included NOTICE and third-party license files describe upstream material and licensing.

## Releases

[![CI](https://github.com/isyuricunha/hermes-security-review/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/isyuricunha/hermes-security-review/actions/workflows/test.yml) [![Release](https://img.shields.io/github/v/release/isyuricunha/hermes-security-review)](https://github.com/isyuricunha/hermes-security-review/releases)

CI runs offline regression tests against a pinned Hermes runtime. Semantic Release maintains version stamps and the changelog after successful tests on `main`. Releases do not deploy to a running agent.

## Local preferences

Set `plugins.entries.security-review.settings.reminder_prefix` to customize the text before turn-end findings. Include a separator at the end. The host verification budget, triggers and findings are unchanged. Reload plugins after editing these settings.

## Release automation

After the test jobs pass on `main`, the workflow runs `@semantic-release/core` with locked dependencies under `release/`. Conventional Commits determine the next stable version. A release updates the version stamps and changelog, then verifies the Git tag and GitHub release. CI and documentation changes alone do not require a version bump.

Run `node --test release/manifest.test.mjs` from the checkout root with Node.js 26 to check version handling without publishing. After a release, fast-forward a clean development checkout with `git pull --ff-only`. Update the installed plugin separately with `hermes plugins update security-review`.

If publication stops after a version commit, compare the tested commit, changelog, tag, Git notes and GitHub release before retrying. Restore only missing artifacts from the verified release commit. Never move a published tag.
