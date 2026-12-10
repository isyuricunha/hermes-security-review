# Hermes Security Review

A standalone extension for Hermes Agent.

## Installation

Requires [Hermes Agent](https://github.com/NousResearch/hermes-agent) 1.0 with the native plugin manager.

```bash
hermes plugins install isyuricunha/hermes-security-review --no-enable
hermes plugins doctor ella-security-review --ci
```

Configure the auxiliary model route below before enabling with `hermes plugins enable ella-security-review`. Automated reviews may consume model quota.

## Update and removal

```bash
hermes plugins update ella-security-review
hermes plugins disable ella-security-review
```

Use the activation information printed by Hermes. Start a new session when required; restart an existing gateway only when idle if Hermes reports that it is necessary.

## Verification

Run `hermes --run-module unittest discover -s . -p test_compat.py` with Hermes 1.0 installed. Review the plugin and its permissions before enabling it.

## Configuration

Configure the native `auxiliary.security_review` model route before enabling automated reviews. Reviews can consume provider quota. The included NOTICE and third-party license files describe upstream material and licensing.

## Releases

[![CI](https://github.com/isyuricunha/hermes-security-review/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/isyuricunha/hermes-security-review/actions/workflows/test.yml) [![Release](https://img.shields.io/github/v/release/isyuricunha/hermes-security-review)](https://github.com/isyuricunha/hermes-security-review/releases)

CI runs offline regression tests against a pinned Hermes runtime. Semantic Release maintains version stamps and the changelog after successful tests on `main`. Releases do not deploy to a running agent.
