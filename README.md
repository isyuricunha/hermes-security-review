# Hermes Security Review

A standalone extension for Hermes Agent.

## Verification

Run `hermes --run-module unittest discover -s . -p test_compat.py` with Hermes 1.0 installed. Review the plugin and its permissions before enabling it.

## Configuration

Configure the native `auxiliary.security_review` model route before enabling automated reviews. Reviews can consume provider quota. The included NOTICE and third-party license files describe upstream material and licensing.

## Releases

[![CI](https://github.com/isyuricunha/hermes-security-review/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/isyuricunha/hermes-security-review/actions/workflows/test.yml) [![Release](https://img.shields.io/github/v/release/isyuricunha/hermes-security-review)](https://github.com/isyuricunha/hermes-security-review/releases)

CI runs offline regression tests against a pinned Hermes runtime. Semantic Release maintains version stamps and the changelog after successful tests on `main`. Releases do not deploy to a running agent.
