# Hermes Security Review

A standalone extension for Hermes Agent.

## Verification

Run `hermes --run-module unittest discover -s . -p test_compat.py` with Hermes 1.0 installed. Review the plugin and its permissions before enabling it.

## Configuration

Configure the native `auxiliary.security_review` model route before enabling automated reviews. Reviews can consume provider quota. The included NOTICE and third-party license files describe upstream material and licensing.
