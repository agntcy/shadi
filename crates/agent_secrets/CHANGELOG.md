# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0](https://github.com/agntcy/shadi/compare/agntcy-shadi-agent-secrets-v0.4.2...agntcy-shadi-agent-secrets-v0.5.0) - 2026-11-30

### Added

- *(secrets)* [**breaking**] add an encrypted keyring file store on Linux ([#583](https://github.com/agntcy/shadi/pull/583))

## [0.4.2](https://github.com/agntcy/shadi/compare/agntcy-shadi-agent-secrets-v0.4.1...agntcy-shadi-agent-secrets-v0.4.2) - 2026-10-16

### Added

- *(credential)* add local vault for issued credentials ([#474](https://github.com/agntcy/shadi/pull/474))

## [0.4.1](https://github.com/agntcy/shadi/compare/agntcy-shadi-agent-secrets-v0.4.0...agntcy-shadi-agent-secrets-v0.4.1) - 2026-10-09

### Added

- *(a2a)* let verifiers check each request, and the live adapter take a policy ([#405](https://github.com/agntcy/shadi/pull/405))

## [0.4.0](https://github.com/agntcy/shadi/compare/agntcy-shadi-agent-secrets-v0.3.0...agntcy-shadi-agent-secrets-v0.4.0) - 2026-09-30

### Fixed

- *(agent_secrets)* stop listing secrets whose keychain item is gone ([#331](https://github.com/agntcy/shadi/pull/331))
- *(agent_secrets)* remove unused secret policy ([#325](https://github.com/agntcy/shadi/pull/325))

### Other

- *(agent_secrets)* fuzz the secret mapping parser ([#309](https://github.com/agntcy/shadi/pull/309))

## [0.3.0](https://github.com/agntcy/shadi/compare/agntcy-shadi-agent-secrets-v0.2.1...agntcy-shadi-agent-secrets-v0.3.0) - 2026-09-09

### Added

- *(agentbridge)* prove agent DID and ship native handoff ([#215](https://github.com/agntcy/shadi/pull/215))

### Fixed

- *(deps)* update patch and minor ([#223](https://github.com/agntcy/shadi/pull/223))

## [0.2.1](https://github.com/agntcy/shadi/compare/agntcy-shadi-agent-secrets-v0.2.0...agntcy-shadi-agent-secrets-v0.2.1) - 2026-08-20

### Added

- *(desktop)* frictionless SSH onboarding, no env vars required ([#143](https://github.com/agntcy/shadi/pull/143))

## [0.2.0](https://github.com/agntcy/shadi/compare/agntcy-shadi-agent-secrets-v0.1.1...agntcy-shadi-agent-secrets-v0.2.0) - 2026-07-27

### Added

- *(identity)* DID identity & admission building blocks for SLIM v2 ([#94](https://github.com/agntcy/shadi/pull/94))

## [0.1.1](https://github.com/agntcy/shadi/compare/agntcy-shadi-agent-secrets-v0.1.0...agntcy-shadi-agent-secrets-v0.1.1) - 2026-04-20

### Other

- update Rust dependency versions ([#79](https://github.com/agntcy/shadi/pull/79))

## [0.1.0](https://github.com/agntcy/shadi/releases/tag/agntcy-shadi-agent-secrets-v0.1.0) - 2026-04-07

### Added

- *(shadictl)* add config/policy introspection commands ([#17](https://github.com/agntcy/shadi/pull/17))
- *(agent_secrets)* add 1Password as optional secret store backend ([#5](https://github.com/agntcy/shadi/pull/5))
- Add SHADI implementation ([#2](https://github.com/agntcy/shadi/pull/2))

### Other

- *(release)* adopt release-plz publishing ([#61](https://github.com/agntcy/shadi/pull/61))
- Implement trusted secret delivery hardening ([#30](https://github.com/agntcy/shadi/pull/30))
- *(windows)* split sandbox setup into testable units ([#25](https://github.com/agntcy/shadi/pull/25))
- *(shadictl)* consolidate subcommands and modularize CLI ([#15](https://github.com/agntcy/shadi/pull/15))
