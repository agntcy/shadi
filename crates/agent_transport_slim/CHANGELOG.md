# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.6.0](https://github.com/agntcy/shadi/compare/agntcy-shadi-agent-transport-slim-v0.5.0...agntcy-shadi-agent-transport-slim-v0.6.0) - 2026-11-30

### Added

- [**breaking**] admit previously unknown `did:key` callers to a credential-gated SLIM listener ([#621](https://github.com/agntcy/shadi/pull/621))

### Fixed

- *(shadi-identity)* seal freshness fields into the signed payload ([#553](https://github.com/agntcy/shadi/pull/553))
- address CodeQL cleartext-logging alerts and bump url in fuzz lockfiles ([#612](https://github.com/agntcy/shadi/pull/612))

### Other

- *(deps)* build on SLIM 3.5.1 and the a2a-rs 0.4 release ([#614](https://github.com/agntcy/shadi/pull/614))

## [0.5.0](https://github.com/agntcy/shadi/compare/agntcy-shadi-agent-transport-slim-v0.4.0...agntcy-shadi-agent-transport-slim-v0.5.0) - 2026-10-16

### Added

- *(identity)* [**breaking**] sign channel-manager create and delete requests ([#471](https://github.com/agntcy/shadi/pull/471))

### Other

- *(deps)* move to SLIM 3.4.3, the A2A 0.4.2 set and rustls 0.23.46 ([#498](https://github.com/agntcy/shadi/pull/498))
- *(deps)* move to SLIM 3.4.1 and a2a-slimrpc 0.3.3 ([#489](https://github.com/agntcy/shadi/pull/489))
- *(deps)* [**breaking**] move to SLIM 3.2.1, a2a-slimrpc 0.3 and OpenTelemetry 0.33 ([#465](https://github.com/agntcy/shadi/pull/465))
- *(deps)* move to SLIM 3.1 ([#443](https://github.com/agntcy/shadi/pull/443))

## [0.4.0](https://github.com/agntcy/shadi/compare/agntcy-shadi-agent-transport-slim-v0.3.0...agntcy-shadi-agent-transport-slim-v0.4.0) - 2026-10-09

### Added

- *(slim)* [**breaking**] move to SLIM 3.0.1 and the 0.4 A2A SDK ([#423](https://github.com/agntcy/shadi/pull/423))
- *(slim)* connect to a remote node with a bearer token ([#418](https://github.com/agntcy/shadi/pull/418))

## [0.3.0](https://github.com/agntcy/shadi/compare/agntcy-shadi-agent-transport-slim-v0.2.6...agntcy-shadi-agent-transport-slim-v0.3.0) - 2026-09-30

### Fixed

- *(deps)* pin agntcy-slim-persistence and unblock releases ([#339](https://github.com/agntcy/shadi/pull/339))
- *(agent_secrets)* remove unused secret policy ([#325](https://github.com/agntcy/shadi/pull/325))

## [0.2.6](https://github.com/agntcy/shadi/compare/agntcy-shadi-agent-transport-slim-v0.2.5...agntcy-shadi-agent-transport-slim-v0.2.6) - 2026-09-15

### Other

- update Cargo.lock dependencies

## [0.2.5](https://github.com/agntcy/shadi/compare/agntcy-shadi-agent-transport-slim-v0.2.4...agntcy-shadi-agent-transport-slim-v0.2.5) - 2026-09-09

### Added

- *(agentbridge)* prove agent DID and ship native handoff ([#215](https://github.com/agntcy/shadi/pull/215))

## [0.2.4](https://github.com/agntcy/shadi/compare/agntcy-shadi-agent-transport-slim-v0.2.3...agntcy-shadi-agent-transport-slim-v0.2.4) - 2026-09-03

### Other

- update Cargo.lock dependencies

## [0.2.3](https://github.com/agntcy/shadi/compare/agntcy-shadi-agent-transport-slim-v0.2.2...agntcy-shadi-agent-transport-slim-v0.2.3) - 2026-08-26

### Added

- *(slim)* move to SLIM 2.3 ([#175](https://github.com/agntcy/shadi/pull/175))

## [0.2.2](https://github.com/agntcy/shadi/compare/agntcy-shadi-agent-transport-slim-v0.2.1...agntcy-shadi-agent-transport-slim-v0.2.2) - 2026-08-20

### Other

- updated the following local packages: agntcy-shadi-agent-secrets, agntcy-shadi-identity

## [0.2.1](https://github.com/agntcy/shadi/compare/agntcy-shadi-agent-transport-slim-v0.2.0...agntcy-shadi-agent-transport-slim-v0.2.1) - 2026-08-14

### Other

- update Cargo.lock dependencies

## [0.2.0](https://github.com/agntcy/shadi/compare/agntcy-shadi-agent-transport-slim-v0.1.2...agntcy-shadi-agent-transport-slim-v0.2.0) - 2026-07-27

### Added

- *(identity)* route remaining create_app sites through DID auth + moderator role UX ([#95](https://github.com/agntcy/shadi/pull/95))
- *(identity)* DID identity & admission building blocks for SLIM v2 ([#94](https://github.com/agntcy/shadi/pull/94))
- *(slim)* [**breaking**] migrate SHADI onto SLIM v2 ([#91](https://github.com/agntcy/shadi/pull/91))

### Fixed

- *(slim)* adopt #1869 MLS fix; drop require_header_mac workaround ([#93](https://github.com/agntcy/shadi/pull/93))

## [0.1.2](https://github.com/agntcy/shadi/compare/agntcy-shadi-agent-transport-slim-v0.1.1...agntcy-shadi-agent-transport-slim-v0.1.2) - 2026-04-20

### Other

- update Cargo.lock dependencies

## [0.1.1](https://github.com/agntcy/shadi/compare/agntcy-shadi-agent-transport-slim-v0.1.0...agntcy-shadi-agent-transport-slim-v0.1.1) - 2026-04-08

### Added

- *(a2a)* add SHADI A2A support over SLIMRPC ([#64](https://github.com/agntcy/shadi/pull/64))

## [0.1.0](https://github.com/agntcy/shadi/releases/tag/agntcy-shadi-agent-transport-slim-v0.1.0) - 2026-04-07

### Added

- *(slim)* add native shell support and stdio bridge ([#57](https://github.com/agntcy/shadi/pull/57))
- Add SHADI implementation ([#2](https://github.com/agntcy/shadi/pull/2))

### Other

- *(release)* adopt release-plz publishing ([#61](https://github.com/agntcy/shadi/pull/61))
