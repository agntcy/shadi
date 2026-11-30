# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.6.0](https://github.com/agntcy/shadi/compare/agntcy-agentbridge-v0.5.0...agntcy-agentbridge-v0.6.0) - 2026-11-30

### Added

- *(secrets)* [**breaking**] add an encrypted keyring file store on Linux ([#583](https://github.com/agntcy/shadi/pull/583))
- [**breaking**] admit previously unknown `did:key` callers to a credential-gated SLIM listener ([#621](https://github.com/agntcy/shadi/pull/621))
- *(agentbridge)* [**breaking**] name a listener on SLIM after its did:key ([#578](https://github.com/agntcy/shadi/pull/578))
- *(agentbridge)* name a record agent after its record, and add --name ([#551](https://github.com/agntcy/shadi/pull/551))
- *(agentbridge)* wire the OID4VP holder and verifier ([#524](https://github.com/agntcy/shadi/pull/524))
- *(agentbridge)* find running agents through dir-runtime ([#490](https://github.com/agntcy/shadi/pull/490))
- *(agentbridge)* register --record runs an agent skill from DIR ([#483](https://github.com/agntcy/shadi/pull/483))
- *(agentbridge)* announce a running register to dir-runtime ([#478](https://github.com/agntcy/shadi/pull/478))
- *(agentbridge)* [**breaking**] advertise OASF skills, domains and version in the agent card ([#477](https://github.com/agntcy/shadi/pull/477))

### Fixed

- *(agentbridge)* continue a harness session across delegated tasks ([#594](https://github.com/agntcy/shadi/pull/594))
- *(agentbridge)* refuse a push config before the task is stored ([#631](https://github.com/agntcy/shadi/pull/631))
- *(shadi-identity)* seal freshness fields into the signed payload ([#553](https://github.com/agntcy/shadi/pull/553))
- *(agentbridge)* resolve the peer's DID for coordinate's slim: agents ([#605](https://github.com/agntcy/shadi/pull/605))
- clear the remaining CodeQL secret alerts and bump kube for RUSTSEC-2026-0600 ([#613](https://github.com/agntcy/shadi/pull/613))
- address CodeQL cleartext-logging alerts and bump url in fuzz lockfiles ([#612](https://github.com/agntcy/shadi/pull/612))
- *(agentbridge)* let sandboxed Copilot and Cursor run without their own approvals ([#550](https://github.com/agntcy/shadi/pull/550))
- *(sandbox)* let a Windows sandbox start programs from its working directory ([#554](https://github.com/agntcy/shadi/pull/554))
- *(agentbridge)* don't pass SHADI's secrets to the harness ([#487](https://github.com/agntcy/shadi/pull/487))

### Other

- Fix trace context propagation ([#582](https://github.com/agntcy/shadi/pull/582))
- *(deps)* build on SLIM 3.5.1 and the a2a-rs 0.4 release ([#614](https://github.com/agntcy/shadi/pull/614))
- *(shadi_desktop)* [**breaking**] remove the desktop app ([#610](https://github.com/agntcy/shadi/pull/610))
- *(deps)* lock file maintenance ([#588](https://github.com/agntcy/shadi/pull/588))

## [0.5.0](https://github.com/agntcy/shadi/compare/agntcy-agentbridge-v0.4.0...agntcy-agentbridge-v0.5.0) - 2026-10-16

### Added

- *(desktop)* [**breaking**] own rooms through a SLIM channel manager ([#449](https://github.com/agntcy/shadi/pull/449))
- *(agentbridge)* [**breaking**] let the owner's standing rules decide removals ([#446](https://github.com/agntcy/shadi/pull/446))
- *(desktop)* add the Agent Directory panel ([#453](https://github.com/agntcy/shadi/pull/453))

### Other

- *(deps)* move to SLIM 3.4.3, the A2A 0.4.2 set and rustls 0.23.46 ([#498](https://github.com/agntcy/shadi/pull/498))
- *(deps)* move to SLIM 3.4.1 and a2a-slimrpc 0.3.3 ([#489](https://github.com/agntcy/shadi/pull/489))
- *(deps)* [**breaking**] move to SLIM 3.2.1, a2a-slimrpc 0.3 and OpenTelemetry 0.33 ([#465](https://github.com/agntcy/shadi/pull/465))
- *(deps)* move to SLIM 3.1 ([#443](https://github.com/agntcy/shadi/pull/443))

## [0.4.0](https://github.com/agntcy/shadi/compare/agntcy-agentbridge-v0.3.0...agntcy-agentbridge-v0.4.0) - 2026-10-09

### Added

- *(desktop)* own the rooms you moderate, and approve who joins ([#428](https://github.com/agntcy/shadi/pull/428))
- *(agentbridge)* let agents ask a channel's owner over A2A ([#426](https://github.com/agntcy/shadi/pull/426))
- *(agentbridge)* decide channel requests by the owner's standing rules ([#425](https://github.com/agntcy/shadi/pull/425))
- *(mas)* [**breaking**] agents derive the update rule in ASSEMBLY and apply it themselves in CONVERGE ([#412](https://github.com/agntcy/shadi/pull/412))

## [0.3.0](https://github.com/agntcy/shadi/compare/agntcy-agentbridge-v0.2.1...agntcy-agentbridge-v0.3.0) - 2026-09-30

### Fixed

- *(agentbridge)* stop exec'ing generated scripts in the session tests ([#324](https://github.com/agntcy/shadi/pull/324))
- *(agentbridge)* key harness sessions by A2A contextId ([#306](https://github.com/agntcy/shadi/pull/306))
- *(agentbridge)* serialize every env-mutating test on one lock ([#311](https://github.com/agntcy/shadi/pull/311))
- *(agentbridge)* terminate every child on shutdown, not just the newest ([#281](https://github.com/agntcy/shadi/pull/281))
- *(agentbridge)* stop claude --add-dir from swallowing the prompt ([#275](https://github.com/agntcy/shadi/pull/275))

### Other

- *(agentbridge)* fuzz the stdio response and member spec parsers ([#307](https://github.com/agntcy/shadi/pull/307))

## [0.2.1](https://github.com/agntcy/shadi/compare/agntcy-agentbridge-v0.2.0...agntcy-agentbridge-v0.2.1) - 2026-09-15

### Added

- *(mas)* add ASSEMBLY and CONVERGE group protocol ([#240](https://github.com/agntcy/shadi/pull/240))

## [0.2.0](https://github.com/agntcy/shadi/compare/agntcy-agentbridge-v0.1.5...agntcy-agentbridge-v0.2.0) - 2026-09-09

### Added

- *(a2a)* add pluggable unicast bindings beside SLIM ([#233](https://github.com/agntcy/shadi/pull/233))
- *(agentbridge)* add Goose and OpenCode profile adapters ([#232](https://github.com/agntcy/shadi/pull/232))
- *(agentbridge)* add harness skill and JSON register profiles ([#226](https://github.com/agntcy/shadi/pull/226))
- *(agentbridge)* implement list --local via register leases ([#221](https://github.com/agntcy/shadi/pull/221))
- *(agentbridge)* prove agent DID and ship native handoff ([#215](https://github.com/agntcy/shadi/pull/215))

### Other

- *(demos)* introduce the sample run without the dated header ([#229](https://github.com/agntcy/shadi/pull/229))

## [0.1.5](https://github.com/agntcy/shadi/compare/agntcy-agentbridge-v0.1.4...agntcy-agentbridge-v0.1.5) - 2026-09-03

### Fixed

- *(agentbridge)* Ctrl-C hang and orphaned child process on listener shutdown ([#189](https://github.com/agntcy/shadi/pull/189))

## [0.1.4](https://github.com/agntcy/shadi/compare/agntcy-agentbridge-v0.1.3...agntcy-agentbridge-v0.1.4) - 2026-08-26

### Other

- updated the following local packages: agntcy-shadi-mas

## [0.1.3](https://github.com/agntcy/shadi/compare/agntcy-agentbridge-v0.1.2...agntcy-agentbridge-v0.1.3) - 2026-08-20

### Other

- updated the following local packages: agntcy-shadi-mas

## [0.1.2](https://github.com/agntcy/shadi/compare/agntcy-agentbridge-v0.1.1...agntcy-agentbridge-v0.1.2) - 2026-08-14

### Other

- updated the following local packages: agntcy-shadi-mas

## [0.1.1](https://github.com/agntcy/shadi/compare/agntcy-agentbridge-v0.1.0...agntcy-agentbridge-v0.1.1) - 2026-07-28

### Added

- *(release)* distribute agentbridge like shadictl ([#110](https://github.com/agntcy/shadi/pull/110))

### Other

- update agentbridge READMEs for general-purpose framing ([#108](https://github.com/agntcy/shadi/pull/108))

## [0.1.0](https://github.com/agntcy/shadi/releases/tag/agntcy-agentbridge-v0.1.0) - 2026-07-11

### Added

- *(agentbridge)* CLI coding-agent interconnect with MAS coordination over SLIM A2A ([#89](https://github.com/agntcy/shadi/pull/89))
