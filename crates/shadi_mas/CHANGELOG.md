# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.0](https://github.com/agntcy/shadi/compare/agntcy-shadi-mas-v0.6.0...agntcy-shadi-mas-v0.7.0) - 2026-11-30

### Added

- [**breaking**] admit previously unknown `did:key` callers to a credential-gated SLIM listener ([#621](https://github.com/agntcy/shadi/pull/621))
- *(agentbridge)* wire the OID4VP holder and verifier ([#524](https://github.com/agntcy/shadi/pull/524))

### Fixed

- *(agentbridge)* continue a harness session across delegated tasks ([#594](https://github.com/agntcy/shadi/pull/594))
- *(shadi-identity)* seal freshness fields into the signed payload ([#553](https://github.com/agntcy/shadi/pull/553))
- *(agentbridge)* call out under a SLIM name of its own while listening ([#576](https://github.com/agntcy/shadi/pull/576))
- *(mas)* [**breaking**] finalize a development round on endorsements, not proposals ([#556](https://github.com/agntcy/shadi/pull/556))

### Other

- Fix trace context propagation ([#582](https://github.com/agntcy/shadi/pull/582))
- *(slim_mas)* [**breaking**] remove the slim_mas crate and shadictl slim-mas ([#619](https://github.com/agntcy/shadi/pull/619))
- *(deps)* build on SLIM 3.5.1 and the a2a-rs 0.4 release ([#614](https://github.com/agntcy/shadi/pull/614))

## [0.6.0](https://github.com/agntcy/shadi/compare/agntcy-shadi-mas-v0.5.0...agntcy-shadi-mas-v0.6.0) - 2026-10-16

### Added

- *(identity)* [**breaking**] sign channel-manager create and delete requests ([#471](https://github.com/agntcy/shadi/pull/471))

### Other

- *(deps)* move to SLIM 3.4.3, the A2A 0.4.2 set and rustls 0.23.46 ([#498](https://github.com/agntcy/shadi/pull/498))
- *(deps)* move to SLIM 3.4.1 and a2a-slimrpc 0.3.3 ([#489](https://github.com/agntcy/shadi/pull/489))
- *(deps)* [**breaking**] move to SLIM 3.2.1, a2a-slimrpc 0.3 and OpenTelemetry 0.33 ([#465](https://github.com/agntcy/shadi/pull/465))
- *(deps)* move to SLIM 3.1 ([#443](https://github.com/agntcy/shadi/pull/443))

## [0.5.0](https://github.com/agntcy/shadi/compare/agntcy-shadi-mas-v0.4.0...agntcy-shadi-mas-v0.5.0) - 2026-10-09

### Added

- *(slim)* [**breaking**] move to SLIM 3.0.1 and the 0.4 A2A SDK ([#423](https://github.com/agntcy/shadi/pull/423))
- *(mas)* [**breaking**] agents derive the update rule in ASSEMBLY and apply it themselves in CONVERGE ([#412](https://github.com/agntcy/shadi/pull/412))
- *(slim)* connect to a remote node with a bearer token ([#418](https://github.com/agntcy/shadi/pull/418))
- *(a2a)* capture A2A prompts and replies in traces only on opt-in ([#411](https://github.com/agntcy/shadi/pull/411))
- *(agentbridge)* trace each A2A request, with its decisions as span events ([#404](https://github.com/agntcy/shadi/pull/404))
- *(a2a)* let verifiers check each request, and the live adapter take a policy ([#405](https://github.com/agntcy/shadi/pull/405))

### Fixed

- *(mas)* send the destination DID over SLIM; listeners without a matching DID now reject ([#395](https://github.com/agntcy/shadi/pull/395))
- *(mas)* return rejected and failed A2A replies as errors ([#394](https://github.com/agntcy/shadi/pull/394))
- *(mas)* bound SLIM connect attempts in the live A2A adapter ([#393](https://github.com/agntcy/shadi/pull/393))

## [0.4.0](https://github.com/agntcy/shadi/compare/agntcy-shadi-mas-v0.3.0...agntcy-shadi-mas-v0.4.0) - 2026-09-30

### Fixed

- *(deps)* pin agntcy-slim-persistence and unblock releases ([#339](https://github.com/agntcy/shadi/pull/339))
- *(mas)* scale the cascade demand series with the chain, and expose gamma ([#332](https://github.com/agntcy/shadi/pull/332))
- *(shadi_mas)* scan every line for the ASSEMBLY CLASS marker ([#308](https://github.com/agntcy/shadi/pull/308))

## [0.3.0](https://github.com/agntcy/shadi/compare/agntcy-shadi-mas-v0.2.0...agntcy-shadi-mas-v0.3.0) - 2026-09-15

### Added

- *(mas)* add ASSEMBLY and CONVERGE group protocol ([#240](https://github.com/agntcy/shadi/pull/240))

### Changed

- Crate README now matches the tree and points at
  [SHADI MAS](../../docs/content/shadi-mas.md). Dropped example binaries
  and adapter names that are not in this crate. Distinguished
  `shadi_mas` from `slim_mas`.

### Added

- `PreferenceEngine` applies the synchronous Jacobi preference step on
  epoch-tagged `ScalarProposal` values and rejects stale or replayed
  announcements. This is not a median vote.
- ASSEMBLY (`AssemblySession`) and CONVERGE (`ConvergeController`,
  `CascadeEngine`, `ResourceEngine`). See
  [ASSEMBLY and CONVERGE](../../docs/content/assembly-converge.md).
  ASSEMBLY may name classes beyond the implemented examples; `Unmapped`
  does not run a solver. Paper CONVERGE engines apply the class update
  after a full epoch and halt on STOP, plateau, or the class horizon.
  `DevelopmentEngine` is CONVERGE for a code artifact.

## [0.2.0](https://github.com/agntcy/shadi/compare/agntcy-shadi-mas-v0.1.5...agntcy-shadi-mas-v0.2.0) - 2026-09-09

### Added

- *(a2a)* add pluggable unicast bindings beside SLIM ([#233](https://github.com/agntcy/shadi/pull/233))
- *(agentbridge)* prove agent DID and ship native handoff ([#215](https://github.com/agntcy/shadi/pull/215))

## [0.1.5](https://github.com/agntcy/shadi/compare/agntcy-shadi-mas-v0.1.4...agntcy-shadi-mas-v0.1.5) - 2026-09-03

### Other

- updated the following local packages: agntcy-shadi-agent-transport-slim, agntcy-shadi-a2a

## [0.1.4](https://github.com/agntcy/shadi/compare/agntcy-shadi-mas-v0.1.3...agntcy-shadi-mas-v0.1.4) - 2026-08-26

### Added

- *(slim)* move to SLIM 2.3 ([#175](https://github.com/agntcy/shadi/pull/175))

## [0.1.3](https://github.com/agntcy/shadi/compare/agntcy-shadi-mas-v0.1.2...agntcy-shadi-mas-v0.1.3) - 2026-08-20

### Other

- updated the following local packages: agntcy-shadi-agent-secrets, agntcy-shadi-identity, agntcy-shadi-agent-transport-slim, agntcy-shadi-a2a

## [0.1.2](https://github.com/agntcy/shadi/compare/agntcy-shadi-mas-v0.1.1...agntcy-shadi-mas-v0.1.2) - 2026-08-14

### Other

- updated the following local packages: agntcy-shadi-identity, agntcy-shadi-agent-transport-slim

## [0.1.1](https://github.com/agntcy/shadi/releases/tag/agntcy-shadi-mas-v0.1.1) - 2026-07-11

### Added

- *(agentbridge)* CLI coding-agent interconnect with MAS coordination over SLIM A2A ([#89](https://github.com/agntcy/shadi/pull/89))
