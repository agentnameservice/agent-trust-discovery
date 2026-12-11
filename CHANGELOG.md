# Changelog

## [0.1.5](https://github.com/agentnameservice/agent-trust-discovery/compare/v0.1.4...v0.1.5) (2026-12-02)


### Features

* **signals:** add OpenShell policy-adherence signal as an opt-in example ([#36](https://github.com/agentnameservice/agent-trust-discovery/issues/36)) ([1d53162](https://github.com/agentnameservice/agent-trust-discovery/commit/1d5316215f5b90449db34f9871c65de6cd92c8f0)), closes [#35](https://github.com/agentnameservice/agent-trust-discovery/issues/35)
* **engine:** add opt-in fail-closed gate on Evaluate error (refs [#24](https://github.com/agentnameservice/agent-trust-discovery/issues/24)) ([#49](https://github.com/agentnameservice/agent-trust-discovery/issues/49)) ([0cf59c8](https://github.com/agentnameservice/agent-trust-discovery/commit/0cf59c8a28acc8d8772d31719a899d066f3b2b53))

### Documentation

* state that config-registered signals are terms, never gates (refs [#24](https://github.com/agentnameservice/agent-trust-discovery/issues/24)) ([#30](https://github.com/agentnameservice/agent-trust-discovery/issues/30)) ([9821294](https://github.com/agentnameservice/agent-trust-discovery/commit/9821294e5dcb0e72c1356eb310569e9cbbfa0493))


### Miscellaneous

* adopt ANS governance and contribution licensing ([#38](https://github.com/agentnameservice/agent-trust-discovery/issues/38)) ([2bb5afc](https://github.com/agentnameservice/agent-trust-discovery/commit/2bb5afcc8883632738c54ce0f2b7cd5dcff0fe81))

## [0.1.4](https://github.com/agentnameservice/agent-trust-discovery/compare/v0.1.3...v0.1.4) (2026-11-05)


### Documentation

* **demo:** print "dimension" instead of "pillar" in the walkthroughs ([#33](https://github.com/agentnameservice/agent-trust-discovery/issues/33)) ([44da42a](https://github.com/agentnameservice/agent-trust-discovery/commit/44da42a96ae1411fec190a7d98b46b583c8e007a))

## [0.1.3](https://github.com/agentnameservice/agent-trust-discovery/compare/v0.1.2...v0.1.3) (2026-09-29)


### Features

* import RA agent-events feed into trust index pipeline ([#8](https://github.com/agentnameservice/agent-trust-discovery/issues/8)) ([ea5b30f](https://github.com/agentnameservice/agent-trust-discovery/commit/ea5b30f3eca4a721a24f124c1df45204ff7a37da))


### Documentation

* adopt DCO and AI-disclosure contribution policy ([#7](https://github.com/agentnameservice/agent-trust-discovery/issues/7)) ([6ec1034](https://github.com/agentnameservice/agent-trust-discovery/commit/6ec1034d6ce50b44650ef6df0f5c594d7b55fe87))
* the rebase onto main dropped the "Is a missing observation informative? ([fde0b44](https://github.com/agentnameservice/agent-trust-discovery/commit/fde0b448d2dc4d2e25f6ef139c24a88734fcf027))

## [0.1.2](https://github.com/agentnameservice/agent-trust-discovery/compare/v0.1.1...v0.1.2) (2026-07-14)


### Bug Fixes

* **release:** let GoReleaser infer the GitHub owner/name ([#4](https://github.com/agentnameservice/agent-trust-discovery/issues/4)) ([c278968](https://github.com/agentnameservice/agent-trust-discovery/commit/c27896890bba0a4cedb939b07e29d90fb4820367))

## [0.1.1](https://github.com/agentnameservice/agent-trust-discovery/compare/v0.1.0...v0.1.1) (2026-07-13)


### Documentation

* reframe README around Agent Trust Discovery ([#2](https://github.com/agentnameservice/agent-trust-discovery/issues/2)) ([d96bd0e](https://github.com/agentnameservice/agent-trust-discovery/commit/d96bd0e7074dfbf87677948d1418f04db6760868))

## 0.1.0 (2026-07-07)

Initial public release of **agent-trust-discovery**, the Trust Index Reference
Implementation for the [Agent Name Service](https://github.com/agentnameservice/ans).

### Features

* **Read API** — `search` and `detail` endpoints returning the spec-shaped
  Trust Evaluation (trust vector, `recommendedProfile`, risk factors).
* **Admin import API** — atomic, idempotent import of registered agents and
  signal observations.
* **Trust model** — eight built-in signals across two families
  (raw-observation and drift-verdict), two scoring profiles, and the
  `recommendedProfile` cascade.
* **Offline demo** (`make demo`) — deterministic end-to-end walkthrough backed
  by the stub hydrator, with no external dependencies.
* **Live pipeline** (`make demo-live`) — `agent-snapshot` captures a
  Transparency-Log-sourced sealed baseline from prod; `agent-prober` emits real
  DNS + TLS drift observations against it.
* **Storage & transport** — SQLite (FTS5 + WAL) adapter, RFC 7807 problem
  responses, structured `slog` logging, and a bearer-key–gated admin surface.
* **Extension contracts** — pluggable trust signals and evidence sources,
  documented under [`docs/`](docs/).

See the [README](README.md) for the full v1 scope and the items deferred to v2.
