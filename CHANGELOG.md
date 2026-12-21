# Changelog

All notable changes to this project are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Repository scaffold (T01): solution with `Gravenward.Gateway`, `Gravenward.Core`, `Gravenward.Audit` and `Gravenward.Cli` projects, a unit test project, shared build settings (nullable on, warnings as errors, .NET analyzers), `.editorconfig`, `AGENTS.md`, a stub README, the Apache 2.0 license and a CI workflow that builds and tests every pull request.
- Sample services (T02): `LegacyPermits` (SOAP 1.1 and 1.2 permit operations) and `LegacyRecords` (REST records API with health, slow and echo endpoints), each with fake in-memory data, tests and a Dockerfile. CI builds both images and checks that they answer.
