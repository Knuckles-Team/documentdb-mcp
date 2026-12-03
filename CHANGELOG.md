# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.3.10] - 2026-12-03

### Changed
- Require scion-sdk 0.14.1. The server starts under the SDK's served-security profile and its owner-approval check.

## [2.3.9] - 2026-11-06

### Changed
- Removed the unserved action-routed `documentdb_system`/`collections`/`users`/`crud`/`analysis` modules; every operation is one typed tool derived from the client. `documentdb_list_databases` is now identity-scoped inside the client (the scoped filter had only run in the removed router).
- Declared tool-use contracts, links, data locations and business roles; replaced the single prompt with an operator prompt and three business-role prompts; replaced the placeholder starter skill with `documentdb-kg-ingestion`; raised `scion-sdk` to `>=0.9.0`.

## [2.3.8] - 2026-10-30

### Changed
- Require `scion-sdk>=0.6.4,<0.7.0`; `uv.lock` relocked.

## [2.3.7] - 2026-10-30

### Changed
- Require scion-sdk>=0.6.3.

## [2.3.6] - 2026-10-26

### Added
- Add the packaged DocumentDB connector development skill and rapid-delivery contract.

## [Unreleased]
### Added
-

### Changed
-

### Fixed
-

## [0.13.0] - 2026-05-22

### Added
- Programmatic Concept Traceability System with explicit concept tag mapping.
- Local domain-specific test suites for users, system, crud, and analysis.
- Full parameterization for key user administration flows using pytest mark.parametrize.
- Complete Environment Variables documentation in `README.md` and `.env.example` with precise descriptions and defaults.

### Changed
- Refactored and split the monolithic test suite `tests/test_api_client.py` to target explicit code boundaries.
- Improved overall pytest assertion density to achieve 0 tests without assertions.

## [0.1.54] - 2026-04-29

### Added
- Initial release
