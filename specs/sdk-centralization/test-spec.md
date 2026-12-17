# CONN-DOCUMENTDB-MCP-SDK-CENTRALIZATION — Test specification

Governing spec: [spec.md](spec.md).

| Test ID | Requirement | Level | Setup and input | Expected observation | Evidence |
|---|---|---|---|---|---|
| T-001 | `CONN-DOCUMENTDB-MCP-SDK-CENTRALIZATION-R001` | Unit | Every child row. | See each child. |  |
| T-002 | `CONN-DOCUMENTDB-MCP-SDK-CENTRALIZATION-R001.1` | Unit | `tests/test_sdk_dependencies.py::test_driver_comes_from_the_sdk_db_extra` | No file pins `pymongo` and the dependencies request `scion-sdk[mcp,db]`. |  |
| T-003 | `CONN-DOCUMENTDB-MCP-SDK-CENTRALIZATION-R001.2` | Unit | `tests/test_sdk_dependencies.py::test_sdk_floor_is_current` | Every SDK requirement has a floor of `0.5.6` or later. |  |
| T-004 | `CONN-DOCUMENTDB-MCP-SDK-CENTRALIZATION-R002` | Unit | `tests/test_auth_or_loopback.py::test_non_loopback_uri_requires_credentials_and_loopback_stays_anonymous` | A non-loopback URI without userinfo refuses with `DOCUMENTDB_AUTH_REQUIRED`; a loopback URI builds anonymously. |  |

## Row test entries

- `CONN-DOCUMENTDB-MCP-SDK-CENTRALIZATION-R003`: `tests/test_scion_sdk_served.py::test_the_installed_scion_sdk_satisfies_every_declared_requirement` — reads every scion-sdk requirement from pyproject.toml, asserts the installed scion-sdk satisfies each, and drives the SDK RefusalError the served refusals ride on.

## Failure modes

| Row | Invalid input | Missing dependency | Concurrency or race | Partial failure | Retry and idempotency | Timeout or limit | Authz boundary | Upgrade, migration, rollback |
|---|---|---|---|---|---|---|---|---|
| `CONN-DOCUMENTDB-MCP-SDK-CENTRALIZATION-R003` | n/a: the row reads a manifest and the installed distribution, it takes no input | n/a: the dependency set is fixed by pyproject.toml | n/a: resolution is single-threaded at build time | n/a: an unsatisfied requirement fails the bound test whole | n/a: reading them is a pure read | n/a: no I/O beyond the local files | n/a: the row holds no credential | `CONN-DOCUMENTDB-MCP-SDK-CENTRALIZATION-R003` (the bound test fails when the installed scion-sdk leaves a declared range) |
