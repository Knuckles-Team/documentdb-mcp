# CONN-DOCUMENTDB-MCP-SDK-CENTRALIZATION — Capabilities through the SDK

Part: conn.data.documentdb-mcp — documentdb-mcp

Owner: .. Cross-repo IDs: `SCION-CENTRALIZED-CAPABILITIES-R040`.

Extends: [SCION-CENTRALIZED-CAPABILITIES](https://github.com/Knuckles-Team/scion-sdk/blob/main/specs/centralized-capabilities/spec.md)

## Purpose and user stories

The connector must reach DocumentDB through the SDK. The SDK owns the governed HTTP client, retry, TLS profiles and optional dependencies.

An operator points the connector at DocumentDB. Transport security and retries come from the SDK, not from connector code. The database endpoint follows one placement rule: a non-loopback endpoint requires credentials, and a loopback endpoint stays anonymously available for local development.

## Why a new spec

The search covered `specs/` of this repository and the SDK centralized-capabilities spec. This repository had no spec for these capabilities. The SDK owns them. This spec states how this connector uses them.

## Scope and interfaces

In scope: the connector's HTTP client, retry handling, TLS handling, dependency pins and the endpoint authentication gate.

Out of scope: the tool surface, which stays one tool per API operation, and the SDK modules themselves.

## User Scenarios & Testing

### User Story 1 - Capabilities through the SDK (Priority: P1)

The connector must reach DocumentDB through the SDK. The SDK owns the governed HTTP client, retry, TLS profiles and optional dependencies.

**Acceptance Scenarios**:

1. **Given** the connector is configured, **When** the behaviour of row `CONN-DOCUMENTDB-MCP-SDK-CENTRALIZATION-R001` (capabilities come from the sdk (rollup)) is exercised, **Then** see each child.

### User Story 2 - Auth-or-loopback for the database endpoint (Priority: P1)

The fleet operator relies on this behaviour of `documentdb-mcp`: a non-loopback DocumentDB endpoint connects only with credentials, and a loopback endpoint stays anonymously available for local development. It is proven independently of the other stories.

**Acceptance Scenarios**:

1. **Given** the connector is configured, **When** the behaviour of row `CONN-DOCUMENTDB-MCP-SDK-CENTRALIZATION-R002` (auth-or-loopback for the database endpoint) is exercised, **Then** a non-loopback URI without userinfo refuses with `DOCUMENTDB_AUTH_REQUIRED`; a loopback URI builds anonymously. Test: `tests/test_auth_or_loopback.py::test_non_loopback_uri_requires_credentials_and_loopback_stays_anonymous`.

### Edge Cases

- If `CONN-DOCUMENTDB-MCP-SDK-CENTRALIZATION-R001` is not met, its proving test fails: capabilities come from the sdk (rollup).

## Requirements

- **FR-001**: Capabilities come from the SDK (rollup). Rows: `CONN-DOCUMENTDB-MCP-SDK-CENTRALIZATION-R001`.
- **FR-002**: Auth-or-loopback for the database endpoint. Rows: `CONN-DOCUMENTDB-MCP-SDK-CENTRALIZATION-R002`.

## Success Criteria

- **SC-001**: See each child. Rows: `CONN-DOCUMENTDB-MCP-SDK-CENTRALIZATION-R001`.
- **SC-002**: A non-loopback URI without userinfo refuses with `DOCUMENTDB_AUTH_REQUIRED`; a loopback URI builds anonymously. Rows: `CONN-DOCUMENTDB-MCP-SDK-CENTRALIZATION-R002`.

## Assumptions

- The external system is reachable with operator-supplied credentials.
- The SDK and engine contracts the rows cite are at the floors declared in `pyproject.toml`.

## Traceability

| Label | Rows | Design section | Test ID | Evidence |
|---|---|---|---|---|
| FR-001 | `CONN-DOCUMENTDB-MCP-SDK-CENTRALIZATION-R001` | [plan.md](plan.md) | T-001 | [test-spec.md](test-spec.md) |
| FR-002 | `CONN-DOCUMENTDB-MCP-SDK-CENTRALIZATION-R002` | [requirements.md](requirements.md) auth-or-loopback row | T-004 | [test-spec.md](test-spec.md) |

## Cross-connector use cases

The onboarding video family follows the fleet's shared video pattern: every connector commits its own narration source and digest record, the explainer-video production skill renders it offline, and the hosting rule owned in pipelines publishes it as a release asset. The competency questions below answer the family's own surface; no cross-connector join enters the source.

### CQ-1 What does the connector video state?

- Join keys: none — the narration source joins no ontology classes; the scene content digest is the family's only identity.
- OWL: none — the family declares no properties and enters no vocabulary; the words are prose, not triples.
- SHACL: none — no shapes are declared; the bound test holds the JSON shape and the sentence ceilings instead.
- UQL: none — no graph queries exist; the surface is the README embed and the release asset.
- Source: `docs/video/script.json` — one sentence per beat; every sentence echoes a beat of this repository's README and the bound test proves the grounding.

### CQ-2 Where does the video publish and who hosts it?

- Join keys: none — publication joins no classes; the release asset URL is the stable identity.
- OWL: none — the hosting rule declares no ontology; it is a publication policy.
- SHACL: none — the release procedure gates the assets, not a graph; the bound test holds the embed vectors.
- UQL: none — no graph queries exist; consumers read the README link.
- Hosting rule: pipelines' video hosting rule (cited in prose above) — the video publishes as a release asset of the dedicated immutable `video-<version>` release; the Pages deploy carries zero video bytes.

### CQ-3 When does the video re-render?

- Join keys: none — the re-render rule keys on the scene content digest alone.
- OWL: none — the digest is a hash of the committed JSON, not an ontology record.
- SHACL: none — the digest check in the bound test is the only shape the record holds.
- UQL: none — no graph queries exist; the suite reads the record directly.
- Digest: the scene content digest recorded in `docs/video/digest.json` is the SHA-256 of the canonical JSON of the two scene sources, hashed in name order.

Cross-repo ID: PIPE-PAGES-R071 (pipelines' video hosting rule — the release-asset publication of CONN-DOCUMENTDB-MCP-SDK-CENTRALIZATION-R005; it resolves against pipelines' main when its hosting PR merges).
