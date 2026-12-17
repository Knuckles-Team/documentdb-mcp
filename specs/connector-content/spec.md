# CONN-DOCUMENTDB-MCP-CONNECTOR-CONTENT — The connector serves its packaged content

Part: conn.data.documentdb-mcp — documentdb-mcp

Owner: documentdb-mcp. Cross-repo IDs: `SCION-CONNECTOR-CONTROL-R071`, `SCION-CONNECTOR-CONTROL-R073`.

## Purpose and user stories

The `documentdb-mcp` server serves its packaged skills, prompts and ontology to any client, with no wiring of its own.

## Why a new spec

The specs of this repository were read; none owns this capability. This spec states it for this connector only.

## Scope and interfaces

In scope: the rows of [requirements.md](requirements.md). Out of scope: the SDK modules and the engine, which own the shared capabilities.

## User Scenarios & Testing

### User Story 1 - The connector serves its packaged content (Priority: P1)

The `documentdb-mcp` server serves its packaged skills, prompts and ontology to any client, with no wiring of its own.

**Acceptance Scenarios**:

1. **Given** the connector is configured, **When** the behaviour of row `CONN-DOCUMENTDB-MCP-CONNECTOR-CONTENT-R001` (default content) is exercised, **Then** `resources/list` includes `skill://` and `ontology://`; `prompts/list` includes each packaged prompt. Test: `tests/test_default_content_surfaces.py::test_default_content_surfaces`.

### User Story 2 - The pack extends only the core ontology (Priority: P1)

The fleet operator and the engine rely on this behaviour of ``: its pack adds terms under the core ontology and declares no second copy of a core term. It is proven independently of the other stories.

**Acceptance Scenarios**:

1. **Given** the `` connector built from the default branch, **When** `tests/test_ontology_extends_core.py::test_pack_declares_no_core_term` runs, **Then** the served Turtle declares none of the listed core terms.

### Edge Cases

- If `CONN-DOCUMENTDB-MCP-CONNECTOR-CONTENT-R001` is not met, its proving test fails: default content.

## Requirements

- **FR-001**: Default content. Rows: `CONN-DOCUMENTDB-MCP-CONNECTOR-CONTENT-R001`.
- **FR-002**: The pack extends only the core ontology. Rows: `CONN-DOCUMENTDB-MCP-CONNECTOR-CONTENT-R002`.
- **FR-003**: Application developer agent: read and change application documents safely. Rows: `CONN-DOCUMENTDB-MCP-CONNECTOR-CONTENT-R004`.
- **FR-004**: Data analyst agent: answer questions from collections and make them findable in the graph. Rows: `CONN-DOCUMENTDB-MCP-CONNECTOR-CONTENT-R005`.
- **FR-005**: Database administrator agent: provision and secure databases, collections and users. Rows: `CONN-DOCUMENTDB-MCP-CONNECTOR-CONTENT-R006`.
- **FR-006**: DocumentDB operator agent. Rows: `CONN-DOCUMENTDB-MCP-CONNECTOR-CONTENT-R007`.

## Success Criteria

- **SC-001**: `resources/list` includes `skill://` and `ontology://`; `prompts/list` includes each packaged prompt. Rows: `CONN-DOCUMENTDB-MCP-CONNECTOR-CONTENT-R001`.
- **SC-002**: The served Turtle declares none of the listed core terms. Rows: `CONN-DOCUMENTDB-MCP-CONNECTOR-CONTENT-R002`.
- **SC-003**: The prompt `documentdb-mcp-application-developer` is named by exactly one row that states its outcome, tools, changes, approvals and refusals. Rows: `CONN-DOCUMENTDB-MCP-CONNECTOR-CONTENT-R004`.
- **SC-004**: The prompt `documentdb-mcp-data-analyst` is named by exactly one row that states its outcome, tools, changes, approvals and refusals. Rows: `CONN-DOCUMENTDB-MCP-CONNECTOR-CONTENT-R005`.
- **SC-005**: The prompt `documentdb-mcp-database-administrator` is named by exactly one row that states its outcome, tools, changes, approvals and refusals. Rows: `CONN-DOCUMENTDB-MCP-CONNECTOR-CONTENT-R006`.
- **SC-006**: The prompt `documentdb-mcp-operator` is named by exactly one row that states its outcome, tools, changes, approvals and refusals. Rows: `CONN-DOCUMENTDB-MCP-CONNECTOR-CONTENT-R007`.

## Assumptions

- The external system is reachable with operator-supplied credentials.
- The SDK and engine contracts the rows cite are at the floors declared in `pyproject.toml`.

## Traceability

| Label | Rows | Design section | Test ID | Evidence |
|---|---|---|---|---|
| FR-001 | `CONN-DOCUMENTDB-MCP-CONNECTOR-CONTENT-R001` | [plan.md](plan.md) | T-001 | [test-spec.md](test-spec.md) |
| FR-002 | `CONN-DOCUMENTDB-MCP-CONNECTOR-CONTENT-R002` | plan.md Production caller chain | T-002 | tests/test_ontology_extends_core.py::test_pack_declares_no_core_term |
| FR-003 | `CONN-DOCUMENTDB-MCP-CONNECTOR-CONTENT-R004` | [plan.md](plan.md) | T-003 | [test-spec.md](test-spec.md) |
| FR-004 | `CONN-DOCUMENTDB-MCP-CONNECTOR-CONTENT-R005` | [plan.md](plan.md) | T-004 | [test-spec.md](test-spec.md) |
| FR-005 | `CONN-DOCUMENTDB-MCP-CONNECTOR-CONTENT-R006` | [plan.md](plan.md) | T-005 | [test-spec.md](test-spec.md) |
| FR-006 | `CONN-DOCUMENTDB-MCP-CONNECTOR-CONTENT-R007` | [plan.md](plan.md) | T-006 | [test-spec.md](test-spec.md) |
