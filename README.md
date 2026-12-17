# DocumentDB

[Pages](https://knuckles-team.github.io/documentdb-mcp/) | [Canopy](https://knuckles-team.github.io/architecture/#repo=documentdb-mcp) | [Organization](https://knuckles-team.github.io/)

[![PyPI](https://img.shields.io/pypi/v/documentdb-mcp)](https://pypi.org/project/documentdb-mcp/) [![License](https://img.shields.io/pypi/l/documentdb-mcp)](LICENSE) [![CI](https://github.com/Knuckles-Team/documentdb-mcp/actions/workflows/connector.yml/badge.svg)](https://github.com/Knuckles-Team/documentdb-mcp/actions/workflows/connector.yml)

Browse, query and change the databases, collections, documents and users of a MongoDB-compatible DocumentDB server, with drops and deletes refused until you confirm.

## What you can ask

- Which databases and collections does the server have, and how many documents are in orders?
- Find the customers in the shop database whose city is Lisbon.
- Insert this JSON document into the notes collection and then count the documents there.

## Use it through Arbora

```bash
arbora plugin install --harness <harness>
```

`<harness>` is one of `claude-code`, `opencode`, `codex`, `grok`. Then ask your harness to find the tools: `find(intent="DocumentDB tools")`. Arbora serves this connector as the fleet server `documentdb-mcp`.

If `find` does not list the tools, the connector is not enabled in your Arbora yet. Ask the operator of your Arbora to enable `documentdb-mcp`, or start it yourself as below.

Without Arbora, install the package and start the server yourself:

```bash
pip install documentdb-mcp
documentdb-mcp --transport stdio
```

## Example

Lists the databases on the server; nothing is changed.

```python
act(
    op="fleet.call",
    params={
        "server": "documentdb-mcp",
        "tool": "documentdb_list_databases",
        "arguments": {},
    },
)
```

## Tools by purpose

30 tools; 11 only read and change nothing. The last column names every tool that changes or removes data.

| Purpose | What you can do | Tools that change or remove data |
|---|---|---|
| Databases and collections | List, create, rename and drop databases and collections. | `documentdb_create_collection`, `documentdb_create_database`, `documentdb_drop_collection`, `documentdb_drop_database`, `documentdb_rename_collection` |
| Read documents | Find documents, count them, list distinct values and run aggregation pipelines. | none |
| Write documents | Insert, update and replace documents singly or in bulk. | `documentdb_insert_many`, `documentdb_insert_one`, `documentdb_replace_one`, `documentdb_update_many`, `documentdb_update_one` |
| Delete documents | Delete one or many documents by filter. | `documentdb_delete_many`, `documentdb_delete_one`, `documentdb_find_one_and_delete` |
| Users | Create, update, inspect and drop database users. | `documentdb_create_user`, `documentdb_drop_user`, `documentdb_update_user` |
| Server | Read the server version and run a raw database command. | `documentdb_run_command` |
| Knowledge graph | Load the catalog or the stored documents of a collection into the knowledge graph. | `documentdb_ingest_catalog`, `documentdb_ingest_documents` |

## Settings

| Setting | Required | What it does |
|---|---|---|
| `MONGODB_URI` | no | Full connection URI; when set it wins over the host and port. |
| `MONGODB_HOST` | no | Server host when no URI is set; defaults to localhost. |
| `MONGODB_PORT` | no | Server port when no URI is set; defaults to 27017. |

Transport, port, TLS profile and telemetry settings that every connector shares come from the SDK (`SCION_*` and `MCP_*`; see the scion-sdk documentation). Secrets are never written to logs.

## Development

```bash
scripts/bootstrap.sh
uv run pytest
```

Architecture and the full environment-variable reference are in [`docs/`](docs/).

## License

MIT. See [LICENSE](LICENSE).
