# MongoDB

Connects to MongoDB to list databases and collections, run queries and aggregations, and insert, update or delete documents.

**Ask your agent**

- How many documents are in this collection?
- Which databases exist on this server?
- Can you find orders over one hundred dollars?

**Use it through Arbora.** Connect your assistant once with `arbora plugin install --harness <your harness>`,
then ask in plain words, or look for its tools with `find(intent="MongoDB tools")`. [How to use Arbora](/use/).

**Install it on its own**

```
pip install documentdb-mcp
```

**What needs your approval.** Anything that changes data asks first, for example `documentdb_create_collection`, `documentdb_create_database`, `documentdb_create_user`, `documentdb_delete_many`.

## Overview

`documentdb-mcp` wraps the DocumentDB / MongoDB wire-protocol surface with granular,
per-operation MCP tools and a Pydantic-AI graph agent. It provides:

- **`DocumentDBApi`** — a `pymongo`-backed client that groups system, collections,
  users, CRUD, and analysis operations behind one tolerant facade.
- **Action-routed MCP tools** — five togglable tool modules (system, collections,
  users, CRUD, analysis) that minimize token overhead in an LLM context.
  `documentdb-agent`) that speaks the Agent Control Protocol and exposes a web UI.

The server connects to any MongoDB-compatible endpoint, so it operates against
DocumentDB or a standard MongoDB deployment interchangeably.

## Explore the documentation

<div class="grid cards" markdown>

- :material-rocket-start: **[Installation](installation.md)** — pip, source, extras, and the prebuilt Docker image.
- :material-server-network: **[Deployment](deployment.md)** — run the MCP server and agent, Docker Compose, Caddy + Technitium.
- :material-console: **[Usage](usage.md)** — the MCP tools, the `DocumentDBApi` client, and the CLI.
- :material-database-cog: **[Backing Platform](platform.md)** — deploy DocumentDB with Docker.
- :material-sitemap: **[Overview](overview.md)** — ecosystem role, tool modules, and configuration.
- :material-tag-multiple: **[Concepts](concepts.md)** — the `CONCEPT:DOCDB-*` registry.

</div>

## Quick start

```bash
pip install documentdb-mcp
documentdb-mcp                   # stdio MCP server (default transport)
```

Connect it to a DocumentDB / MongoDB endpoint:

```bash
export MONGODB_URI=mongodb://localhost:27017/
documentdb-mcp --transport streamable-http --host 0.0.0.0 --port 8000
```

See **[Installation](installation.md)** and **[Deployment](deployment.md)** for the
proxy, DNS).
