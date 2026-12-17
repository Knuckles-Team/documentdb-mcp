"""What DocumentDB provides to the core (SCION-CONNECTOR-CONTROL-R075.9).

Declared in typed code; the served ``connector://resources`` is derived from it.
"""

from __future__ import annotations

from scion_sdk.manifest.connector_declaration import (
    ConnectorDeclaration,
)

from scion_sdk.manifest.connector_profile import (
    ConnectorProfile,
    ProfileExample,
    ProfilePurpose,
    ProfileSetting,
)

PROFILE = ConnectorProfile(
    sentence=(
        "Browse, query and change the databases, collections, documents and users of a "
        "MongoDB-compatible DocumentDB server, with drops and deletes refused until you confirm."
    ),
    asks=(
        "Which databases and collections does the server have, and how many documents are in orders?",
        "Find the customers in the shop database whose city is Lisbon.",
        "Insert this JSON document into the notes collection and then count the documents there.",
    ),
    example=ProfileExample(
        tool="documentdb_list_databases",
        arguments={},
        text="Lists the databases on the server; nothing is changed.",
    ),
    purposes=(
        ProfilePurpose(
            purpose="Databases and collections",
            can_do="List, create, rename and drop databases and collections.",
            tools=(
                "documentdb_list_databases",
                "documentdb_create_database",
                "documentdb_drop_database",
                "documentdb_list_collections",
                "documentdb_create_collection",
                "documentdb_drop_collection",
                "documentdb_rename_collection",
            ),
        ),
        ProfilePurpose(
            purpose="Read documents",
            can_do="Find documents, count them, list distinct values and run aggregation pipelines.",
            tools=(
                "documentdb_find",
                "documentdb_find_one",
                "documentdb_count_documents",
                "documentdb_distinct",
                "documentdb_aggregate",
            ),
        ),
        ProfilePurpose(
            purpose="Write documents",
            can_do="Insert, update and replace documents singly or in bulk.",
            tools=(
                "documentdb_insert_*",
                "documentdb_update_one",
                "documentdb_update_many",
                "documentdb_replace_one",
                "documentdb_find_one_and_replace",
                "documentdb_find_one_and_update",
            ),
        ),
        ProfilePurpose(
            purpose="Delete documents",
            can_do="Delete one or many documents by filter.",
            tools=("documentdb_delete_*", "documentdb_find_one_and_delete"),
        ),
        ProfilePurpose(
            purpose="Users",
            can_do="Create, update, inspect and drop database users.",
            tools=("documentdb_create_user", "documentdb_update_user", "documentdb_drop_user", "documentdb_users_info"),
        ),
        ProfilePurpose(
            purpose="Server",
            can_do="Read the server version and run a raw database command.",
            tools=("documentdb_binary_version", "documentdb_run_command"),
        ),
        ProfilePurpose(
            purpose="Knowledge graph",
            can_do="Load the catalog or the stored documents of a collection into the knowledge graph.",
            tools=("documentdb_ingest_*",),
        ),
    ),
    settings=(
        ProfileSetting(
            name="MONGODB_URI",
            required=False,
            meaning="Full connection URI; when set it wins over the host and port.",
            example="mongodb://example.com:27017",
        ),
        ProfileSetting(
            name="MONGODB_HOST",
            required=False,
            meaning="Server host when no URI is set; defaults to localhost.",
            example="example.com",
        ),
        ProfileSetting(
            name="MONGODB_PORT",
            required=False,
            meaning="Server port when no URI is set; defaults to 27017.",
            example="27017",
        ),
    ),
)

DECLARATION = ConnectorDeclaration.provides_nothing(
    title="DocumentDB",
    profile=PROFILE,
)
