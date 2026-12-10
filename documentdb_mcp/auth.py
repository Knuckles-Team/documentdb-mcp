"""Authentication module for documentdb-mcp."""

import ipaddress
import logging
from urllib.parse import urlsplit

import pymongo
from scion_sdk.config import setting
from scion_sdk.exceptions import AuthError

from documentdb_mcp.api_client import DocumentDBApi

logger = logging.getLogger(__name__)


def _is_loopback(host: str) -> bool:
    """True for ``localhost``, ``127.0.0.0/8`` and ``::1``."""
    if not host:
        return False
    host = host.strip("[]").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _endpoint(uri: str) -> tuple[str, bool]:
    """Return the ``(host, has_userinfo)`` pair a MongoDB URI carries."""
    if "://" not in uri:
        uri = f"mongodb://{uri}"
    parts = urlsplit(uri)
    return parts.hostname or "", parts.username is not None


def get_client():
    """Get authenticated client for documentdb-mcp.

    Auth-or-loopback: a non-loopback endpoint refuses client construction
    unless the URI carries a ``user:password@`` userinfo section; a loopback
    endpoint (``localhost``, ``127.0.0.0/8`` or ``::1``) stays anonymously
    available for local development.
    """
    uri = setting("MONGODB_URI", None)
    if not uri:
        host = setting("MONGODB_HOST", "localhost")
        port = setting("MONGODB_PORT", "27017")
        uri = f"mongodb://{host}:{port}/"
    endpoint_host, has_credentials = _endpoint(uri)
    if not _is_loopback(endpoint_host) and not has_credentials:
        raise AuthError(
            "DOCUMENTDB_AUTH_REQUIRED: a non-loopback DocumentDB endpoint "
            "requires credentials in the URI (user:password@host)."
        )
    # A short server-selection timeout keeps an unreachable backend from
    # hanging tool calls (or the /health probe) for pymongo's 30s default —
    # it previously masked a fully dead backend as an indefinite hang.
    client: pymongo.MongoClient = pymongo.MongoClient(
        uri, serverSelectionTimeoutMS=5000
    )
    return DocumentDBApi(client=client)
