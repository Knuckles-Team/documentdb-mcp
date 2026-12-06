"""Auth-or-loopback gate for the DocumentDB database endpoint.

Row ``CONN-DOCUMENTDB-MCP-SDK-CENTRALIZATION-R002``: a non-loopback endpoint
refuses client construction with ``DOCUMENTDB_AUTH_REQUIRED`` unless the URI
carries userinfo credentials; a loopback endpoint builds anonymously.
"""

import pytest
from scion_sdk.exceptions import AuthError

from documentdb_mcp import auth


@pytest.mark.spec("CONN-DOCUMENTDB-MCP-SDK-CENTRALIZATION-R002")
def test_non_loopback_uri_requires_credentials_and_loopback_stays_anonymous(
    monkeypatch,
):
    # A non-loopback URI without userinfo refuses with the typed code.
    monkeypatch.setenv("MONGODB_URI", "mongodb://db.example.com:27017/")
    with pytest.raises(AuthError, match="DOCUMENTDB_AUTH_REQUIRED"):
        auth.get_client()

    # A non-loopback URI with userinfo builds the client.
    monkeypatch.setenv("MONGODB_URI", "mongodb://user:secret@db.example.com:27017/")
    assert auth.get_client() is not None

    # A loopback URI (localhost) stays anonymously available.
    monkeypatch.setenv("MONGODB_URI", "mongodb://localhost:27017/")
    assert auth.get_client() is not None

    # A loopback IPv4 address stays anonymously available.
    monkeypatch.setenv("MONGODB_URI", "mongodb://127.0.0.1:27017/")
    assert auth.get_client() is not None

    # A loopback IPv6 address stays anonymously available.
    monkeypatch.setenv("MONGODB_URI", "mongodb://[::1]:27017/")
    assert auth.get_client() is not None

    # With no URI, MONGODB_HOST decides: loopback default stays anonymous.
    monkeypatch.delenv("MONGODB_URI")
    monkeypatch.delenv("MONGODB_HOST", raising=False)
    assert auth.get_client() is not None

    # With no URI, a non-loopback MONGODB_HOST refuses without credentials.
    monkeypatch.setenv("MONGODB_HOST", "db.example.com")
    with pytest.raises(AuthError, match="DOCUMENTDB_AUTH_REQUIRED"):
        auth.get_client()
