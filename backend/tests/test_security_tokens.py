import pytest
from jwt.exceptions import PyJWTError

from app.core.security import create_access_token, decode_token


def test_access_token_round_trips_claims():
    token = create_access_token("user-1", "org-1", ["analyst"], ["incident:read"])

    payload = decode_token(token)

    assert payload["sub"] == "user-1"
    assert payload["organization_id"] == "org-1"
    assert payload["roles"] == ["analyst"]
    assert payload["permissions"] == ["incident:read"]
    assert payload["type"] == "access"


def test_decode_token_rejects_malformed_token():
    with pytest.raises(PyJWTError):
        decode_token("not-a-jwt")
