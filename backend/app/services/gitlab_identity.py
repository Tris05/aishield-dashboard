"""Check the identity token that GitLab signs for a CI job, so that projects can upload without a shared secret."""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Any

import jwt
import requests

from ..config import settings

ISSUER = "https://gitlab.com"
KEYS_URL = f"{ISSUER}/oauth/discovery/keys"
KEYS_MAX_AGE, KEYS_MIN_AGE = 3600, 60

_lock = threading.Lock()
_keys: dict[str, Any] = {}
_loaded_at = 0.0


class InvalidIdentity(Exception):
    """The token is not a valid GitLab token for this dashboard."""


@dataclass(frozen=True)
class Identity:
    project_id: str
    project_path: str

    @property
    def repository_url(self) -> str:
        return f"{ISSUER}/{self.project_path}"


def _download_keys() -> dict[str, Any]:
    response = requests.get(KEYS_URL, timeout=10, allow_redirects=False)
    response.raise_for_status()
    return {k["kid"]: jwt.PyJWK(k, algorithm="RS256").key for k in response.json()["keys"] if k.get("kty") == "RSA" and k.get("kid")}


def _key(kid: str) -> Any:
    """GitLab's public key. An unknown key ID reloads the list at most once a minute, whatever callers send."""
    global _keys, _loaded_at
    with _lock:
        age = time.monotonic() - _loaded_at if _keys else float("inf")
        if age > KEYS_MAX_AGE or (kid not in _keys and age > KEYS_MIN_AGE):
            try:
                _keys, _loaded_at = _download_keys(), time.monotonic()
            except (requests.RequestException, ValueError, KeyError, jwt.PyJWTError):
                if kid not in _keys:
                    raise
        return _keys.get(kid)


def verify(token: str) -> Identity:
    try:
        key = _key(str(jwt.get_unverified_header(token).get("kid") or ""))
        if key is None:
            raise InvalidIdentity("The token was not signed by gitlab.com.")
        # GitLab does not normalise the audience, so an address with a final slash is the same dashboard.
        claims = jwt.decode(token, key, algorithms=["RS256"], audience=[settings.api_url, f"{settings.api_url}/"], issuer=ISSUER, leeway=30,
                            options={"require": ["exp", "iat", "iss", "aud", "sub"]})
    except jwt.ExpiredSignatureError as exc:
        raise InvalidIdentity("GitLab's token for this job has expired. Run the job again.") from exc
    except jwt.InvalidAudienceError as exc:
        raise InvalidIdentity("GitLab's token was made for another dashboard address. Check AISHIELD_API_URL in the backend settings.") from exc
    except jwt.PyJWTError as exc:
        raise InvalidIdentity("Invalid scanner upload credential.") from exc
    project_id, path = str(claims.get("project_id") or ""), str(claims.get("project_path") or "")
    if not project_id.isdigit() or "/" not in path:
        raise InvalidIdentity("GitLab's token does not name a project.")
    return Identity(project_id, path)


def may_upload(identity: Identity) -> bool:
    """Every gitlab.com project, unless the operator limited uploads to certain groups, users or projects."""
    path = identity.project_path.lower()
    return not settings.upload_namespaces or any(path == n or path.startswith(f"{n}/") for n in settings.upload_namespaces)
