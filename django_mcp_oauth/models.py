import hashlib
import secrets
import time

from django.conf import settings
from django.contrib.auth.hashers import PBKDF2PasswordHasher
from django.db import models

from authlib.common.encoding import json_dumps, json_loads
from authlib.oauth2.rfc6749 import (
    AuthorizationCodeMixin,
    ClientMixin,
    TokenMixin,
    list_to_scope,
    scope_to_list,
)


def _now():
    return int(time.time())


#: How 0.1.x stored a secret: unsalted SHA-256, still read (and re-hashed on
#: the next successful check).
_LEGACY_SHA256 = "sha256$"


class ClientSecretHasher(PBKDF2PasswordHasher):
    """PBKDF2-SHA256 for client secrets, fixed whatever ``PASSWORD_HASHERS``
    says: a secret is not a user's password, and a product's hasher list
    must neither stop secrets verifying (a list without PBKDF2) nor re-hash
    them on every success (a list led by another hasher). Its output fits
    ``client_secret`` (max_length=120). ``MCP_OAUTH_SECRET_HASH_ITERATIONS``
    sets the work factor (default: Django's PBKDF2 default); a row hashed at
    another count still verifies and is re-hashed on its next success."""

    @property
    def iterations(self):
        from django_mcp_oauth import conf

        return conf.secret_hash_iterations() or PBKDF2PasswordHasher.iterations


def hash_client_secret(raw: str) -> str:
    """Return a salted, slow one-way hash of *raw* suitable for storage
    (:class:`ClientSecretHasher`). Returns an empty string when *raw* is
    empty (preserves public-client semantics where ``client_secret`` is
    intentionally blank).
    """
    if not raw:
        return ""
    hasher = ClientSecretHasher()
    return hasher.encode(raw, hasher.salt())


def is_hashed_secret(stored: str) -> bool:
    """*stored* is a :class:`ClientSecretHasher` hash (not a legacy SHA-256
    or plaintext row)."""
    return bool(stored) and stored.startswith(ClientSecretHasher.algorithm + "$")


def _legacy_sha256(raw: str) -> str:
    return _LEGACY_SHA256 + hashlib.sha256(raw.encode()).hexdigest()


class OAuth2Client(models.Model, ClientMixin):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, null=True)
    client_id = models.CharField(max_length=48, unique=True, db_index=True)
    client_secret = models.CharField(max_length=120, blank=True, default="")
    client_id_issued_at = models.IntegerField(default=0)
    client_secret_expires_at = models.IntegerField(default=0)
    _client_metadata = models.TextField(db_column="client_metadata", blank=True, default="")

    def __str__(self):
        return self.client_id

    @property
    def client_metadata(self):
        if "_client_metadata_cache" in self.__dict__:
            return self.__dict__["_client_metadata_cache"]
        if self._client_metadata:
            data = json_loads(self._client_metadata)
            self.__dict__["_client_metadata_cache"] = data
            return data
        return {}

    def set_client_metadata(self, value):
        self._client_metadata = json_dumps(value)
        self.__dict__.pop("_client_metadata_cache", None)

    def refresh_from_db(self, *args, **kwargs):
        self.__dict__.pop("_client_metadata_cache", None)
        return super().refresh_from_db(*args, **kwargs)

    @property
    def redirect_uris(self):
        return self.client_metadata.get("redirect_uris", [])

    @property
    def token_endpoint_auth_method(self):
        return self.client_metadata.get("token_endpoint_auth_method", "client_secret_basic")

    @property
    def grant_types(self):
        return self.client_metadata.get("grant_types", [])

    @property
    def response_types(self):
        return self.client_metadata.get("response_types", [])

    @property
    def scope(self):
        # Clients registered without a scope (RFC 7591 makes it optional) were
        # stored with none; read them as holding the server's required scope so
        # their tokens are not clamped to "" and rejected as insufficient_scope.
        # Registration now stores the default too (ClientRegistration).
        from django_mcp_oauth import conf

        return self.client_metadata.get("scope") or conf.scope()

    def get_client_id(self):
        return self.client_id

    def get_default_redirect_uri(self):
        if self.redirect_uris:
            return self.redirect_uris[0]
        return None

    def get_allowed_scope(self, scope):
        if not scope:
            return ""
        allowed = set(self.scope.split())
        scopes = scope_to_list(scope)
        return list_to_scope([s for s in scopes if s in allowed])

    def check_redirect_uri(self, redirect_uri):
        return redirect_uri in self.redirect_uris

    def check_client_secret(self, client_secret):
        stored = self.client_secret
        # Public clients have no secret; never authenticate a non-empty value.
        if not stored:
            return False
        if self.client_secret_expires_at and self.client_secret_expires_at < time.time():
            return False
        if is_hashed_secret(stored):
            hasher = ClientSecretHasher()
            ok = hasher.verify(client_secret, stored)
            if ok and hasher.must_update(stored):
                # The work factor has changed since this row was hashed.
                self._store_secret(client_secret, stored)
            return ok
        if stored.startswith(_LEGACY_SHA256):
            ok = secrets.compare_digest(stored, _legacy_sha256(client_secret))
        else:
            # Legacy plaintext fallback for rows created before hashing.
            # Compared as bytes: compare_digest refuses non-ASCII str.
            ok = secrets.compare_digest(stored.encode(), client_secret.encode())
        if ok:
            # Upgrade the row now that the raw secret is in hand.
            self._store_secret(client_secret, stored)
        return ok

    def _store_secret(self, raw, stored):
        """Store *raw* hashed, unless the row no longer holds *stored* -- a
        rotation that landed while this request was checking the old value
        wins."""
        new = hash_client_secret(raw)
        if not self.pk:
            self.client_secret = new
        elif OAuth2Client.objects.filter(pk=self.pk, client_secret=stored).update(client_secret=new):
            self.client_secret = new

    def check_endpoint_auth_method(self, method, endpoint):
        if endpoint == "token":
            return self.token_endpoint_auth_method == method
        return True

    def check_response_type(self, response_type):
        return response_type in self.response_types

    def check_grant_type(self, grant_type):
        return grant_type in self.grant_types


class OAuth2AuthorizationCode(models.Model, AuthorizationCodeMixin):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    code = models.CharField(max_length=120, unique=True)
    client_id = models.CharField(max_length=48, blank=True, default="")
    redirect_uri = models.TextField(blank=True, default="")
    response_type = models.TextField(blank=True, default="")
    scope = models.TextField(blank=True, default="")
    nonce = models.TextField(null=True, blank=True)
    auth_time = models.IntegerField(default=_now)
    code_challenge = models.TextField(null=True, blank=True)
    code_challenge_method = models.CharField(max_length=48, null=True, blank=True)

    def __str__(self):
        return self.code

    def is_expired(self):
        return self.auth_time + 300 < time.time()

    def get_redirect_uri(self):
        return self.redirect_uri

    def get_scope(self):
        return self.scope


class OAuth2Token(models.Model, TokenMixin):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    client_id = models.CharField(max_length=48, blank=True, default="")
    token_type = models.CharField(max_length=40, blank=True, default="")
    access_token = models.TextField(unique=True)
    refresh_token = models.CharField(max_length=255, blank=True, default="", db_index=True)
    scope = models.TextField(blank=True, default="")
    issued_at = models.IntegerField(default=_now)
    access_token_revoked_at = models.IntegerField(default=0)
    refresh_token_revoked_at = models.IntegerField(default=0)
    #: When this refresh token was spent by a rotation, as opposed to revoked:
    #: the rotation grace (MCP_OAUTH_REFRESH_GRACE) covers only the former.
    refresh_token_rotated_at = models.IntegerField(default=0)
    expires_in = models.IntegerField(default=0)

    def __str__(self):
        return self.access_token[:16] + "..."

    def check_client(self, client):
        return self.client_id == client.get_client_id()

    def get_scope(self):
        return self.scope

    def get_expires_in(self):
        return self.expires_in

    def is_revoked(self):
        return bool(self.access_token_revoked_at)

    def is_expired(self):
        if not self.expires_in:
            return False
        return self.issued_at + self.expires_in < time.time()

    def is_refresh_token_active(self):
        return not bool(self.refresh_token_revoked_at)

    def get_user(self):
        return self.user

    def get_client(self):
        return OAuth2Client.objects.filter(client_id=self.client_id).first()
