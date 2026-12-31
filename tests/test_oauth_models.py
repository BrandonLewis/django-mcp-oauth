from django.contrib.auth import get_user_model
from django.test import TestCase

from authlib.common.encoding import json_dumps
import hashlib
import time

from django.test import override_settings

from django_mcp_oauth.models import OAuth2Client, OAuth2Token, hash_client_secret, is_hashed_secret


def _is_password_hash(value):
    """A salted PBKDF2 hash (the package's fixed secret hasher), not the raw
    secret."""
    return is_hashed_secret(value) and value.startswith("pbkdf2_sha256$")


def _legacy_sha256(raw):
    """How 0.1.x stored a secret: unsalted SHA-256."""
    return "sha256$" + hashlib.sha256(raw.encode()).hexdigest()


User = get_user_model()


class OAuthModelsTests(TestCase):
    def test_client_roundtrip(self):
        user = User.objects.create_user(username="dev", password="x")
        client = OAuth2Client(user=user, client_id="abc")
        client.set_client_metadata(
            {
                "client_name": "Claude Code",
                "redirect_uris": ["http://localhost:8765/callback"],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            }
        )
        client.save()
        fetched = OAuth2Client.objects.get(client_id="abc")
        self.assertIn("http://localhost:8765/callback", fetched.redirect_uris)

    def test_revocation_is_field_specific(self):
        user = User.objects.create_user(username="rev_user", password="x")

        # refresh_token_revoked_at set, access_token_revoked_at = 0
        token_refresh_revoked = OAuth2Token.objects.create(
            user=user,
            client_id="c1",
            access_token="at-refresh-revoked",
            refresh_token="rt-refresh-revoked",
            token_type="Bearer",
            scope="read",
            access_token_revoked_at=0,
            refresh_token_revoked_at=1700000000,
            expires_in=3600,
        )
        self.assertFalse(
            token_refresh_revoked.is_revoked(),
            "access token should NOT be revoked when only refresh_token_revoked_at is set",
        )
        self.assertFalse(
            token_refresh_revoked.is_refresh_token_active(),
            "refresh token should be inactive when refresh_token_revoked_at is set",
        )

        # access_token_revoked_at set, refresh_token_revoked_at = 0
        token_access_revoked = OAuth2Token.objects.create(
            user=user,
            client_id="c1",
            access_token="at-access-revoked",
            refresh_token="rt-access-revoked",
            token_type="Bearer",
            scope="read",
            access_token_revoked_at=1700000000,
            refresh_token_revoked_at=0,
            expires_in=3600,
        )
        self.assertTrue(
            token_access_revoked.is_revoked(),
            "access token should be revoked when access_token_revoked_at is set",
        )
        self.assertTrue(
            token_access_revoked.is_refresh_token_active(),
            "refresh token should be active when only access_token_revoked_at is set",
        )

    def test_access_token_field_accepts_long_jwt(self):
        user = User.objects.create_user(username="jwt_user", password="x")
        long_token = "a" * 600
        token = OAuth2Token.objects.create(
            user=user,
            client_id="c-jwt",
            access_token=long_token,
            token_type="Bearer",
            scope="mcp",
            expires_in=3600,
        )
        fetched = OAuth2Token.objects.get(pk=token.pk)
        self.assertEqual(len(fetched.access_token), 600)
        self.assertEqual(fetched.access_token, long_token)

    def test_client_metadata_cache_cleared_on_refresh(self):
        user = User.objects.create_user(username="cache_user", password="x")
        client = OAuth2Client(user=user, client_id="cache-client")
        client.set_client_metadata({"redirect_uris": ["a"]})
        client.save()

        # Read client_metadata to populate the cache
        self.assertEqual(client.redirect_uris, ["a"])
        self.assertIn("_client_metadata_cache", client.__dict__)

        # Bypass the model to update the underlying column directly
        OAuth2Client.objects.filter(pk=client.pk).update(_client_metadata=json_dumps({"redirect_uris": ["b"]}))

        # refresh_from_db should clear the cache and reload
        client.refresh_from_db()
        self.assertEqual(
            client.redirect_uris,
            ["b"],
            "redirect_uris should reflect updated DB value after refresh_from_db",
        )


# ---------------------------------------------------------------------------
# client secret hashing + dual-verify
# ---------------------------------------------------------------------------


class HashClientSecretTests(TestCase):
    """Unit tests for hash_client_secret() helper."""

    def test_hash_is_a_password_hash_not_sha256(self):
        result = hash_client_secret("s3cr3t")
        self.assertTrue(_is_password_hash(result))
        self.assertFalse(result.startswith("sha256$"))

    def test_hash_is_salted(self):
        self.assertNotEqual(hash_client_secret("abc"), hash_client_secret("abc"))

    def test_empty_raw_returns_empty(self):
        self.assertEqual(hash_client_secret(""), "")

    def test_hash_length_fits_field(self):
        # The field is max_length=120.
        self.assertLessEqual(len(hash_client_secret("x" * 100)), 120)

    def test_secrets_use_pbkdf2_whatever_the_password_hashers(self):
        # Secrets aren't passwords: their hasher is fixed, so a product's
        # PASSWORD_HASHERS can neither break them nor churn them.
        for hashers in (
            ["django.contrib.auth.hashers.ScryptPasswordHasher"],
            ["django.contrib.auth.hashers.MD5PasswordHasher"],
        ):
            with self.subTest(hashers=hashers), override_settings(PASSWORD_HASHERS=hashers):
                result = hash_client_secret("x" * 48)
                self.assertTrue(result.startswith("pbkdf2_sha256$"))
                self.assertLessEqual(len(result), 120)


class CheckClientSecretDualVerifyTests(TestCase):
    """check_client_secret handles hashed, plaintext, and public clients."""

    def setUp(self):
        self.user = User.objects.create_user(username="sec_user", password="x")

    def _client(self, client_id, stored_secret):
        c = OAuth2Client(user=self.user, client_id=client_id)
        c.client_secret = stored_secret
        c.set_client_metadata({"scope": "mcp"})
        c.save()
        return c

    def test_hashed_secret_accepts_correct_raw(self):
        raw = "correct-secret"
        client = self._client("hashed-1", hash_client_secret(raw))
        self.assertTrue(client.check_client_secret(raw))

    def test_hashed_secret_rejects_wrong_raw(self):
        client = self._client("hashed-2", hash_client_secret("correct"))
        self.assertFalse(client.check_client_secret("wrong"))

    def test_legacy_plaintext_accepts_correct(self):
        """Backward compat: pre-hashing plaintext row still authenticates."""
        raw = "legacy-plaintext"
        client = self._client("legacy-1", raw)
        self.assertTrue(client.check_client_secret(raw))

    def test_legacy_plaintext_rejects_wrong(self):
        client = self._client("legacy-2", "correct-plaintext")
        self.assertFalse(client.check_client_secret("wrong"))

    def test_public_client_empty_secret_rejects_any(self):
        """Public client (empty stored secret) must never authenticate."""
        client = self._client("public-1", "")
        self.assertFalse(client.check_client_secret(""))
        self.assertFalse(client.check_client_secret("anything"))

    def test_hashed_empty_raw_never_matches(self):
        """hash_client_secret('') == '' → public-client path, always False."""
        client = self._client("public-2", hash_client_secret(""))
        self.assertFalse(client.check_client_secret(""))

    # -- 0.2.0: legacy rows are re-hashed when they next authenticate --------

    def test_a_legacy_sha256_row_authenticates_and_is_rehashed(self):
        raw = "sha-secret"
        client = self._client("legacy-sha", _legacy_sha256(raw))
        self.assertTrue(client.check_client_secret(raw))
        client.refresh_from_db()
        self.assertTrue(_is_password_hash(client.client_secret))
        self.assertTrue(client.check_client_secret(raw))

    def test_a_legacy_plaintext_row_is_rehashed_on_success(self):
        raw = "legacy-plain"
        client = self._client("legacy-plain", raw)
        self.assertTrue(client.check_client_secret(raw))
        client.refresh_from_db()
        self.assertTrue(_is_password_hash(client.client_secret))
        self.assertNotIn(raw, client.client_secret)

    @override_settings(PASSWORD_HASHERS=["django.contrib.auth.hashers.ScryptPasswordHasher"])
    def test_a_secret_round_trips_under_a_scrypt_only_hasher_list(self):
        raw = "scrypt-only"
        client = self._client("scrypt-only", hash_client_secret(raw))
        self.assertTrue(client.check_client_secret(raw))
        self.assertFalse(client.check_client_secret("wrong"))

    @override_settings(
        PASSWORD_HASHERS=[
            "django.contrib.auth.hashers.ScryptPasswordHasher",
            "django.contrib.auth.hashers.PBKDF2PasswordHasher",
        ]
    )
    def test_a_success_does_not_rehash_a_current_secret(self):
        raw = "steady"
        client = self._client("steady", hash_client_secret(raw))
        stored = client.client_secret
        self.assertTrue(client.check_client_secret(raw))
        client.refresh_from_db()
        self.assertEqual(client.client_secret, stored)

    def test_an_upgrade_does_not_overwrite_a_rotation_made_meanwhile(self):
        # The row was rotated while this request held the legacy value.
        raw = "old-plain"
        client = self._client("raced", raw)
        OAuth2Client.objects.filter(pk=client.pk).update(client_secret=hash_client_secret("rotated"))
        self.assertTrue(client.check_client_secret(raw))
        fresh = OAuth2Client.objects.get(pk=client.pk)
        self.assertTrue(fresh.check_client_secret("rotated"))

    def test_a_non_ascii_secret_against_a_plaintext_row_is_refused(self):
        client = self._client("plain-ascii", "ascii-only")
        self.assertFalse(client.check_client_secret("caf\u00e9"))

    def test_a_failed_check_leaves_a_legacy_row_alone(self):
        stored = _legacy_sha256("right")
        client = self._client("legacy-fail", stored)
        self.assertFalse(client.check_client_secret("wrong"))
        client.refresh_from_db()
        self.assertEqual(client.client_secret, stored)

    def test_an_expired_secret_is_refused(self):
        raw = "expiring"
        client = self._client("expired", hash_client_secret(raw))
        client.client_secret_expires_at = int(time.time()) - 1
        client.save()
        self.assertFalse(client.check_client_secret(raw))

    def test_a_secret_before_its_expiry_is_accepted(self):
        raw = "not-yet"
        client = self._client("not-yet", hash_client_secret(raw))
        client.client_secret_expires_at = int(time.time()) + 3600
        client.save()
        self.assertTrue(client.check_client_secret(raw))


class CreateServiceClientHashTests(TestCase):
    """create_service_client management command stores the hashed secret."""

    def setUp(self):
        self.user = User.objects.create_user(username="cmd_sec_user", email="cmd@x.com", password="x")

    def test_command_stores_hashed_secret(self):
        from io import StringIO

        from django.core.management import call_command

        out = StringIO()
        call_command(
            "create_service_client",
            "--user",
            "cmd_sec_user",
            "--name",
            "Hashed Client",
            "--scope",
            "mcp",
            stdout=out,
        )
        client = OAuth2Client.objects.get(user=self.user)
        self.assertTrue(
            _is_password_hash(client.client_secret),
            "stored secret must be hashed",
        )

    def test_check_secret_with_printed_raw(self):
        """The raw secret printed to stdout must authenticate via check_client_secret."""
        from io import StringIO

        from django.core.management import call_command

        out = StringIO()
        call_command(
            "create_service_client",
            "--user",
            "cmd_sec_user",
            "--name",
            "Hashed Client 2",
            "--scope",
            "mcp",
            stdout=out,
        )
        output = out.getvalue()
        client = OAuth2Client.objects.get(user=self.user)
        printed_raw = None
        for line in output.splitlines():
            if "client_secret:" in line:
                printed_raw = line.split("client_secret:")[-1].strip()
                break
        self.assertIsNotNone(printed_raw, "stdout must contain client_secret line")
        self.assertTrue(client.check_client_secret(printed_raw))
        self.assertFalse(client.check_client_secret("wrong"))

    def test_stored_secret_not_equal_to_raw(self):
        """The stored (hashed) value must NOT equal the raw plaintext."""
        from io import StringIO

        from django.core.management import call_command

        out = StringIO()
        call_command(
            "create_service_client",
            "--user",
            "cmd_sec_user",
            "--name",
            "Hashed Client 3",
            "--scope",
            "mcp",
            stdout=out,
        )
        output = out.getvalue()
        client = OAuth2Client.objects.get(user=self.user)
        for line in output.splitlines():
            if "client_secret:" in line:
                printed_raw = line.split("client_secret:")[-1].strip()
                self.assertNotEqual(client.client_secret, printed_raw)
                break


class SecretCommandTests(TestCase):
    """The secret commands: expiry at creation, rotation, and hashing the
    plaintext rows that predate hashing (dry run unless --apply)."""

    def setUp(self):
        self.user = User.objects.create_user(username="cmd_user", password="x")

    def _row(self, client_id, stored):
        client = OAuth2Client(user=self.user, client_id=client_id, client_secret=stored)
        client.set_client_metadata({"scope": "mcp"})
        client.save()
        return client

    def test_create_service_client_can_set_an_expiry(self):
        from io import StringIO

        from django.core.management import call_command

        before = int(time.time())
        call_command(
            "create_service_client", "--user", "cmd_user", "--name", "CI", "--expires-in-days", "30", stdout=StringIO()
        )
        client = OAuth2Client.objects.get(user=self.user)
        self.assertGreaterEqual(client.client_secret_expires_at, before + 30 * 86400)
        self.assertLessEqual(client.client_secret_expires_at, int(time.time()) + 30 * 86400)

    def test_rotate_replaces_the_secret_and_prints_it_once(self):
        from io import StringIO

        from django.core.management import call_command

        client = self._row("rot-1", hash_client_secret("old"))
        out = StringIO()
        call_command("rotate_service_client_secret", "--client-id", "rot-1", "--expires-in-days", "7", stdout=out)
        client.refresh_from_db()
        printed = next(
            line.split("client_secret:")[-1].strip() for line in out.getvalue().splitlines() if "client_secret:" in line
        )
        self.assertFalse(client.check_client_secret("old"))
        self.assertTrue(client.check_client_secret(printed))
        self.assertGreater(client.client_secret_expires_at, int(time.time()))

    def test_rotate_refuses_an_unknown_client(self):
        from io import StringIO

        from django.core.management import call_command
        from django.core.management.base import CommandError

        with self.assertRaises(CommandError):
            call_command("rotate_service_client_secret", "--client-id", "nope", stdout=StringIO())

    def test_hash_legacy_secrets_is_a_dry_run_by_default(self):
        from io import StringIO

        from django.core.management import call_command

        plain = self._row("plain-1", "legacy-plain")
        self._row("sha-1", _legacy_sha256("x"))
        out = StringIO()
        call_command("hash_legacy_client_secrets", stdout=out)
        plain.refresh_from_db()
        self.assertEqual(plain.client_secret, "legacy-plain")
        self.assertIn("1 plaintext", out.getvalue())
        self.assertIn("1 sha256", out.getvalue())
        self.assertNotIn("legacy-plain", out.getvalue())

    def test_hash_legacy_secrets_apply_hashes_only_plaintext_rows(self):
        from io import StringIO

        from django.core.management import call_command

        plain = self._row("plain-2", "legacy-plain-2")
        sha = self._row("sha-2", _legacy_sha256("y"))
        public = self._row("public-3", "")
        call_command("hash_legacy_client_secrets", "--apply", stdout=StringIO())
        for row in (plain, sha, public):
            row.refresh_from_db()
        self.assertTrue(_is_password_hash(plain.client_secret))
        self.assertTrue(plain.check_client_secret("legacy-plain-2"))
        self.assertEqual(sha.client_secret, _legacy_sha256("y"))
        self.assertEqual(public.client_secret, "")


class HashCommandIdempotenceTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="idem", password="x")

    @override_settings(PASSWORD_HASHERS=["django.contrib.auth.hashers.ScryptPasswordHasher"])
    def test_the_command_never_hashes_a_hash(self):
        from io import StringIO

        from django.core.management import call_command

        raw = "already-hashed"
        client = OAuth2Client(user=self.user, client_id="hashed-row", client_secret=hash_client_secret(raw))
        client.set_client_metadata({"scope": "mcp"})
        client.save()
        stored = client.client_secret
        out = StringIO()
        call_command("hash_legacy_client_secrets", "--apply", stdout=out)
        client.refresh_from_db()
        self.assertEqual(client.client_secret, stored)
        self.assertIn("0 plaintext", out.getvalue())
        self.assertTrue(client.check_client_secret(raw))
