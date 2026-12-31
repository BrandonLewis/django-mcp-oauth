"""The token endpoint's attempt limit, and its log of failed attempts.

Every POST /oauth/token is counted against two buckets in the default cache:
the client_id it names, and the client's address. Either full answers 429 with
``Retry-After`` before the secret is hashed or checked. The test suite runs
with both limits off (tests/settings.py); these cases turn them on.
"""

import logging
import secrets
from base64 import b64encode

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase, override_settings

from django_mcp_oauth.models import OAuth2Client, hash_client_secret
from tests.test_oauth_keys import TEST_KEY

User = get_user_model()

SETTINGS = {
    "MCP_OAUTH_PRIVATE_KEY": TEST_KEY,
    "MCP_OAUTH_KEY_ID": "test-kid",
    "MCP_OAUTH_ISSUER": "http://testserver",
    "MCP_RESOURCE_URL": "http://testserver/mcp",
    "MCP_OAUTH_SCOPE": "mcp",
    "MCP_OAUTH_TOKEN_RATE_WINDOW": 60,
}


def _basic(client_id, secret):
    return "Basic " + b64encode(f"{client_id}:{secret}".encode()).decode()


@override_settings(**SETTINGS)
class TokenThrottleTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user = User.objects.create_user(username="ci", password="pw")
        self.raw = secrets.token_urlsafe(32)
        self.client_obj = OAuth2Client.objects.create(
            client_id="svc-ci", client_secret=hash_client_secret(self.raw), user=self.user
        )
        self.client_obj.set_client_metadata(
            {
                "grant_types": ["client_credentials"],
                "token_endpoint_auth_method": "client_secret_basic",
                "scope": "mcp",
            }
        )
        self.client_obj.save()

    def _post(self, client_id="svc-ci", secret=None, ip="203.0.113.5", **extra):
        return self.client.post(
            "/oauth/token",
            {"grant_type": "client_credentials", "scope": "mcp"},
            HTTP_AUTHORIZATION=_basic(client_id, secret or self.raw),
            REMOTE_ADDR=ip,
            **extra,
        )

    @override_settings(MCP_OAUTH_TOKEN_RATE_LIMIT=3, MCP_OAUTH_TOKEN_IP_RATE_LIMIT=0)
    def test_a_client_id_past_its_limit_gets_429(self):
        for _ in range(3):
            self.assertEqual(self._post(secret="wrong").status_code, 401)
        response = self._post()
        self.assertEqual(response.status_code, 429)
        # The time left in the window, not the whole window.
        self.assertTrue(1 <= int(response["Retry-After"]) <= 60, response["Retry-After"])
        self.assertNotIn("access_token", response.json())

    @override_settings(MCP_OAUTH_TOKEN_RATE_LIMIT=3, MCP_OAUTH_TOKEN_IP_RATE_LIMIT=0)
    def test_changing_address_does_not_reset_a_client_ids_count(self):
        # A forged client address can't buy more guesses at one client.
        for n in range(3):
            self._post(secret="wrong", ip=f"198.51.100.{n}")
        self.assertEqual(self._post(ip="198.51.100.99").status_code, 429)

    @override_settings(MCP_OAUTH_TOKEN_RATE_LIMIT=0, MCP_OAUTH_TOKEN_IP_RATE_LIMIT=3)
    def test_an_address_past_its_limit_gets_429_whatever_client_it_names(self):
        for n in range(3):
            self._post(client_id=f"guess-{n}", secret="x")
        self.assertEqual(self._post().status_code, 429)
        # Another address is unaffected.
        self.assertEqual(self._post(ip="203.0.113.6").status_code, 200)

    @override_settings(MCP_OAUTH_TOKEN_RATE_LIMIT=3, MCP_OAUTH_TOKEN_IP_RATE_LIMIT=3)
    def test_requests_under_the_limits_are_answered_as_before(self):
        response = self._post()
        self.assertEqual(response.status_code, 200)
        self.assertIn("access_token", response.json())

    @override_settings(MCP_OAUTH_TOKEN_RATE_LIMIT=0, MCP_OAUTH_TOKEN_IP_RATE_LIMIT=0)
    def test_zero_turns_both_limits_off(self):
        for _ in range(5):
            self._post(secret="wrong")
        self.assertEqual(self._post().status_code, 200)

    @override_settings(
        MCP_OAUTH_TOKEN_RATE_LIMIT=0,
        MCP_OAUTH_TOKEN_IP_RATE_LIMIT=2,
        MCP_OAUTH_CLIENT_IP_HEADER="HTTP_X_REAL_IP",
    )
    def test_the_address_comes_from_the_configured_header(self):
        for _ in range(2):
            self._post(secret="wrong", HTTP_X_REAL_IP="192.0.2.7")
        # Same edge address, another client address: its own bucket.
        self.assertEqual(self._post(HTTP_X_REAL_IP="192.0.2.8").status_code, 200)
        self.assertEqual(self._post(HTTP_X_REAL_IP="192.0.2.7").status_code, 429)

    @override_settings(
        MCP_OAUTH_TOKEN_RATE_LIMIT=0,
        MCP_OAUTH_TOKEN_IP_RATE_LIMIT=2,
        MCP_OAUTH_CLIENT_IP_HEADER="HTTP_X_REAL_IP",
    )
    def test_an_unparseable_header_falls_back_to_the_peer_address(self):
        for _ in range(2):
            self._post(secret="wrong", HTTP_X_REAL_IP="not-an-ip")
        self.assertEqual(self._post(HTTP_X_REAL_IP="also-junk").status_code, 429)

    @override_settings(MCP_OAUTH_TOKEN_RATE_LIMIT=0, MCP_OAUTH_TOKEN_IP_RATE_LIMIT=0)
    def test_a_failed_attempt_is_logged_with_its_client_and_address(self):
        with self.assertLogs("django_mcp_oauth.views", level=logging.WARNING) as logs:
            self._post(secret="wrong")
        # client_id is the caller's text: logged repr'd.
        self.assertIn("client_id='svc-ci'", logs.output[0])
        self.assertIn("ip=203.0.113.5", logs.output[0])
        self.assertIn("invalid_client", logs.output[0])

    @override_settings(MCP_OAUTH_TOKEN_RATE_LIMIT=1, MCP_OAUTH_TOKEN_IP_RATE_LIMIT=0)
    def test_a_refused_attempt_is_logged(self):
        self._post(secret="wrong")
        with self.assertLogs("django_mcp_oauth.views", level=logging.WARNING) as logs:
            self._post()
        self.assertIn("rate limited", logs.output[0])

    @override_settings(MCP_OAUTH_TOKEN_RATE_LIMIT=3, MCP_OAUTH_TOKEN_IP_RATE_LIMIT=0)
    def test_successes_do_not_count_against_the_client(self):
        # client_ids aren't secret: counting good requests would let anyone
        # who knows one keep it at 429. Only failed attempts count.
        for _ in range(5):
            self.assertEqual(self._post().status_code, 200)

    @override_settings(MCP_OAUTH_TOKEN_RATE_LIMIT=3, MCP_OAUTH_TOKEN_IP_RATE_LIMIT=0)
    def test_a_lenient_basic_header_still_counts_against_its_client(self):
        # Authlib drops characters outside the base64 alphabet, so
        # "svc-ci:wrong" with a junk "*" still reaches the secret check; it
        # must reach the client's bucket too.
        encoded = b64encode(b"svc-ci:wrong").decode()
        junk = "Basic " + encoded[:4] + "*" + encoded[4:]
        for _ in range(3):
            self.assertNotEqual(
                self.client.post(
                    "/oauth/token",
                    {"grant_type": "client_credentials"},
                    HTTP_AUTHORIZATION=junk,
                    REMOTE_ADDR="203.0.113.5",
                ).status_code,
                200,
            )
        self.assertEqual(self._post().status_code, 429)
