"""Management command: hash_legacy_client_secrets

Hashes the client secrets still stored in plaintext (rows from before 0.1.x
hashed them). A dry run unless ``--apply``: it reports counts only, never a
secret. Unsalted ``sha256$`` rows can't be converted without the raw secret;
each is re-hashed the next time its client authenticates.

Usage::

    python manage.py hash_legacy_client_secrets           # report
    python manage.py hash_legacy_client_secrets --apply   # rewrite plaintext rows
"""

from django.core.management.base import BaseCommand

from django_mcp_oauth.models import _LEGACY_SHA256, OAuth2Client, hash_client_secret, is_hashed_secret


class Command(BaseCommand):
    help = "Hash OAuth2 client secrets still stored in plaintext (dry run unless --apply)"

    def add_arguments(self, parser):
        parser.add_argument("--apply", action="store_true", help="Rewrite the plaintext rows")

    def handle(self, *args, **options):
        plaintext = []
        sha256 = 0
        for client in OAuth2Client.objects.exclude(client_secret="").only("pk", "client_secret"):
            if client.client_secret.startswith(_LEGACY_SHA256):
                sha256 += 1
            elif not is_hashed_secret(client.client_secret):
                plaintext.append(client)

        if options["apply"]:
            for client in plaintext:
                client.client_secret = hash_client_secret(client.client_secret)
                client.save(update_fields=["client_secret"])
            action = "hashed"
        else:
            action = "would hash (dry run; pass --apply)"
        self.stdout.write(
            f"{len(plaintext)} plaintext row(s): {action}.\n"
            f"{sha256} sha256 row(s): re-hashed when each client next authenticates.\n"
        )
