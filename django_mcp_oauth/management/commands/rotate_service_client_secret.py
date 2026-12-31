"""Management command: rotate_service_client_secret

Replaces a client's secret with a new one, printed ONCE, and optionally sets
when it expires. The old secret stops working at once.

Usage::

    python manage.py rotate_service_client_secret --client-id <id> [--expires-in-days 90]
"""

import secrets
import time

from django.core.management.base import BaseCommand, CommandError

from django_mcp_oauth.models import OAuth2Client, hash_client_secret


class Command(BaseCommand):
    help = "Replace an OAuth2 client's secret (printed once)"

    def add_arguments(self, parser):
        parser.add_argument("--client-id", type=str, required=True, help="The client to rotate")
        parser.add_argument(
            "--expires-in-days",
            type=int,
            default=0,
            help="Days until the new secret stops working (default: never)",
        )

    def handle(self, *args, **options):
        try:
            client = OAuth2Client.objects.get(client_id=options["client_id"])
        except OAuth2Client.DoesNotExist:
            raise CommandError(f"Client '{options['client_id']}' does not exist.")
        if not client.client_secret:
            raise CommandError("A public client has no secret to rotate.")

        raw_secret = secrets.token_urlsafe(48)
        days = options["expires_in_days"]
        client.client_secret = hash_client_secret(raw_secret)
        client.client_secret_expires_at = int(time.time()) + days * 86400 if days > 0 else 0
        client.save(update_fields=["client_secret", "client_secret_expires_at"])

        expires = f"in {days} days" if days > 0 else "never"
        self.stdout.write(
            self.style.SUCCESS(
                f"\nSecret rotated.\n\n"
                f"  client_id:     {client.client_id}\n"
                f"  client_secret: {raw_secret}\n"
                f"  Expires:       {expires}\n\n"
                f"  IMPORTANT: Save the client_secret now — it cannot be\n"
                f"  retrieved later. The old secret no longer works.\n"
            )
        )
