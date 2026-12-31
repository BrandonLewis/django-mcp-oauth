"""When a refresh token was rotated, apart from when it was revoked, so the
rotation grace covers rotations only. Additive: existing rows read 0 (never
rotated), so a token revoked before this migration gets no grace, and one
rotated before it gets none either -- at most a 60 s race, once."""

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("mcp_oauth", "0001_initial"),
    ]

    operations = [
        migrations.AddField(
            model_name="oauth2token",
            name="refresh_token_rotated_at",
            field=models.IntegerField(default=0),
        ),
    ]
