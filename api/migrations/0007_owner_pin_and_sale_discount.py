from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("api", "0006_assign_legacy_records_to_first_user"),
    ]

    operations = [
        migrations.AddField(
            model_name="businessprofile",
            name="owner_pin_hash",
            field=models.CharField(blank=True, default="", max_length=128),
        ),
        migrations.AddField(
            model_name="businessprofile",
            name="pin_failed_attempts",
            field=models.PositiveSmallIntegerField(default=0),
        ),
        migrations.AddField(
            model_name="businessprofile",
            name="pin_locked_until",
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="sale",
            name="discount",
            field=models.DecimalField(decimal_places=2, default=0, max_digits=12),
        ),
    ]
