from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("api", "0062_widen_reward_routing_amounts"),
    ]

    operations = [
        migrations.AddField(
            model_name="order",
            name="xmr_frost_state",
            field=models.JSONField(blank=True, default=dict),
        ),
    ]
