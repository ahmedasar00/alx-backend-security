from celery.schedules import crontab

app.conf.beat_schedule = {
    "detect-suspicious-ips-hourly": {
        "task": "ip_tracking.tasks.detect_anomalies",
        "schedule": crontab(minute=0, hour="*"),
    },
}
