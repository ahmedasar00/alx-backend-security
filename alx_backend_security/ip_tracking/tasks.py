# ip_tracking/tasks.py
from celery import shared_task
from django.utils import timezone
from datetime import timedelta
from django.db import models
from .models import RequestLog, SuspiciousIP


SENSITIVE_PATHS = ["/admin", "/login", "/accounts/login", "/dashboard"]


@shared_task
def detect_anomalies():
    """
    Celery task runs every hour to detect suspicious IP activity.
    It flags IPs that make too many requests or access restricted pages.
    """
    now = timezone.now()
    one_hour_ago = now - timedelta(hours=1)

    # 1. Count requests from each IP in the last hour
    recent_logs = (
        RequestLog.objects.filter(timestamp__gte=one_hour_ago)
        .values("ip_address")
        .annotate(count=models.Count("id"))
    )

    for log in recent_logs:
        ip = log["ip_address"]
        count = log["count"]

        # 2. Mark IPs with more than 100 requests per hour
        if count > 100:
            SuspiciousIP.objects.get_or_create(
                ip_address=ip,
                defaults={"reason": f"Exceeded {count} requests/hour"},
            )

    # 3. Find IPs that accessed sensitive paths
    sensitive_logs = (
        RequestLog.objects.filter(timestamp__gte=one_hour_ago, path__in=SENSITIVE_PATHS)
        .values_list("ip_address", flat=True)
        .distinct()
    )

    # 4. Mark those IPs as suspicious
    for ip in sensitive_logs:
        SuspiciousIP.objects.get_or_create(
            ip_address=ip,
            defaults={"reason": "Accessed restricted or sensitive path"},
        )
