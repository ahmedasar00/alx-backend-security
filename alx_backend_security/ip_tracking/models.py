# Get the tools we need from Django to build a database model.
from django.db import models


class RequestLog(models.Model):
    """
    Model to save info about each incoming HTTP request.
    Stores the user's IP, the requested path, time, and location (if found).
    """

    # IP address of the client (example: 192.168.1.1)
    ip_address = models.GenericIPAddressField(null=False, verbose_name="Client IP")

    # The URL path visited by the user (example: /login, /home)
    path = models.CharField(max_length=255, verbose_name="Requested Path")

    # When the request was made (auto-set on creation)
    timestamp = models.DateTimeField(auto_now_add=True, verbose_name="Timestamp")

    # Optional location details (auto-filled later)
    country = models.CharField(max_length=100, blank=True, null=True)
    city = models.CharField(max_length=100, blank=True, null=True)

    class Meta:
        verbose_name = "Request Log"
        verbose_name_plural = "Request Logs"
        ordering = ["-timestamp"]  # Show newest logs first
        indexes = [
            models.Index(fields=["ip_address"]),
            models.Index(fields=["timestamp"]),
            models.Index(fields=["country"]),
        ]

    def __str__(self):
        """
        Return a readable string for admin or debugging.
        Example: '192.168.1.1 - /home at 2025-11-04 22:30:00 in Cairo, Egypt'
        """
        location = (
            f"{self.city}, {self.country}"
            if self.city or self.country
            else "Unknown location"
        )
        return f"{self.ip_address} - {self.path} at {self.timestamp:%Y-%m-%d %H:%M:%S} in {location}"


class BlockedIP(models.Model):
    """
    Model that stores IP addresses which are blocked (blacklisted)
    and not allowed to access the application.

    Fields:
        ip_address (GenericIPAddressField):
            The blocked IP address. Must be unique.
        reason (CharField):
            Optional note explaining why the IP was blocked.
        created_at (DateTimeField):
            Timestamp showing when the IP was added to the blacklist.

    Meta:
        - verbose_name: Human-readable name for the model.
        - ordering: Sorts entries by the latest blocked IP first.

    Example:
        192.168.1.15 (Blocked at 2025-11-04 14:32:10)
    """

    ip_address = models.GenericIPAddressField(unique=True, verbose_name="Blocked IP")
    reason = models.CharField(
        max_length=255, blank=True, null=True, help_text="Optional reason for blocking."
    )
    created_at = models.DateTimeField(auto_now_add=True, verbose_name="Blocked at")

    class Meta:
        verbose_name = "Blocked IP"
        verbose_name_plural = "Blocked IPs"
        ordering = ["-created_at"]

    def __str__(self):
        """Return a readable string showing the IP and when it was blocked."""
        return f"{self.ip_address} (Blocked at {self.created_at})"


class SuspiciousIP(models.Model):
    """
    Stores IPs flagged as suspicious due to abnormal activity.
    """

    ip_address = models.GenericIPAddressField(unique=True)
    reason = models.TextField()
    detected_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = "Suspicious IP"
        verbose_name_plural = "Suspicious IPs"
        ordering = ["-detected_at"]

    def __str__(self):
        return f"{self.ip_address} - {self.reason[:50]}..."
