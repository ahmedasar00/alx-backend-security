import logging
import threading
import requests
import ipaddress  # 💠
from django.utils.deprecation import MiddlewareMixin
from django.conf import settings
from .models import RequestLog, BlockedIP
from django.http import HttpResponseForbidden
from django.core.cache import cache  # 💠

logger = logging.getLogger(__name__)


class IPTrackingMiddleware(MiddlewareMixin):
    """
    Middleware to log client IP, request path, and timestamp.
    Also optionally fetches location info (country, city).
    """

    GEOIP_ENABLED = getattr(settings, "GEOIP_ENABLED", True)
    GEOIP_API_URL = getattr(settings, "GEOIP_API_URL", "https://ipinfo.io/{ip}/json")
    GEOIP_TIMEOUT = getattr(settings, "GEOIP_TIMEOUT", 2.5)
    GEOIP_CACHE_TTL = getattr(settings, "GEOIP_CACHE_TTL", 86400)  # 💠

    def get_client_ip(self, request):
        """
        Safely extract client IP from HTTP headers.
        """
        x_forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR")
        if x_forwarded_for:
            ip = x_forwarded_for.split(",")[0].strip()
        else:
            ip = request.META.get("REMOTE_ADDR")
        return ip

    def get_location(self, ip):
        """
        Get city and country using a public GeoIP service.
        Cached for performance.
        """
        if not self.GEOIP_ENABLED:
            return None, None

        # 💠 check cache first
        cached = cache.get(f"geo:{ip}")
        if cached:
            return cached

        try:
            response = requests.get(
                self.GEOIP_API_URL.format(ip=ip), timeout=self.GEOIP_TIMEOUT
            )
            data = response.json()
            city, country = data.get("city"), data.get("country")
            cache.set(f"geo:{ip}", (city, country), self.GEOIP_CACHE_TTL)  # 💠
            return city, country
        except Exception as e:
            logger.warning(f"GeoIP lookup failed for {ip}: {e}")
            return None, None

    def save_request_log(self, ip, path, city, country):
        """
        Save log entry to the database.
        Runs in a separate thread to avoid blocking the request.
        """
        try:
            RequestLog.objects.create(
                ip_address=ip, path=path, city=city, country=country
            )
        except Exception as e:
            logger.error(f"Failed to save request log for {ip}: {e}")

    # 💠 safer wrapper for save_request_log
    def safe_save_request_log(self, ip, path, city, country):
        """
        Wrapper to ensure save_request_log never crashes the request thread.
        """
        try:
            self.save_request_log(ip, path, city, country)
        except Exception as e:
            logger.error(f"Unhandled error while saving log for {ip}: {e}")

    def process_request(self, request):
        """
        Main entry point of middleware.
        """
        ip = self.get_client_ip(request)
        if not ip:
            return  # skip if no IP found

        # 💠 validate IP format
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            logger.warning(f"Invalid IP format detected: {ip}")
            return

        # Check if the IP is blacklisted (exists in BlockedIP table)
        if BlockedIP.objects.filter(ip_address=ip).exists():
            logger.warning(f"Blocked request from blacklisted IP: {ip}")
            return HttpResponseForbidden("Access denied.")  # 💠 simplified message

        path = request.path
        city, country = self.get_location(ip)

        # Save asynchronously
        threading.Thread(
            target=self.safe_save_request_log,
            args=(ip, path, city, country),
            daemon=True,
        ).start()
