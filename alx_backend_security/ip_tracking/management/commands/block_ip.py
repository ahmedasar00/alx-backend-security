from django.core.management.base import BaseCommand, CommandError
from ip_tracking.models import BlockedIP


class Command(BaseCommand):
    """
    Django management command to block a specific IP address.

    Usage:
        python manage.py block_ip <ip_address> [--reason "text"]

    Example:
        python manage.py block_ip 192.168.1.10 --reason "Suspicious activity"

    This command:
    - Adds the given IP to the BlockedIP model.
    - Prevents the same IP from being blocked twice.
    - Accepts an optional reason for tracking why the IP was blocked.
    """

    help = "Blocks an IP address by adding it to the BlockedIP table."

    def add_arguments(self, parser):
        """
        Define command arguments:
        - ip_address: The IP address to block (required)
        - --reason: Optional reason for blocking (default provided)
        """
        parser.add_argument('ip_address', type=str, help='The IP address to block.')
        parser.add_argument(
            '--reason',
            type=str,
            help='Optional reason for blocking this IP.',
            default='Manual block via management command.'
        )

    def handle(self, *args, **options):
        """
        Main logic:
        1. Check if the IP is already blocked.
        2. If not, add it to the BlockedIP table.
        3. Print a success or error message in the console.
        """
        ip = options['ip_address']
        reason = options['reason']

        # Check if IP already exists in blacklist
        if BlockedIP.objects.filter(ip_address=ip).exists():
            self.stdout.write(self.style.WARNING(f"⚠️ IP {ip} is already blocked."))
            return

        # Try to create the new blocked record
        try:
            BlockedIP.objects.create(ip_address=ip, reason=reason)
            self.stdout.write(self.style.SUCCESS(f"✅ Successfully blocked IP: {ip}"))
        except Exception as e:
            raise CommandError(f"❌ Failed to block IP {ip}: {e}")
