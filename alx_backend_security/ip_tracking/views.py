from django.http import JsonResponse
from ratelimit.decorators import ratelimit


# Apply different limits for anonymous vs authenticated users
@ratelimit(key="ip", rate="5/m", block=True)  # For anonymous
@ratelimit(key="user_or_ip", rate="10/m", block=True)  # For authenticated users
def login_view(request):
    """
    A simple login view protected by rate limiting.
    - 5 requests/minute for anonymous users
    - 10 requests/minute for authenticated users
    """
    return JsonResponse({"message": "Login request accepted."})
