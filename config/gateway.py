import hmac
import os

from django.contrib.auth import get_user_model
from django.http import JsonResponse


class GatewayMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.path == "/health/":
            return self.get_response(request)
        expected = os.environ.get("PMYS_INTERNAL_TOKEN", "")
        supplied = request.headers.get("X-PMYS-Internal", "")
        if not expected or not hmac.compare_digest(expected, supplied):
            return JsonResponse({"error": "Authenticated gateway required"}, status=403)
        if not request.path.startswith("/internal/") and not request.headers.get("X-PMYS-User"):
            return JsonResponse({"error": "User identity required"}, status=403)
        request._dont_enforce_csrf_checks = True
        request.pmys_user = request.headers.get("X-PMYS-User", "")
        user = get_user_model().objects.filter(username="pmys-gateway", is_active=True).first()
        if not user:
            return JsonResponse({"error": "Module initialization incomplete"}, status=503)
        request.user = user
        return self.get_response(request)
