import logging
from rest_framework.response import Response
from rest_framework.views import exception_handler
from client.ai_service import AIServiceUnavailable

logger = logging.getLogger(__name__)


def api_exception_handler(exc, context):
    if isinstance(exc, AIServiceUnavailable):
        view = context.get("view")
        logger.warning(
            "AI servisi kullanilamiyor",
            extra={"view": view.__class__.__name__ if view else None},
        )
        return Response({"error": str(exc)}, status=503)
    return exception_handler(exc, context)
