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
    response = exception_handler(exc, context)
    if response is not None and isinstance(response.data, dict):
        detail = response.data.get("detail")
        if isinstance(detail, list) and len(detail) == 1 and isinstance(detail[0], str):
            response.data["detail"] = str(detail[0])
    return response
