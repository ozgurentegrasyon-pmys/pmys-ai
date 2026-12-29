from django.urls import get_script_prefix, set_script_prefix
from django.utils.translation import override


class BrowserPresentation:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        prefix = request.headers.get("X-Forwarded-Prefix")
        if prefix not in {"/apps/ai", "/api/modules/ai"} or "text/html" not in request.headers.get(
            "Accept", ""
        ):
            return self.get_response(request)
        previous = get_script_prefix()
        set_script_prefix(prefix + "/")
        request.path = prefix + request.path_info
        if host := request.headers.get("X-Forwarded-Host"):
            request.META["HTTP_HOST"] = host
        try:
            with override("tr"):
                return self.get_response(request)
        finally:
            set_script_prefix(previous)

    def process_template_response(self, request, response):
        match = request.resolver_match
        context = response.context_data
        if not match or match.namespace != "admin" or not isinstance(context, dict):
            return response

        title = {
            "password_change": "Parola değiştirme",
            "password_change_done": "Parolanız değiştirildi",
            "auth_user_changelist": "Kullanıcı listesi",
            "auth_group_changelist": "Grup listesi",
        }.get(match.url_name)
        if match.url_name == "app_list" and match.kwargs.get("app_label") == "auth":
            title = "Kullanıcı ve grup yetkileri"
        elif match.url_name == "index" and not context.get("app_list"):
            title = "Erişebildiğiniz yönetim bölümü yok"
        if title:
            context["title"] = title
        return response
