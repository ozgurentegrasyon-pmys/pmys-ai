from pathlib import Path

import rest_framework
from django.contrib import admin
from django.urls import path, include, re_path
from django.views.static import serve
from client.integration import health, heartbeat, task_result

admin.site.site_header = "PMYS · Yapay zekâ"
admin.site.site_title = "Yapay zekâ yönetimi"
admin.site.index_title = "Kullanıcı ve grup yönetimi"
admin.site.site_url = "/modules/ai/"

urlpatterns = [
    re_path(
        r"^static/admin/(?P<path>.+)$",
        serve,
        {"document_root": Path(admin.__file__).parent / "static/admin"},
    ),
    re_path(
        r"^static/rest_framework/(?P<path>.+)$",
        serve,
        {"document_root": Path(rest_framework.__file__).parent / "static/rest_framework"},
    ),
    path("health/", health),
    path("internal/agent/heartbeat", heartbeat),
    path("internal/agent/result", task_result),
    path("admin/", admin.site.urls),
    path("policy/", include("policy.urls")),
    path("user/", include("user.urls")),
    path("client/", include("client.urls")),
]
