from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .services.model_warmup import model_status
from .views import (
    ClientViewSet,
    ClientLogViewSet,
    AnalyzeLogs,
    AnalyzeSecurity,
    admin_chatbot_view,
    ai_optimize_policy,
    ai_prioritize_patches,
    ai_generate_report,
    ai_generate_self_report,
    ai_query_clients,
    get_security_audits,
    get_zombie_reports,
    simulate_package_impact,
    package_simulation_status,
    ai_maintenance_planner,
    analyze_app_usage,
    analyze_behavior_view,
)

app_name = "client"
router = DefaultRouter()
router.register("clients", ClientViewSet)
router.register("client_logs", ClientLogViewSet, basename="clientlog")
urlpatterns = [
    path("ai/model_status/", model_status, name="model_status"),
    path(
        "clients/<str:uuid>/zombie_reports/",
        get_zombie_reports,
        name="client_zombie_reports",
    ),
    path("", include(router.urls)),
    path("ai/analyze_logs/", AnalyzeLogs, name="ai_analyze_logs"),
    path("ai/analyze_security/", AnalyzeSecurity, name="ai_analyze_security"),
    path("ai/chat/", admin_chatbot_view, name="ai_chat"),
    path("ai/optimize_policy/", ai_optimize_policy, name="ai_optimize_policy"),
    path("ai/prioritize_patches/", ai_prioritize_patches, name="ai_prioritize_patches"),
    path("ai/generate_report/", ai_generate_report, name="ai_generate_report"),
    path(
        "ai/generate_self_report/",
        ai_generate_self_report,
        name="ai_generate_self_report",
    ),
    path("ai/analyze_app_usage/", analyze_app_usage, name="ai_analyze_app_usage"),
    path("ai/query_clients/", ai_query_clients, name="ai_query_clients"),
    path("ai/simulate_package/", simulate_package_impact, name="ai_simulate_package"),
    path(
        "ai/simulate_package/<uuid:job_id>/",
        package_simulation_status,
        name="ai_simulate_package_status",
    ),
    path(
        "ai/maintenance_planner/", ai_maintenance_planner, name="ai_maintenance_planner"
    ),
    path("ai/audits/", get_security_audits, name="get_security_audits"),
    path("ai/analyze_behavior/", analyze_behavior_view, name="ai_analyze_behavior"),
]
