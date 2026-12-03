from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .views import (
    PolicyTypeViewSet,
    PolicyViewSet,
    PolicyAssignmentViewSet,
    PolicyLogViewSet,
)

app_name = "policy"
router = DefaultRouter()
router.register("policy_types", PolicyTypeViewSet)
router.register("policies", PolicyViewSet)
router.register("policy_assignments", PolicyAssignmentViewSet)
router.register("policy_logs", PolicyLogViewSet)
urlpatterns = [path("", include(router.urls))]
