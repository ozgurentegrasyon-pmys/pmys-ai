from django.urls import path, include
from rest_framework.routers import DefaultRouter
from .views import UserViewSet, GroupViewSet, OrganizationViewSet

app_name = "user"
router = DefaultRouter()
router.register("users", UserViewSet)
router.register("groups", GroupViewSet)
router.register("organizations", OrganizationViewSet)
urlpatterns = [path("", include(router.urls))]
