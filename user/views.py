from rest_framework import viewsets
from django.db import transaction
from .models import User, Group, Organization
from .serializers import UserSerializer, GroupSerializer, OrganizationSerializer


class UserViewSet(viewsets.ModelViewSet):
    queryset = User.objects.prefetch_related("groups__organization", "policies").order_by(
        "username"
    )
    serializer_class = UserSerializer

    @transaction.atomic
    def perform_update(self, serializer):
        from policy.delivery import synchronize_user_assignments

        user = serializer.save()
        synchronize_user_assignments(user)

    @transaction.atomic
    def perform_create(self, serializer):
        from policy.delivery import synchronize_user_assignments

        user = serializer.save()
        synchronize_user_assignments(user)


class GroupViewSet(viewsets.ModelViewSet):
    queryset = (
        Group.objects.select_related("organization").prefetch_related("users").order_by("name")
    )
    serializer_class = GroupSerializer


class OrganizationViewSet(viewsets.ModelViewSet):
    queryset = Organization.objects.prefetch_related("groups").order_by("name")
    serializer_class = OrganizationSerializer
