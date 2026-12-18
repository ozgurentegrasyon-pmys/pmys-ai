from rest_framework import viewsets
from django.db import transaction
from django.db.models import Q
from .models import PolicyType, Policy, PolicyAssignment, PolicyLog
from .serializers import (
    PolicyTypeSerializer,
    PolicySerializer,
    PolicyAssignmentSerializer,
    PolicyLogSerializer,
)


class PolicyTypeViewSet(viewsets.ModelViewSet):
    queryset = PolicyType.objects.all().order_by("name")
    serializer_class = PolicyTypeSerializer


class PolicyViewSet(viewsets.ModelViewSet):
    queryset = Policy.objects.select_related("policy_type").order_by("name")
    serializer_class = PolicySerializer

    @transaction.atomic
    def perform_update(self, serializer):
        from policy.delivery import queue_user_policies
        from user.models import User

        policy = serializer.save()
        for user in User.objects.filter(
            Q(policies=policy) | Q(policy_assignments__policy=policy)
        ).distinct():
            queue_user_policies(user, retry_failed=True)


class PolicyAssignmentViewSet(viewsets.ModelViewSet):
    queryset = PolicyAssignment.objects.select_related(
        "policy__policy_type", "assigned_to"
    ).order_by("-created_at", "-pk")
    serializer_class = PolicyAssignmentSerializer

    @transaction.atomic
    def perform_create(self, serializer):
        from policy.delivery import queue_user_policies

        assignment = serializer.save()
        assignment.assigned_to.policies.add(assignment.policy)
        queue_user_policies(assignment.assigned_to, retry_failed=True)

    @transaction.atomic
    def perform_update(self, serializer):
        from policy.delivery import queue_user_policies

        old_user = serializer.instance.assigned_to
        old_policy = serializer.instance.policy
        assignment = serializer.save()
        if not PolicyAssignment.objects.filter(assigned_to=old_user, policy=old_policy).exists():
            old_user.policies.remove(old_policy)
        assignment.assigned_to.policies.add(assignment.policy)
        queue_user_policies(old_user)
        queue_user_policies(assignment.assigned_to, retry_failed=True)

    @transaction.atomic
    def perform_destroy(self, instance):
        from policy.delivery import queue_user_policies

        user, policy = instance.assigned_to, instance.policy
        instance.delete()
        if not PolicyAssignment.objects.filter(assigned_to=user, policy=policy).exists():
            user.policies.remove(policy)
        queue_user_policies(user)


class PolicyLogViewSet(viewsets.ModelViewSet):
    queryset = PolicyLog.objects.order_by("-timestamp", "-pk")
    serializer_class = PolicyLogSerializer
