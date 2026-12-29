from django.db.models import Q
from rest_framework import serializers
from .models import PolicyType, Policy, PolicyAssignment, PolicyLog
from user.models import User


class PolicyTypeSerializer(serializers.ModelSerializer):
    class Meta:
        model = PolicyType
        fields = "__all__"


class PolicySerializer(serializers.ModelSerializer):
    policy_type_name = serializers.CharField(source="policy_type.name", read_only=True)
    policy_type_parameters = serializers.JSONField(source="policy_type.parameters", read_only=True)

    def validate(self, attrs):
        from policy.delivery import validate_policy, validate_recipient

        policy = Policy(
            policy_type=attrs.get("policy_type") or self.instance.policy_type,
            parameters=attrs.get("parameters", self.instance.parameters if self.instance else {}),
        )
        validate_policy(policy)
        if self.instance and policy.policy_type_id != self.instance.policy_type_id:
            users = (
                User.objects.filter(
                    Q(policies=self.instance) | Q(policy_assignments__policy=self.instance)
                )
                .values_list("username", flat=True)
                .distinct()
            )
            for username in users:
                validate_recipient(policy, username)
        return attrs

    class Meta:
        model = Policy
        fields = "__all__"


class PolicyAssignmentSerializer(serializers.ModelSerializer):
    policy_id = serializers.PrimaryKeyRelatedField(
        source="policy", queryset=Policy.objects.all(), write_only=True
    )
    assigned_to_id = serializers.PrimaryKeyRelatedField(
        source="assigned_to", queryset=User.objects.all(), write_only=True
    )
    policy = PolicySerializer(read_only=True)
    assigned_to_username = serializers.CharField(source="assigned_to.username", read_only=True)

    def create(self, validated_data):
        target = validated_data["assigned_to"]
        User.objects.select_for_update().get(pk=target.pk)
        assignment = PolicyAssignment.objects.filter(**validated_data).order_by("pk").first()
        return assignment or PolicyAssignment.objects.create(**validated_data)

    def update(self, instance, validated_data):
        user = validated_data.get("assigned_to", instance.assigned_to)
        policy = validated_data.get("policy", instance.policy)
        User.objects.select_for_update().get(pk=user.pk)
        if (
            PolicyAssignment.objects.filter(assigned_to=user, policy=policy)
            .exclude(pk=instance.pk)
            .exists()
        ):
            raise serializers.ValidationError({"detail": "Bu politika kullanıcıya zaten atanmış."})
        return super().update(instance, validated_data)

    def validate(self, attrs):
        from policy.delivery import validate_policy, validate_recipient

        policy = attrs.get("policy") or self.instance.policy
        user = attrs.get("assigned_to") or self.instance.assigned_to
        validate_policy(policy)
        validate_recipient(policy, user.username)
        return attrs

    class Meta:
        model = PolicyAssignment
        fields = [
            "id",
            "policy_id",
            "assigned_to_id",
            "policy",
            "assigned_to_username",
            "created_at",
        ]


class PolicyLogSerializer(serializers.ModelSerializer):
    class Meta:
        model = PolicyLog
        fields = "__all__"
