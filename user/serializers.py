from rest_framework import serializers
from .models import User, Group, Organization


class GroupSerializer(serializers.ModelSerializer):
    user_count = serializers.SerializerMethodField()
    organization_name = serializers.CharField(source="organization.name", read_only=True)

    class Meta:
        model = Group
        fields = "__all__"

    def get_user_count(self, obj):
        return obj.users.count()


class UserSerializer(serializers.ModelSerializer):
    groups = GroupSerializer(many=True, read_only=True)
    group_ids = serializers.PrimaryKeyRelatedField(
        many=True, queryset=Group.objects.all(), source="groups", write_only=True
    )

    def validate(self, attrs):
        from policy.delivery import validate_policy, validate_recipient

        username = attrs.get("username", self.instance.username if self.instance else "")
        if self.instance and username != self.instance.username:
            previous = User.session_email(self.instance.username)
            if self.instance.email == previous and attrs.get("email", previous) == previous:
                email = User.session_email(username)
                if User.objects.filter(email=email).exclude(pk=self.instance.pk).exists():
                    raise serializers.ValidationError(
                        {"username": "Bu oturum adı başka bir hesaba bağlı."}
                    )
                attrs["email"] = email
        policies = attrs.get("policies")
        if policies is None and self.instance and username != self.instance.username:
            from django.db.models import Q
            from policy.models import Policy

            policies = (
                Policy.objects.filter(
                    Q(users=self.instance) | Q(assignments__assigned_to=self.instance)
                )
                .select_related("policy_type")
                .distinct()
            )
        for policy in policies or ():
            validate_policy(policy)
            validate_recipient(policy, username)
        return attrs

    class Meta:
        model = User
        fields = "__all__"


class OrganizationSerializer(serializers.ModelSerializer):
    group_count = serializers.SerializerMethodField()

    class Meta:
        model = Organization
        fields = "__all__"

    def get_group_count(self, obj):
        return obj.groups.count()


class SessionRulesSerializer(serializers.Serializer):
    user_ids = serializers.ListField(
        child=serializers.IntegerField(min_value=1, max_value=2**63 - 1),
        allow_empty=False,
        max_length=1000,
    )
    policy_ids = serializers.ListField(
        child=serializers.IntegerField(min_value=1, max_value=2**63 - 1),
        max_length=1000,
    )
    preserve_policy_ids = serializers.ListField(
        child=serializers.IntegerField(min_value=1, max_value=2**63 - 1),
        required=False,
        max_length=1000,
    )
