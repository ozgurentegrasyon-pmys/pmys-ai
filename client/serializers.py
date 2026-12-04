from rest_framework import serializers
from .models import (
    Client,
    ClientLog,
    ClientZombieReport,
    PackageSimulationReport,
)


class ClientSerializer(serializers.ModelSerializer):
    class Meta:
        model = Client
        fields = "__all__"
        read_only_fields = [
            "uuid",
            "pmys_device_id",
            "hostname",
            "ip_address",
            "mac_address",
            "users_logged_in",
            "created_at",
            "last_seen",
            "status",
            "is_active",
            "system_info",
        ]

    def validate(self, attrs):
        if set(self.initial_data).intersection(self.Meta.read_only_fields):
            raise serializers.ValidationError(
                "Cihaz kimliği, envanter ve oturum bilgileri ajan tarafından güncellenir."
            )
        return attrs

    def update(self, instance, validated_data):
        if "description" in validated_data:
            instance.description = validated_data["description"]
            instance.save(update_fields=["description"])
        return instance


class ClientLogSerializer(serializers.ModelSerializer):
    def to_representation(self, instance):
        from .adaptive_disk import capacity_warning_text

        data = super().to_representation(instance)
        details = data.get("details")
        if data.get("action") == "SYSTEM_WARNING" and isinstance(details, dict) and details.get("alert_type") == "disk_capacity_prediction":
            data["details"] = {**details, "reason": capacity_warning_text(details)}
        return data

    client_uuid = serializers.CharField(source="client.uuid", read_only=True)
    client_hostname = serializers.CharField(source="client.hostname", read_only=True)

    class Meta:
        model = ClientLog
        fields = "__all__"
        read_only_fields = ["client_uuid", "client_hostname"]


class ClientZombieReportSerializer(serializers.ModelSerializer):
    class Meta:
        model = ClientZombieReport
        fields = "__all__"


class PackageSimulationReportSerializer(serializers.ModelSerializer):
    client_uuid = serializers.CharField(source="client.uuid", read_only=True)

    class Meta:
        model = PackageSimulationReport
        fields = [
            "job_id",
            "client_uuid",
            "package_name",
            "action_type",
            "status",
            "raw_data",
            "analysis_report",
            "analysis_data",
            "risk_score",
            "error_message",
            "created_at",
            "completed_at",
        ]
        read_only_fields = fields
