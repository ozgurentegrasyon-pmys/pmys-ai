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


class ClientLogSerializer(serializers.ModelSerializer):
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
