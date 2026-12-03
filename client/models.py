from django.db import models
from django.utils import timezone
import uuid


class Client(models.Model):
    pmys_device_id = models.UUIDField(unique=True, null=True, blank=True)
    uuid = models.CharField(max_length=200, unique=True, db_index=True)
    ip_address = models.CharField(max_length=200, blank=True)
    mac_address = models.CharField(max_length=200, blank=True)
    hostname = models.CharField(max_length=200, blank=True)
    users_logged_in = models.ManyToManyField(
        "user.User", related_name="clients", blank=True
    )
    description = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    is_active = models.BooleanField(default=True)
    status = models.CharField(max_length=50, default="Offline")
    last_seen = models.DateTimeField(default=timezone.now, db_index=True)
    system_info = models.JSONField(default=dict, blank=True)

    def __str__(self):
        return self.hostname


class PublicLogManager(models.Manager):
    def get_queryset(self):
        return (
            super()
            .get_queryset()
            .exclude(
                action__in=(
                    "SCRIPT_RESULT",
                    "SCRIPT_SENT",
                    "command_audit",
                    "persistence_data",
                    "script_executed",
                )
            )
            .exclude(
                models.Q(details__has_key="alert_type")
                & models.Q(
                    details__alert_type__in=(
                        "suspicious_command",
                        "suspicious_persistence",
                    )
                )
            )
        )


class ClientLog(models.Model):
    objects = PublicLogManager()
    client = models.ForeignKey(Client, related_name="logs", on_delete=models.CASCADE)
    action = models.CharField(max_length=50)
    timestamp = models.DateTimeField(auto_now_add=True)
    details = models.JSONField(blank=True, default=dict)

    class Meta:
        indexes = [
            models.Index(
                fields=["client", "action", "-timestamp"], name="cl_client_action_ts"
            ),
            models.Index(fields=["action", "-timestamp"], name="cl_action_ts"),
        ]

    def __str__(self):
        return f"{self.client.hostname} - {self.action} at {self.timestamp}"


class Script(models.Model):
    name = models.CharField(max_length=200, blank=True)
    content = models.TextField(blank=True)
    details = models.JSONField(blank=True, null=True, default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.name}"


class ClientSecurityAudit(models.Model):
    client = models.OneToOneField(
        "Client", on_delete=models.CASCADE, related_name="security_audit"
    )
    sshd_config = models.TextField(blank=True, null=True, verbose_name="SSH Ayarları")
    password_policy = models.TextField(
        blank=True, null=True, verbose_name="Parola Politikası"
    )
    pending_patches = models.JSONField(
        default=list, blank=True, null=True, verbose_name="Bekleyen Yamalar"
    )
    total_missing_patches = models.IntegerField(
        default=0, verbose_name="Toplam Eksik Yama"
    )
    last_audit_time = models.DateTimeField(
        default=timezone.now, verbose_name="Son Denetim Zamanı"
    )

    def __str__(self):
        return f"{self.client.hostname} - Güvenlik Denetimi"


class ClientZombieReport(models.Model):
    client = models.ForeignKey(
        Client, on_delete=models.CASCADE, related_name="zombie_reports"
    )
    total_processes = models.IntegerField(default=0)
    zombie_count = models.IntegerField(default=0)
    critical_count = models.IntegerField(default=0)
    warning_count = models.IntegerField(default=0)
    top_risky_processes = models.JSONField(default=list, blank=True)
    timestamp = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [models.Index(fields=["client", "-timestamp"], name="cz_client_ts")]

    def __str__(self):
        return f"{self.client.hostname} - Zombie Report at {self.timestamp}"


class ClientCommandAudit(models.Model):
    client = models.ForeignKey(
        Client, on_delete=models.CASCADE, related_name="command_audits"
    )
    command_sequence = models.TextField(verbose_name="Komut Silsilesi")
    analysis_report = models.TextField(
        blank=True, null=True, verbose_name="LLM Analiz Raporu"
    )
    risk_score = models.IntegerField(default=0, verbose_name="Risk Skoru (0-10)")
    is_detected_by_ai = models.BooleanField(default=False)
    timestamp = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [models.Index(fields=["client", "-timestamp"], name="cca_client_ts")]

    def __str__(self):
        return f"{self.client.hostname} - Risk: {self.risk_score} at {self.timestamp}"


class ClientPersistenceRecord(models.Model):
    PERSISTENCE_TYPES = (
        ("cron", "Cron Job"),
        ("systemd", "Systemd Service"),
        ("timer", "Systemd Timer"),
        ("other", "Other"),
    )
    client = models.ForeignKey(
        Client, on_delete=models.CASCADE, related_name="persistence_records"
    )
    item_type = models.CharField(max_length=20, choices=PERSISTENCE_TYPES)
    source_path = models.CharField(max_length=500, blank=True, null=True)
    content = models.TextField(verbose_name="İçerik / Komut")
    analysis_report = models.TextField(
        blank=True, null=True, verbose_name="AI Analiz Özeti"
    )
    risk_score = models.IntegerField(default=0, verbose_name="Risk Skoru (0-10)")
    is_suspicious = models.BooleanField(default=False)
    detected_at = models.DateTimeField(auto_now_add=True)
    last_seen_at = models.DateTimeField(auto_now=True)

    class Meta:
        indexes = [
            models.Index(fields=["client", "-detected_at"], name="cpr_client_detected"),
            models.Index(fields=["client", "item_type"], name="cpr_client_type"),
        ]

    def __str__(self):
        return f"{self.client.hostname} - {self.item_type} - Risk: {self.risk_score}"


class PackageSimulationReport(models.Model):
    STATUS_CHOICES = (
        ("pending", "Pending"),
        ("completed", "Completed"),
        ("failed", "Failed"),
    )
    client = models.ForeignKey(
        Client, on_delete=models.CASCADE, related_name="package_simulations"
    )
    job_id = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    package_name = models.CharField(max_length=200)
    action_type = models.CharField(max_length=20, default="remove")
    status = models.CharField(
        max_length=20, choices=STATUS_CHOICES, default="pending", db_index=True
    )
    raw_data = models.TextField(
        blank=True, null=True, verbose_name="Ham Bağımlılık Verisi"
    )
    analysis_report = models.TextField(
        blank=True, null=True, verbose_name="AI Risk Analizi"
    )
    analysis_data = models.JSONField(default=dict, blank=True)
    risk_score = models.IntegerField(default=0, verbose_name="Risk Skoru (0-10)")
    error_message = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(blank=True, null=True)

    class Meta:
        indexes = [
            models.Index(fields=["client", "-created_at"], name="psr_client_created")
        ]

    def __str__(self):
        return f"{self.client.hostname} - {self.package_name} Simulation"


class AgentEvent(models.Model):
    client = models.ForeignKey(
        Client, on_delete=models.CASCADE, related_name="agent_events"
    )
    event_id = models.UUIDField()
    payload = models.JSONField(default=dict)
    received_at = models.DateTimeField(auto_now_add=True)
    processed_at = models.DateTimeField(null=True, blank=True)
    retry_at = models.DateTimeField(default=timezone.now)
    attempts = models.PositiveIntegerField(default=0)
    error = models.TextField(blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["client", "event_id"], name="ai_client_event_unique"
            )
        ]
        indexes = [
            models.Index(fields=["processed_at", "retry_at"], name="ai_event_pending")
        ]
