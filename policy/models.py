from django.db import models
from django.utils.timezone import now
import uuid


class PolicyType(models.Model):
    name = models.CharField(max_length=100, unique=True)
    description = models.TextField(blank=True)
    parameters = models.JSONField(blank=True, default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.name


class Policy(models.Model):
    name = models.CharField(max_length=255, unique=True)
    description = models.TextField(blank=True)
    policy_type = models.ForeignKey(PolicyType, related_name="policies", on_delete=models.CASCADE)
    parameters = models.JSONField(blank=True, default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.name


class PolicyAssignment(models.Model):
    policy = models.ForeignKey(Policy, related_name="assignments", on_delete=models.CASCADE)
    assigned_to = models.ForeignKey(
        "user.User", related_name="policy_assignments", on_delete=models.CASCADE
    )
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.policy.name} assigned to {self.assigned_to.username} on {self.created_at}"


class PolicyLog(models.Model):
    action = models.CharField(max_length=50)
    timestamp = models.DateTimeField(auto_now_add=True)
    details = models.JSONField(blank=True, default=dict)

    def __str__(self):
        return f"{self.action} at {self.timestamp}"


class PolicyDelivery(models.Model):
    client = models.ForeignKey("client.Client", on_delete=models.CASCADE)
    user = models.ForeignKey("user.User", on_delete=models.CASCADE)
    policy = models.ForeignKey(Policy, on_delete=models.CASCADE)
    payload = models.JSONField(default=dict)
    event_id = models.UUIDField(default=uuid.uuid4, unique=True)
    task_id = models.UUIDField(null=True, blank=True)
    status = models.CharField(max_length=20, default="queued")
    attempts = models.PositiveIntegerField(default=0)
    retry_at = models.DateTimeField(default=now)
    error = models.TextField(blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["client", "user", "policy"], name="ai_policy_recipient_unique"
            )
        ]
