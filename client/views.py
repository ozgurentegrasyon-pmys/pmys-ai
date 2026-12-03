import logging
from datetime import timedelta

from django.utils.dateparse import parse_datetime
from django.utils.timezone import is_naive, make_aware, now as django_now
from rest_framework import status, viewsets
from rest_framework.decorators import api_view
from rest_framework.response import Response

from .ai_service import AIService, AIServiceUnavailable
from .ml_utils import APP_CLEANER_REPORT_VERSION, analyze_app_cleaner
from .models import (
    Client,
    ClientLog,
    PackageSimulationReport,
)
from .serializers import (
    ClientSerializer,
    ClientLogSerializer,
    PackageSimulationReportSerializer,
)

logger = logging.getLogger(__name__)


class ClientViewSet(viewsets.ModelViewSet):
    queryset = Client.objects.prefetch_related("users_logged_in").order_by("hostname")
    serializer_class = ClientSerializer
    lookup_field = "uuid"

    def create(self, request, *args, **kwargs):
        uuid = request.data.get("uuid")
        ip_address = request.data.get("ip_address", "")
        if not uuid:
            return Response(
                {"error": "UUID is required"}, status=status.HTTP_400_BAD_REQUEST
            )
        client, created = Client.objects.update_or_create(
            uuid=uuid,
            defaults={
                "ip_address": ip_address,
                "mac_address": request.data.get("mac_address", ""),
                "hostname": request.data.get("hostname", ""),
                "description": request.data.get("description", ""),
                "status": "Online",
                "is_active": True,
                "system_info": request.data.get("system_info", {}),
            },
        )
        serializer = self.get_serializer(client)
        return Response(
            serializer.data,
            status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
        )


class ClientLogViewSet(viewsets.ReadOnlyModelViewSet):
    serializer_class = ClientLogSerializer

    def get_queryset(self):
        log_type = self.request.query_params.get("type")
        action = self.request.query_params.get("action")
        client_uuid = self.request.query_params.get("client_uuid")
        alert_type = self.request.query_params.get("alert_type")
        since = self.request.query_params.get("since")
        queryset = ClientLog.objects.select_related("client")
        if client_uuid:
            queryset = queryset.filter(client__uuid=client_uuid)
        if action:
            queryset = queryset.filter(action=action[:50])
        if alert_type:
            queryset = queryset.filter(details__alert_type=alert_type[:100])
        if since:
            since_datetime = parse_datetime(since)
            if since_datetime is not None:
                if is_naive(since_datetime):
                    since_datetime = make_aware(since_datetime)
                queryset = queryset.filter(timestamp__gte=since_datetime)
        if log_type == "monitor":
            return queryset.filter(action="system_stats_raw").order_by("-timestamp")
        if log_type == "alerts":
            return queryset.filter(
                action__in=("SECURITY_ALERT", "SYSTEM_WARNING", "RESOURCE_WASTE")
            ).order_by("-timestamp")
        return queryset.exclude(action="system_stats_raw").order_by("-timestamp")


@api_view(["POST"])
def AnalyzeLogs(request):
    log_id = request.data.get("log_id")
    raw_log = request.data.get("logs")
    log_content = raw_log
    if log_id:
        try:
            log_obj = ClientLog.objects.get(id=log_id)
            log_content = f"Host: {log_obj.client.hostname}\nDetay: {log_obj.details}"
        except ClientLog.DoesNotExist:
            pass
    if not log_content:
        return Response({"error": "Analiz edilecek log bulunamadı"}, status=400)
    ai = AIService()
    result = ai.analyze_logs(log_content)
    return Response(result)


@api_view(["POST"])
def AnalyzeSecurity(request):
    analiz_tipi = request.data.get("type", "policy")
    content = request.data.get("content")
    if not content:
        return Response({"error": "İçerik gerekli"}, status=400)
    ai = AIService()
    if analiz_tipi != "policy":
        return Response({"error": "Desteklenmeyen analiz türü."}, status=400)
    result = ai.optimize_policy(content)
    return Response(result)


@api_view(["POST"])
def admin_chatbot_view(request):
    try:
        message = request.data.get("message")
        client_uuid = request.data.get("client_uuid")
        logger.info(
            f"DEBUG: Chatbot İsteği Geldi. Mesaj: {message}, UUID: {client_uuid}"
        )
        if not message:
            return Response({"error": "Mesaj gerekli"}, status=400)
        system_stats = {}
        if client_uuid:
            try:
                client = Client.objects.get(uuid=client_uuid)
                system_stats = client.system_info or {}
                system_stats["Hostname"] = client.hostname
            except Client.DoesNotExist:
                logger.info(f" Chatbot: Verilen UUID bulunamadı: {client_uuid}")
        else:
            active_client = (
                Client.objects.filter(status="Online")
                .exclude(system_info={})
                .order_by("-last_seen")
                .first()
            )
            if active_client:
                system_stats = active_client.system_info or {}
                system_stats["Hostname"] = active_client.hostname
            else:
                system_stats = {"Durum": "Sistemde aktif ajan bulunamadı."}
        ai = AIService()
        logger.info(f" Chatbot Context (AI'ya giden): {system_stats}")
        result = ai.chat_with_admin(message, system_stats)
        return Response(result)
    except AIServiceUnavailable as e:
        logger.warning("Chatbot AI servisi kullanilamiyor: %s", e)
        return Response(
            {"error": str(e), "response": str(e)},
            status=status.HTTP_503_SERVICE_UNAVAILABLE,
        )
    except Exception as e:
        logger.info(f" SERIOUS ERROR in admin_chatbot_view: {str(e)}")
        return Response(
            {"error": "Chatbot işleminde bir hata oluştu.", "details": str(e)},
            status=500,
        )


@api_view(["POST"])
def ai_optimize_policy(request):
    content = request.data.get("config_content", "")
    ai = AIService()
    return Response(ai.optimize_policy(content))


@api_view(["POST"])
def ai_prioritize_patches(request):
    sys_info = request.data.get("system_info", "Pardus 23")
    cves = request.data.get("cve_list", "")
    ai = AIService()
    return Response(ai.prioritize_patches(sys_info, cves))


@api_view(["POST"])
def ai_generate_report(request):
    stats = request.data.get("ml_stats", "")
    ai = AIService()
    return Response(ai.generate_ml_report(stats))


@api_view(["GET"])
def get_security_audits(request):
    clients = Client.objects.select_related("security_audit").all()
    results = []
    for client in clients:
        audit = getattr(client, "security_audit", None)
        if audit:
            patches_str = (
                ", ".join(audit.pending_patches)
                if isinstance(audit.pending_patches, list)
                else str(audit.pending_patches)
            )
            config_combined = f"--- SSH AYARLARI ---\n{audit.sshd_config or 'Bilinmiyor'}\n\n--- PAROLA POLİTİKASI ---\n{audit.password_policy or 'Bilinmiyor'}"
        else:
            patches_str = "Bu makineden henüz yama verisi ulaşmadı. (Ajanın güvenlik denetimi yapması bekleniyor)"
            config_combined = "Bu makineden henüz konfigürasyon verisi ulaşmadı."
        results.append(
            {
                "uuid": client.uuid,
                "hostname": client.hostname,
                "config_content": config_combined,
                "pending_patches": patches_str,
            }
        )
    return Response(results)


@api_view(["GET"])
def get_zombie_reports(request, uuid):
    from .models import ClientZombieReport
    from .serializers import ClientZombieReportSerializer

    reports = ClientZombieReport.objects.filter(client__uuid=uuid).order_by(
        "-timestamp"
    )[:5]
    serializer = ClientZombieReportSerializer(reports, many=True)
    return Response(serializer.data)


@api_view(["POST"])
def ai_generate_self_report(request):
    client_uuid = request.data.get("client_uuid")
    if not client_uuid:
        return Response({"error": "client_uuid is required"}, status=400)
    try:
        client = Client.objects.get(uuid=client_uuid)
        system_metrics = client.system_info or {}
        security_data = {}
        try:
            audit = client.security_audit
            security_data = {
                "sshd_config": audit.sshd_config,
                "password_policy": audit.password_policy,
                "pending_patches": audit.pending_patches,
                "total_missing_patches": audit.total_missing_patches,
                "last_audit_time": (
                    audit.last_audit_time.isoformat() if audit.last_audit_time else None
                ),
            }
        except Exception:
            security_data = {"info": "Henüz güvenlik denetimi yapılmamış."}
        from .models import ClientZombieReport

        zombie_report = (
            ClientZombieReport.objects.filter(client=client)
            .order_by("-timestamp")
            .first()
        )
        zombie_data = {}
        if zombie_report:
            zombie_data = {
                "total_processes": zombie_report.total_processes,
                "zombie_count": zombie_report.zombie_count,
                "critical_count": zombie_report.critical_count,
                "warning_count": zombie_report.warning_count,
                "top_risky_processes": zombie_report.top_risky_processes,
                "timestamp": zombie_report.timestamp.isoformat(),
            }
        else:
            zombie_data = {"info": "Henüz zombi raporu bulunmuyor."}
        ai = AIService()
        result = ai.generate_self_report(system_metrics, security_data, zombie_data)
        ClientLog.objects.create(client=client, action="AI_SELF_REPORT", details=result)
        return Response(result)
    except Client.DoesNotExist:
        return Response(
            {"error": f"Client with uuid {client_uuid} not found"}, status=404
        )
    except AIServiceUnavailable:
        raise
    except Exception as e:
        import traceback

        logger.info(f"ERROR in ai_generate_self_report: {str(e)}")
        traceback.print_exc()
        return Response({"error": str(e)}, status=500)


@api_view(["POST"])
def ai_query_clients(request):
    query = request.data.get("query")
    if not query:
        return Response({"error": "Sorgu boş olamaz."}, status=400)
    ai = AIService()
    analysis = ai.translate_query_to_orm(query)
    filters = analysis.get("filters", {})
    if not isinstance(filters, dict) or len(filters) > 12:
        return Response(
            {"error": "Model geçerli bir cihaz filtresi döndürmedi."}, status=400
        )
    safe = {}
    text_fields = {
        key + suffix
        for key in ("hostname", "ip_address", "status")
        for suffix in ("", "__iexact", "__icontains", "__istartswith")
    }
    metrics = {
        f"system_info__{metric}__{op}"
        for metric in (
            "cpu_usage",
            "ram_usage",
            "disk_usage",
            "uptime_hours",
            "process_count",
        )
        for op in ("gt", "gte", "lt", "lte", "exact")
    }
    for key, value in filters.items():
        if key in text_fields and isinstance(value, str) and len(value) <= 200:
            safe[key] = value
        elif key in metrics and type(value) in (float, int) and 0 <= value <= 1e9:
            safe[key] = value
        elif key == "last_seen_days_ago" and type(value) is int and 0 <= value <= 3650:
            safe["last_seen__lt"] = django_now() - timedelta(days=value)
        else:
            return Response({"error": "Desteklenmeyen cihaz filtresi."}, status=400)
    filters = safe
    try:
        from .serializers import ClientSerializer

        clients = (
            Client.objects.prefetch_related("users_logged_in")
            .filter(**filters)
            .order_by("pk")[:500]
        )
        serializer = ClientSerializer(clients, many=True)
        return Response(
            {
                "results": serializer.data,
                "explanation": analysis.get(
                    "explanation", "Sorgu başarıyla uygulandı."
                ),
                "applied_filters": filters,
            }
        )
    except Exception as e:
        return Response({"error": f"Sorgu uygulanamadı: {str(e)}"}, status=500)


@api_view(["POST"])
def simulate_package_impact(request):
    client_uuid = request.data.get("client_uuid")
    package_name = request.data.get("package_name")
    action = request.data.get("action", "remove")
    if not client_uuid or not package_name:
        return Response({"error": "client_uuid ve package_name gerekli."}, status=400)
    try:
        from .services.messaging import send_package_check
        from .services.package_simulation import validate_request

        package_name, action = validate_request(package_name, action)
        client = Client.objects.get(uuid=client_uuid)
        report = PackageSimulationReport.objects.create(
            client=client, package_name=package_name, action_type=action
        )
        try:
            send_package_check(client_uuid, package_name, action, report.job_id)
        except Exception as exc:
            report.status = "failed"
            report.error_message = str(exc)[:4000]
            report.save(update_fields=["status", "error_message"])
            return Response(
                {"error": "Ajan kuyruğuna bağlanılamadı.", "job_id": report.job_id},
                status=503,
            )
        return Response(
            {
                "job_id": report.job_id,
                "status": report.status,
                "message": f"{package_name} için gerçek ajan verisi bekleniyor.",
            },
            status=202,
        )
    except Client.DoesNotExist:
        return Response({"error": "İstemci bulunamadı."}, status=404)
    except ValueError as exc:
        return Response({"error": str(exc)}, status=400)
    except Exception as e:
        return Response({"error": str(e)}, status=500)


@api_view(["GET"])
def package_simulation_status(request, job_id):
    try:
        report = PackageSimulationReport.objects.select_related("client").get(
            job_id=job_id
        )
    except PackageSimulationReport.DoesNotExist:
        return Response({"error": "Rapor bulunamadı."}, status=404)
    if report.status == "pending":
        from .services.package_simulation import expire_stale_package_simulations

        if expire_stale_package_simulations(report):
            report.refresh_from_db()
    return Response(PackageSimulationReportSerializer(report).data)


@api_view(["POST"])
def ai_maintenance_planner(request):
    client_uuid = request.data.get("client_uuid")
    if not client_uuid:
        return Response(
            {"error": "İstemci kimliği (client_uuid) gereklidir."}, status=400
        )
    try:
        client = Client.objects.get(uuid=client_uuid)
        from .ml_utils import analyze_load_trends

        trends = analyze_load_trends(client.id)
        ai = AIService()
        suggestion = ai.suggest_maintenance_window(trends, client.hostname)
        return Response(
            {"trends": trends, "suggestion": suggestion, "hostname": client.hostname}
        )
    except Client.DoesNotExist:
        return Response({"error": "İstemci bulunamadı."}, status=404)
    except AIServiceUnavailable:
        raise
    except Exception as e:
        return Response({"error": str(e)}, status=500)


@api_view(["POST"])
def analyze_app_usage(request):
    client_uuid = request.data.get("client_uuid")
    if not client_uuid:
        return Response(
            {"error": "İstemci kimliği (client_uuid) gereklidir."}, status=400
        )
    try:
        client = Client.objects.get(uuid=client_uuid)
        raw_data_log = (
            ClientLog.objects.filter(client=client, action="app_usage_data")
            .order_by("-timestamp")
            .first()
        )
        latest_report = (
            ClientLog.objects.filter(client=client, action="APP_CLEANER_REPORT")
            .order_by("-timestamp")
            .first()
        )
        if latest_report:
            report_details = latest_report.details
            report_schema_is_current = (
                isinstance(report_details, dict)
                and report_details.get("report_version") == APP_CLEANER_REPORT_VERSION
            )
            report_is_current = report_schema_is_current and (
                raw_data_log is None
                or latest_report.timestamp >= raw_data_log.timestamp
            )
            if report_is_current:
                logger.info(
                    f" APP CLEANER CACHE: {client.hostname} için güncel hazır rapor bulundu."
                )
                return Response(latest_report.details)
        if raw_data_log is None:
            return Response(
                {
                    "silinebilir_uygulamalar": [],
                    "toplam_uygulama": 0,
                    "bulunan_silinebilir_uygulama": 0,
                    "tasarruf_edilecek_alan_kb": 0,
                    "message": "Sistemde tarama verisi bulunamadı. Lütfen ajanın çalışır durumda olduğundan emin olun.",
                }
            )
        app_data = raw_data_log.details
        if isinstance(app_data, dict) and "app_data" in app_data:
            app_data = app_data["app_data"]
        if not isinstance(app_data, list):
            return Response(
                {"error": "App Cleaner ham veri formatı geçersiz."}, status=500
            )
        logger.info(
            f" APP CLEANER ANALYSIS: {client.hostname} için en güncel ham veri analiz ediliyor."
        )
        result = analyze_app_cleaner(app_data)
        if not isinstance(result, dict) or result.get("error"):
            return Response(
                (
                    result
                    if isinstance(result, dict)
                    else {"error": "App Cleaner analizi başarısız."}
                ),
                status=500,
            )
        ClientLog.objects.create(
            client=client, action="APP_CLEANER_REPORT", details=result
        )
        return Response(result)
    except Client.DoesNotExist:
        return Response({"error": "Makine bulunamadı."}, status=404)


@api_view(["POST"])
def analyze_behavior_view(request):
    from datetime import timedelta
    from django.utils.timezone import now, localtime
    from client.adaptive_behavior import (
        get_user_behavior_model,
        normalize_behavior_username,
        USER_BEHAVIOR_BASELINE_DAYS,
    )

    client_uuid = request.data.get("client_uuid")
    requested_username = request.data.get("username")
    if not client_uuid:
        return Response(
            {"error": "İstemci kimliği (client_uuid) gereklidir."}, status=400
        )
    try:
        client = Client.objects.get(uuid=client_uuid)
        if requested_username:
            username = normalize_behavior_username(requested_username)
        else:
            username = None
            recent_details = (
                ClientLog.objects.filter(client=client, action="user_activity")
                .order_by("-timestamp")
                .values_list("details", flat=True)[:100]
            )
            for details in recent_details:
                if not isinstance(details, dict):
                    continue
                candidate = normalize_behavior_username(details.get("username"))
                if candidate != "unknown":
                    username = candidate
                    break
            if username is None:
                return Response(
                    {
                        "error": "Geçerli kullanıcı profili bulunamadı. username parametresi gönderilebilir."
                    },
                    status=400,
                )
        behavior_state = get_user_behavior_model(client, username)
        cutoff = now() - timedelta(days=USER_BEHAVIOR_BASELINE_DAYS)
        logs = (
            ClientLog.objects.filter(
                client=client,
                action="user_activity",
                timestamp__gte=cutoff,
                details__username=username,
            )
            .order_by("timestamp")
            .values("timestamp", "details")
        )
        activity_rows = []
        for log in logs:
            details = log.get("details")
            if not isinstance(details, dict):
                continue
            if details.get("sensor_available", True) is False:
                continue
            if details.get("test_data") is True:
                continue
            activity_score = details.get("activity_score")
            if activity_score is None:
                continue
            try:
                activity_score = float(activity_score)
            except (ValueError, TypeError):
                continue
            if not 0.0 <= activity_score <= 100.0:
                continue
            timestamp = localtime(log["timestamp"])
            activity_rows.append(
                {
                    "hour": timestamp.hour,
                    "weekday": timestamp.weekday(),
                    "activity_score": activity_score,
                }
            )
        hour_values = {hour: [] for hour in range(24)}
        weekday_values = {weekday: [] for weekday in range(7)}
        all_scores = []
        for row in activity_rows:
            hour_values[row["hour"]].append(row["activity_score"])
            weekday_values[row["weekday"]].append(row["activity_score"])
            all_scores.append(row["activity_score"])
        mesai_saatleri = []
        mola_saatleri = []
        pasif_saatler = []
        saatlik_ortalama = {}
        for hour in range(24):
            values = hour_values[hour]
            if not values:
                continue
            avg_score = sum(values) / len(values)
            saatlik_ortalama[f"{hour:02d}:00"] = round(avg_score, 2)
            if avg_score > 60:
                mesai_saatleri.append(f"{hour:02d}:00")
            elif avg_score > 20:
                mola_saatleri.append(f"{hour:02d}:00")
            else:
                pasif_saatler.append(f"{hour:02d}:00")
        weekday_names = {
            0: "Pazartesi",
            1: "Salı",
            2: "Çarşamba",
            3: "Perşembe",
            4: "Cuma",
            5: "Cumartesi",
            6: "Pazar",
        }
        gun_bazli_ortalama = {}
        for weekday in range(7):
            values = weekday_values[weekday]
            if not values:
                continue
            gun_bazli_ortalama[weekday_names[weekday]] = round(
                sum(values) / len(values), 2
            )
        if all_scores:
            average_activity = round(sum(all_scores) / len(all_scores), 2)
        else:
            average_activity = 0.0
        cluster_profiles = {}
        anomaly_threshold = None
        if behavior_state.get("ready"):
            bundle = behavior_state["model"]
            cluster_profiles = bundle.get("cluster_profiles", {})
            anomaly_threshold = bundle.get("anomaly_threshold")
        return Response(
            {
                "client_uuid": str(client.uuid),
                "hostname": client.hostname,
                "username": username,
                "mesai_saatleri": mesai_saatleri,
                "mola_saatleri": mola_saatleri,
                "pasif_saatler": pasif_saatler,
                "genel_verimlilik": average_activity,
                "ortalama_aktivite": average_activity,
                "saatlik_ortalama_aktivite": saatlik_ortalama,
                "gun_bazli_ortalama_aktivite": gun_bazli_ortalama,
                "valid_sample_count": len(activity_rows),
                "model_ready": behavior_state.get("ready", False),
                "model_source": behavior_state.get("source"),
                "learning_reason": behavior_state.get("reason"),
                "baseline_samples": behavior_state.get("sample_count", 0),
                "baseline_days": behavior_state.get("history_days", 0),
                "anomaly_threshold": anomaly_threshold,
                "cluster_profiles": cluster_profiles,
            }
        )
    except Client.DoesNotExist:
        return Response({"error": "Makine bulunamadı."}, status=404)
    except Exception as e:
        return Response({"error": str(e)}, status=500)
