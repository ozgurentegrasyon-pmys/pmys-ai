import logging
from datetime import timedelta

from django.utils.dateparse import parse_datetime
from django.utils.timezone import is_naive, make_aware, now as django_now
from rest_framework import status, viewsets
from rest_framework.decorators import api_view, renderer_classes
from django.http import StreamingHttpResponse
from rest_framework.renderers import BrowsableAPIRenderer, JSONRenderer
from rest_framework.response import Response
from rest_framework.exceptions import ValidationError as RequestValidationError

from .ai_service import AIService, AIServiceUnavailable
from .ml_utils import analyze_app_cleaner, valid_app_inventory
from .services.app_reports import inventory_rows, latest_report, save_report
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
from .services.chat_context import automatic_client_context, selected_client_context
from .services.heartbeat import is_online, online_cutoff, online_filter
from .services.inventory_query import requests_all_clients, validated_filters
from .services.measurements import measured_metrics

logger = logging.getLogger(__name__)


class ClientViewSet(viewsets.ModelViewSet):
    queryset = Client.objects.prefetch_related("users_logged_in").order_by("hostname", "pk")
    serializer_class = ClientSerializer
    lookup_field = "uuid"

    http_method_names = ["get", "put", "patch", "head", "options"]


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
            try:
                since_datetime = parse_datetime(since)
            except (ValueError, OverflowError):
                since_datetime = None
            if since_datetime is None:
                raise RequestValidationError({"since": "Geçerli bir başlangıç tarihi girin."})
            if is_naive(since_datetime):
                since_datetime = make_aware(since_datetime)
            queryset = queryset.filter(timestamp__gte=since_datetime)
        if log_type == "monitor" or (action == "system_stats_raw" and not log_type):
            return queryset.filter(action="system_stats_raw").order_by("-timestamp", "-pk")
        if log_type == "alerts":
            return queryset.filter(
                action__in=("SECURITY_ALERT", "SYSTEM_WARNING", "RESOURCE_WASTE")
            ).order_by("-timestamp", "-pk")
        return queryset.exclude(action="system_stats_raw").order_by("-timestamp", "-pk")


@api_view(["POST"])
def AnalyzeLogs(request):
    data = request.data if isinstance(request.data, dict) else {}
    log_id = data.get("log_id")
    content = data.get("logs")
    if log_id is not None:
        number = str(log_id)
        if (
            not number.isascii()
            or not number.isdigit()
            or len(number) > 19
            or not 0 < int(number) <= 2**63 - 1
        ):
            return Response({"error": "Geçersiz kayıt numarası."}, status=400)
        try:
            entry = ClientLog.objects.select_related("client").get(pk=int(number))
        except ClientLog.DoesNotExist:
            return Response({"error": "Günlük kaydı bulunamadı."}, status=404)
        content = (
            f"Cihaz: {entry.client.hostname}\nOlay: {entry.action}\nAyrıntılar: {entry.details}"
        )
    if not isinstance(content, str) or not content.strip():
        return Response({"error": "İncelenecek kayıt bulunamadı."}, status=400)
    return Response(AIService().analyze_logs(content))


@api_view(["POST"])
def AnalyzeSecurity(request):
    data = request.data if isinstance(request.data, dict) else {}
    analysis_type = data.get("type", "policy")
    content = data.get("content")
    if not isinstance(content, str) or not content.strip():
        return Response({"error": "İncelenecek içeriği girin."}, status=400)
    if analysis_type != "policy":
        return Response({"error": "Desteklenmeyen analiz türü."}, status=400)
    return Response(AIService().optimize_policy(content.strip()))


class ChatRenderer(JSONRenderer):
    media_type = "application/x-ndjson"
    format = "ndjson"

    def render(self, data, accepted_media_type=None, renderer_context=None):
        renderer_context["response"]["Content-Type"] = "application/json"
        return super().render(data, accepted_media_type, renderer_context)


@api_view(["POST"])
@renderer_classes([JSONRenderer, BrowsableAPIRenderer, ChatRenderer])
def admin_chatbot_view(request):
    data = request.data if isinstance(request.data, dict) else {}
    try:
        message = data.get("message")
        client_uuid = data.get("client_uuid")
        if not isinstance(message, str) or not message.strip():
            return Response({"error": "Mesaj gerekli"}, status=400)
        if client_uuid is not None and (
            not isinstance(client_uuid, str) or not client_uuid.strip()
        ):
            return Response({"error": "Geçersiz istemci kimliği."}, status=400)
        if client_uuid:
            client = Client.objects.filter(uuid=client_uuid.strip()).first()
            if client is None:
                return Response({"error": "Seçilen istemci bulunamadı."}, status=404)
            system_stats = selected_client_context(client, message)
        else:
            system_stats = automatic_client_context(message)
        ai = AIService()
        if isinstance(request.accepted_renderer, ChatRenderer):
            result = ai.chat_with_admin(message, system_stats, live=True)
            return StreamingHttpResponse(
                result,
                content_type="application/x-ndjson",
                headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
            )
        result = ai.chat_with_admin(message, system_stats)
        return Response(result)
    except AIServiceUnavailable as e:
        logger.warning("Chatbot AI servisi kullanilamiyor: %s", e)
        return Response(
            {"error": str(e), "response": str(e)},
            status=status.HTTP_503_SERVICE_UNAVAILABLE,
        )
    except Exception:
        logger.exception("Asistan isteği tamamlanamadı.")
        return Response({"error": "Asistan isteği tamamlanamadı."}, status=500)


@api_view(["POST"])
def ai_optimize_policy(request):
    data = request.data if isinstance(request.data, dict) else {}
    content = data.get("config_content", "")
    if not isinstance(content, str) or not content.strip():
        return Response({"error": "İncelenecek yapılandırmayı girin."}, status=400)
    ai = AIService()
    return Response(ai.optimize_policy(content))


@api_view(["POST"])
def ai_prioritize_patches(request):
    data = request.data if isinstance(request.data, dict) else {}
    sys_info = data.get("system_info", "Pardus")
    cves = data.get("cve_list", "")
    if not isinstance(sys_info, str) or not sys_info.strip():
        return Response({"error": "İşletim sistemi bilgisi geçersiz."}, status=400)
    if not (
        isinstance(cves, str)
        and cves.strip(" ,;\t\r\n")
        or isinstance(cves, list)
        and cves
        and all(isinstance(row, str) and row.strip() for row in cves)
    ):
        return Response({"error": "İncelenecek paket veya CVE kaydı girin."}, status=400)
    ai = AIService()
    return Response(ai.prioritize_patches(sys_info, cves))


@api_view(["POST"])
def ai_generate_report(request):
    stats = request.data.get("ml_stats") if isinstance(request.data, dict) else None
    if (
        not isinstance(stats, (str, dict, list))
        or not stats
        or (isinstance(stats, str) and not stats.strip())
    ):
        return Response({"error": "Rapor için ölçüm verilerini girin."}, status=400)
    return Response(AIService().generate_ml_report(stats))


@api_view(["GET"])
def get_security_audits(request):
    clients = Client.objects.select_related("security_audit").order_by("hostname", "pk")
    client_uuid = request.query_params.get("client_uuid")
    if client_uuid:
        clients = clients.filter(uuid=client_uuid)
    results = []
    for client in clients:
        audit = getattr(client, "security_audit", None)
        config = []
        patches = []
        if audit:
            if audit.sshd_config:
                config.append(f"--- SSH AYARLARI ---\n{audit.sshd_config}")
            if audit.password_policy:
                config.append(f"--- PAROLA POLİTİKASI ---\n{audit.password_policy}")
            patches = audit.pending_patches or []
        results.append(
            {
                "uuid": client.uuid,
                "hostname": client.hostname,
                "audit_available": audit is not None,
                "config_content": "\n\n".join(config),
                "pending_patches": (
                    ", ".join(str(item) for item in patches)
                    if isinstance(patches, list)
                    else str(patches)
                ),
            }
        )
    return Response(results)


@api_view(["GET"])
def get_zombie_reports(request, uuid):
    from .models import ClientZombieReport
    from .serializers import ClientZombieReportSerializer

    reports = ClientZombieReport.objects.filter(client__uuid=uuid).order_by("-timestamp")[:5]
    serializer = ClientZombieReportSerializer(reports, many=True)
    return Response(serializer.data)


@api_view(["POST"])
def ai_generate_self_report(request):
    data = request.data if isinstance(request.data, dict) else {}
    client_uuid = data.get("client_uuid")
    if not isinstance(client_uuid, str) or not client_uuid.strip():
        return Response({"error": "İstemci seçin."}, status=400)
    try:
        client = Client.objects.get(uuid=client_uuid.strip())
        if client.measurements_stale:
            return Response(
                {"error": "Son bildirimde sistem ölçümü alınamadı. Yeni bir bildirim bekleyin."},
                status=400,
            )
        system_metrics = measured_metrics(client.system_info)
        if not system_metrics:
            return Response({"error": "Bu istemciden henüz sistem ölçümü alınmadı."}, status=400)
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
            ClientZombieReport.objects.filter(client=client).order_by("-timestamp").first()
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
        return Response({"error": "İstemci bulunamadı."}, status=404)
    except AIServiceUnavailable:
        raise
    except Exception:
        logger.exception("Sistem raporu oluşturulamadı.")
        return Response({"error": "Sistem raporu oluşturulamadı."}, status=500)


@api_view(["POST"])
def ai_query_clients(request):
    if not isinstance(request.data, dict):
        return Response({"error": "İstek biçimi geçersiz."}, status=400)
    query = request.data.get("query")
    if not isinstance(query, str) or not query.strip():
        return Response({"error": "Sorgu boş olamaz."}, status=400)
    query = query.strip()
    if len(query) > 1000:
        return Response({"error": "Sorgu en fazla 1000 karakter olabilir."}, status=400)
    all_clients = requests_all_clients(query)
    if all_clients:
        analysis = {"filters": {}, "explanation": "Tüm istemciler"}
    else:
        analysis = AIService().translate_query_to_orm(query)
    filters = analysis.get("filters") if isinstance(analysis, dict) else None
    try:
        safe, bounds = validated_filters(filters, allow_empty=all_clients)
    except ValueError as error:
        return Response({"error": str(error)}, status=400)
    cutoff = online_cutoff()
    clients = Client.objects.prefetch_related("users_logged_in").order_by("pk")
    if bounds:
        clients = clients.filter(measurements_stale=False)
    if "status" in safe:
        connected = online_filter(cutoff)
        clients = clients.filter(connected if safe["status"] == "Online" else ~connected)
    clients = clients.filter(**{k: v for k, v in safe.items() if k != "status"}).filter(**bounds)
    explanation = analysis.get("explanation")
    if not isinstance(explanation, str) or not explanation.strip():
        explanation = "Sorguyla eşleşen istemciler"
    return Response(
        {
            "results": ClientSerializer(clients, many=True, context={"online_cutoff": cutoff}).data,
            "explanation": explanation,
            "applied_filters": safe,
        }
    )


@api_view(["POST"])
def simulate_package_impact(request):
    from .services.messaging import send_package_check
    from .services.package_simulation import validate_request

    if not isinstance(request.data, dict):
        return Response({"error": "İstemci ve paket bilgilerini kontrol edin."}, status=400)
    client_uuid = request.data.get("client_uuid")
    if not isinstance(client_uuid, str) or not client_uuid.strip() or len(client_uuid) > 200:
        return Response({"error": "Paketin inceleneceği istemciyi seçin."}, status=400)
    try:
        package_name, action = validate_request(
            request.data.get("package_name"), request.data.get("action", "remove")
        )
        client = Client.objects.get(uuid=client_uuid.strip())
    except Client.DoesNotExist:
        return Response({"error": "İstemci bulunamadı."}, status=404)
    except ValueError as exc:
        return Response({"error": str(exc)}, status=400)
    if not client.pmys_device_id:
        return Response({"error": "İstemcinin PMYS ajan kaydı yok."}, status=409)
    if not is_online(client):
        return Response({"error": "İstemci çevrimdışı. Bağlandığında yeniden deneyin."}, status=409)
    info = client.system_info if isinstance(client.system_info, dict) else {}
    if "agent_actions" in info:
        actions = info["agent_actions"]
        if not isinstance(actions, list) or "package_dependency_check" not in actions:
            return Response(
                {"error": "Bu ajan paket bağımlılığı sorgusunu desteklemiyor."}, status=409
            )
    report = PackageSimulationReport.objects.create(
        client=client, package_name=package_name, action_type=action
    )
    try:
        send_package_check(client.uuid, package_name, action, report.job_id)
    except Exception as exc:
        logger.warning("Paket sorgusu sıraya alınamadı (%s).", type(exc).__name__)
        message = "Paket sorgusu ajana iletilemedi. İstemci bağlantısını kontrol edin."
        PackageSimulationReport.objects.filter(pk=report.pk, status="pending").update(
            status="failed", error_message=message, completed_at=django_now()
        )
        return Response({"error": message, "job_id": report.job_id}, status=503)
    return Response(
        {
            "job_id": report.job_id,
            "status": report.status,
            "message": f"{package_name} için istemciden bağımlılık bilgileri bekleniyor.",
        },
        status=202,
    )


@api_view(["GET"])
def package_simulation_status(request, job_id):
    try:
        report = PackageSimulationReport.objects.select_related("client").get(job_id=job_id)
    except PackageSimulationReport.DoesNotExist:
        return Response({"error": "Rapor bulunamadı."}, status=404)
    if report.status == "pending":
        from .services.package_simulation import expire_stale_package_simulations

        expire_stale_package_simulations(report)
        report.refresh_from_db()
    return Response(PackageSimulationReportSerializer(report).data)


@api_view(["POST"])
def ai_maintenance_planner(request):
    data = request.data if isinstance(request.data, dict) else {}
    client_uuid = data.get("client_uuid")
    if not isinstance(client_uuid, str) or not client_uuid.strip():
        return Response({"error": "İstemci seçin."}, status=400)
    try:
        client = Client.objects.get(uuid=client_uuid.strip())
        from .ml_utils import analyze_load_trends

        trends = analyze_load_trends(client.id)
        suggestion = AIService.suggest_maintenance_window(trends)
        if not suggestion:
            return Response(
                {
                    "trends": trends,
                    "hostname": client.hostname,
                    "suggestion": None,
                    "message": "Bakım aralığı önermek için art arda iki saate ait işlemci ölçümü gerekiyor.",
                }
            )
        return Response({"trends": trends, "suggestion": suggestion, "hostname": client.hostname})
    except Client.DoesNotExist:
        return Response({"error": "İstemci bulunamadı."}, status=404)
    except Exception:
        logger.exception("Bakım planı oluşturulamadı.")
        return Response({"error": "Bakım planı oluşturulamadı."}, status=500)


@api_view(["POST"])
def analyze_app_usage(request):
    if not isinstance(request.data, dict):
        return Response({"error": "İstek biçimi geçersiz."}, status=400)
    client_uuid = request.data.get("client_uuid")
    if not isinstance(client_uuid, str) or not client_uuid.strip():
        return Response({"error": "İstemci seçin."}, status=400)
    client_uuid = client_uuid.strip()
    try:
        client = Client.objects.get(uuid=client_uuid)
        raw_data_log, cached = latest_report(client)
        if cached is not None:
            return Response(cached)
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
        app_data = inventory_rows(raw_data_log)
        if not valid_app_inventory(app_data):
            return Response(
                {"error": "Uygulama listesi eksik. Yeni bir ölçüm bekleniyor."}, status=422
            )
        result = analyze_app_cleaner(app_data)
        saved = save_report(raw_data_log, result)
        if saved is None:
            return Response(
                {"error": "Uygulama kullanım raporu hazırlanamadı. Yeniden deneyin."}, status=503
            )
        return Response(saved)
    except Client.DoesNotExist:
        return Response({"error": "Makine bulunamadı."}, status=404)


@api_view(["POST"])
def analyze_behavior_view(request):
    if not isinstance(request.data, dict):
        return Response({"error": "İstek biçimi geçersiz."}, status=400)
    from django.utils.timezone import now, localtime
    from client.adaptive_behavior import (
        activity_sample,
        get_user_behavior_model,
        normalize_behavior_username,
        USER_BEHAVIOR_BASELINE_DAYS,
    )

    client_uuid = request.data.get("client_uuid")
    requested_username = request.data.get("username")
    if not isinstance(client_uuid, str) or not client_uuid.strip():
        return Response({"error": "İstemci seçin."}, status=400)
    client_uuid = client_uuid.strip()
    if "username" in request.data and (
        not isinstance(requested_username, str) or not 0 < len(requested_username.strip()) <= 150
    ):
        return Response({"error": "Geçerli bir kullanıcı adı girin."}, status=400)
    try:
        client = Client.objects.get(uuid=client_uuid)
        username = normalize_behavior_username(requested_username) if requested_username else None
        end = now()
        logs = (
            ClientLog.objects.filter(
                client=client,
                action="user_activity",
                timestamp__lte=end,
                timestamp__gte=end - timedelta(days=USER_BEHAVIOR_BASELINE_DAYS),
            )
            .order_by("-timestamp", "-pk")
            .values("timestamp", "details")
        )
        activity_rows = []
        users = set()
        days = set()
        last_sample_at = None
        for log in logs.iterator():
            sample = activity_sample(log["details"])
            if sample is None:
                continue
            candidate, activity_score = sample
            users.add(candidate)
            if username and candidate != username:
                continue
            username = candidate
            timestamp = localtime(log["timestamp"])
            days.add(timestamp.date())
            if last_sample_at is None:
                last_sample_at = timestamp.isoformat()
            activity_rows.append(
                {
                    "hour": timestamp.hour,
                    "weekday": timestamp.weekday(),
                    "activity_score": activity_score,
                }
            )
        summary = {
            "client_uuid": str(client.uuid),
            "hostname": client.hostname,
            "username": username,
            "available_users": sorted(users),
            "sample_days": len(days),
            "last_sample_at": last_sample_at,
            "valid_sample_count": len(activity_rows),
        }
        if not activity_rows:
            return Response(
                {
                    **summary,
                    "message": (
                        "Seçilen hesap için bu dönemde ölçüm bulunamadı."
                        if requested_username
                        else "Bu istemcide henüz masaüstü etkinliği ölçülemedi. "
                        "Kullanıcı oturum açtıktan sonra ajanın ilk ölçümünü bekleyin."
                    ),
                }
            )
        behavior_state = get_user_behavior_model(client, username)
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
            gun_bazli_ortalama[weekday_names[weekday]] = round(sum(values) / len(values), 2)
        average_activity = round(sum(all_scores) / len(all_scores), 2)
        cluster_profiles = {}
        anomaly_threshold = None
        if behavior_state.get("ready"):
            bundle = behavior_state["model"]
            cluster_profiles = bundle.get("cluster_profiles", {})
            anomaly_threshold = bundle.get("anomaly_threshold")
        return Response(
            {
                **summary,
                "mesai_saatleri": mesai_saatleri,
                "mola_saatleri": mola_saatleri,
                "pasif_saatler": pasif_saatler,
                "genel_verimlilik": average_activity,
                "ortalama_aktivite": average_activity,
                "saatlik_ortalama_aktivite": saatlik_ortalama,
                "gun_bazli_ortalama_aktivite": gun_bazli_ortalama,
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
    except Exception:
        logger.exception("Kullanım profili hesaplanamadı.")
        return Response({"error": "Kullanım profili hesaplanamadı."}, status=500)
