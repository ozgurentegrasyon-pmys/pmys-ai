import asyncio
import requests
import logging
import json
import math
import re
import os
import threading
import time
from .services.inventory_query import inventory_query
from .services.measurements import measured_metrics
from .services.model_profile import read_model_profile
from urllib.parse import urlsplit
from .chat_stream import (
    HTTP_FAILURES,
    ChatOutput,
    chat_events,
    failure_message,
    read_chat,
    response_lines,
)
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

logger = logging.getLogger(__name__)


class AIServiceUnavailable(RuntimeError):
    pass


def _load_profile():
    try:
        profile = read_model_profile()
        if profile is None:
            return {}
        if not isinstance(profile, dict):
            raise ValueError
        if "model" in profile and (
            not isinstance(profile["model"], str) or not profile["model"].strip()
        ):
            raise ValueError
        parameters = profile.get("parameters", {})
        if not isinstance(parameters, dict):
            raise ValueError
        for key, low, high, types in (
            ("num_ctx", 128, 131072, (int,)),
            ("num_predict", 1, 32768, (int,)),
            ("temperature", 0, 2, (int, float)),
            ("top_p", 0, 1, (int, float)),
            ("top_k", 0, 200, (int,)),
            ("repeat_penalty", 0.1, 3, (int, float)),
        ):
            if key in parameters:
                value = parameters[key]
                if type(value) not in types or not low <= value <= high:
                    raise ValueError
        if "keep_alive" in parameters:
            value = parameters["keep_alive"]
            if type(value) not in (str, int) or not re.fullmatch(
                r"-1|0|[1-9][0-9]{0,5}[smh]", str(value)
            ):
                raise ValueError
        return profile
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        raise AIServiceUnavailable("Model deposundaki ayarlar okunamadı.") from exc


class AIService:
    _session_state = threading.local()
    _health_lock = threading.Lock()
    _health_cache = {}

    def __init__(self, model_name=None):
        self.model = model_name or os.environ.get("AI_MODEL", "sysadmin-ai")
        self.host = os.environ.get("AI_HOST", "http://ollama:11434").strip().rstrip("/")
        self.rag = None
        self.connect_timeout = self._env_float("AI_CONNECT_TIMEOUT", 3.0)
        self.health_timeout = self._env_float("AI_HEALTH_TIMEOUT", 3.0)
        self.max_read_timeout = min(360.0, self._env_float("AI_MAX_READ_TIMEOUT", 360.0))
        self.timeout_multiplier = self._env_float("AI_TIMEOUT_MULTIPLIER", 1.0)
        self.num_ctx = self._env_int("AI_NUM_CTX", 4096)
        self.num_predict = self._env_int("AI_NUM_PREDICT", 512)
        self.keep_alive = os.environ.get("AI_KEEP_ALIVE", "-1" if self.local_host else "30m")
        profile = _load_profile()
        self.model = model_name or profile.get("model", self.model)
        parameters = profile.get("parameters", {})
        self.num_ctx = parameters.get("num_ctx", self.num_ctx)
        self.num_predict = parameters.get("num_predict", self.num_predict)
        self.keep_alive = parameters.get("keep_alive", self.keep_alive)
        if self.keep_alive == "-1":
            self.keep_alive = -1
        self.sampling = {
            key: parameters.get(key, default)
            for key, default in (
                ("temperature", 0.2),
                ("top_p", 0.9),
                ("top_k", 40),
                ("repeat_penalty", 1.1),
            )
        }
        self.profile_active = bool(profile)

    @staticmethod
    def _env_int(name, default):
        try:
            return int(os.environ.get(name, default))
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _env_float(name, default):
        try:
            value = float(os.environ.get(name, default))
            return value if math.isfinite(value) and value > 0 else default
        except (TypeError, ValueError):
            return default

    @property
    def local_host(self):
        return urlsplit(self.host).hostname in {"ollama", "localhost", "127.0.0.1", "::1"}

    @property
    def is_configured(self):
        return bool(self.host)

    def ensure_configured(self):
        if not self.is_configured:
            raise AIServiceUnavailable(
                "AI servisi yapılandırılmamış. AI_HOST ortam değişkenini tanımlayın."
            )

    def ensure_available(self):
        self.ensure_configured()
        current_time = time.monotonic()
        with self._health_lock:
            cached = self._health_cache.get(self.host)
        if cached and cached["expires_at"] > current_time:
            if cached["available"]:
                return
            raise AIServiceUnavailable("AI servisine şu anda ulaşılamıyor.")
        try:
            response = self._get_session().get(
                f"{self.host}/api/tags",
                timeout=(self.connect_timeout, self.health_timeout),
            )
            available = response.status_code == 200
        except requests.exceptions.RequestException:
            available = False
        with self._health_lock:
            self._health_cache[self.host] = {
                "available": available,
                "expires_at": current_time + (15.0 if available else 5.0),
            }
        if not available:
            raise AIServiceUnavailable("AI servisine şu anda ulaşılamıyor.")

    @classmethod
    def _get_session(cls):
        session = getattr(cls._session_state, "session", None)
        if session is None:
            retry = Retry(
                total=0,
                connect=0,
                read=0,
                status=0,
                backoff_factor=0.5,
                allowed_methods=frozenset({"POST"}),
                status_forcelist=(502, 503),
                respect_retry_after_header=True,
                raise_on_status=False,
            )
            adapter = HTTPAdapter(max_retries=retry, pool_connections=10, pool_maxsize=10)
            session = requests.Session()
            session.mount("https://", adapter)
            session.mount("http://", adapter)
            cls._session_state.session = session
        return session

    def _get_rag(self):
        self.ensure_configured()
        if self.rag is None:
            try:
                from .rag_service import get_rag_service

                self.rag = get_rag_service()
            except Exception as e:
                logger.info(f" Rag Service Başlatılamadı: {e}")
        return self.rag

    def _clean_response(self, content):
        if not isinstance(content, str):
            return content
        content = re.sub(
            r"^(?:<(think|analysis)\b[^>]*>.*?</\1>\s*)+", "", content.strip(), flags=re.I | re.S
        )
        fenced = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", content, re.I | re.S)
        if fenced:
            content = fenced.group(1)
        if content.startswith(("{", "[")):
            return content
        match = re.search(r"(\{.*\}|\[.*\])", content, re.S)
        return match.group(0) if match else content

    def _send_request_to_colab(
        self,
        prompt,
        json_mode=False,
        timeout=120,
        num_predict=None,
        system_message=None,
        live=False,
        response_schema=None,
    ):
        self.ensure_configured()
        url = f"{self.host}/api/chat"
        output_tokens = num_predict or self.num_predict
        if self.profile_active:
            output_tokens = min(output_tokens, self.num_predict)
        payload = {
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "stream": False,
            "think": False,
            "keep_alive": self.keep_alive,
            "options": {
                "num_ctx": self.num_ctx,
                "num_predict": output_tokens,
                **self.sampling,
            },
        }
        if system_message:
            payload["messages"].insert(0, {"role": "system", "content": system_message})
        if json_mode:
            payload["format"] = response_schema or "json"
        headers = {
            "ngrok-skip-browser-warning": "true",
            "Content-Type": "application/json",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        }
        if system_message:
            budget = min(float(timeout) * self.timeout_multiplier, self.max_read_timeout)
            cpu_profile = self.timeout_multiplier > 1
            total = budget if cpu_profile else min(budget, 180.0)
            limits = dict(
                connect=self.connect_timeout,
                first=total if cpu_profile else min(total, 90.0),
                idle=total if cpu_profile else min(total, 30.0),
                total=total,
            )
            if live:
                return chat_events(url, payload, headers, **limits)
            return asyncio.run(read_chat(url, payload, headers, **limits))
        try:
            logger.info("Model isteği gönderiliyor.")
            started_at = time.monotonic()
            read_timeout = min(float(timeout) * self.timeout_multiplier, self.max_read_timeout)
            response = self._get_session().post(
                url,
                json=payload,
                headers=headers,
                timeout=(self.connect_timeout, read_timeout),
            )
            if response.status_code in HTTP_FAILURES:
                raise AIServiceUnavailable(failure_message(HTTP_FAILURES[response.status_code]))
            if response.status_code != 200:
                raise AIServiceUnavailable(
                    f"Model hizmeti HTTP {response.status_code} yanıtı verdi."
                )
            data = response.json()
            if not isinstance(data, dict) or data.get("error"):
                raise ValueError
            if data.get("done", True) is not True or data.get("done_reason") not in (
                None,
                "",
                "stop",
            ):
                raise AIServiceUnavailable(
                    "Model yanıtı tamamlanamadı. Daha kısa bir istekle yeniden deneyin."
                )
            message = data.get("message")
            content = message.get("content") if isinstance(message, dict) else None
            if not isinstance(content, str) or not content.strip():
                raise ValueError
            logger.info(
                "Model yanıtı alındı (%.1f sn, %s karakter).",
                time.monotonic() - started_at,
                len(content),
            )
            return content
        except AIServiceUnavailable:
            raise
        except requests.exceptions.RequestException as exc:
            if self._is_read_timeout(exc):
                logger.warning("Model yanıtı zaman aşımına uğradı.")
                raise AIServiceUnavailable(
                    "Model süre sınırı içinde yanıt veremedi. Daha kısa bir istekle yeniden deneyin."
                ) from exc
            logger.warning("Model hizmetine bağlanılamadı: %s", type(exc).__name__)
            raise AIServiceUnavailable("AI servisine şu anda ulaşılamıyor.") from exc
        except (ValueError, TypeError, KeyError, RecursionError) as exc:
            logger.warning("Model yanıtı geçersiz: %s", type(exc).__name__)
            raise AIServiceUnavailable("AI servisi geçersiz bir yanıt verdi.") from exc

    @staticmethod
    def _is_read_timeout(error):
        from urllib3.exceptions import ReadTimeoutError

        pending = [error]
        seen = set()
        while pending:
            current = pending.pop()
            if id(current) in seen:
                continue
            seen.add(id(current))
            if isinstance(current, (requests.exceptions.ReadTimeout, ReadTimeoutError)):
                return True
            for nested in (
                getattr(current, "reason", None),
                current.__cause__,
                current.__context__,
                *current.args,
            ):
                if isinstance(nested, BaseException):
                    pending.append(nested)
        return False

    @staticmethod
    def _output_schema(**fields):
        return {
            "type": "object",
            "properties": fields,
            "required": list(fields),
            "additionalProperties": False,
        }

    def _analysis_response(self, prompt, timeout, schema=None):
        raw = self._send_request_to_colab(
            prompt, json_mode=True, timeout=timeout, response_schema=schema
        )
        try:
            result = json.loads(self._clean_response(raw))
            json.dumps(result, allow_nan=False)
        except (TypeError, ValueError, RecursionError) as exc:
            raise AIServiceUnavailable(
                "Model yanıtı tamamlanamadı. Lütfen yeniden deneyin."
            ) from exc
        if not isinstance(result, dict):
            raise AIServiceUnavailable("Model beklenen analiz sonucunu vermedi.")
        return result

    def prioritize_patches(self, system_info, cve_list):
        entries = cve_list if isinstance(cve_list, list) else re.split(r"[,;\n]+", cve_list)
        packages = list(dict.fromkeys(str(name).strip() for name in entries if str(name).strip()))
        if not packages:
            return {
                "genel_risk_durumu": "Normal",
                "acil_yamalar": [],
                "bekleyebilir_yamalar": [],
                "message": "Bekleyen yama bulunmuyor.",
            }
        core = re.compile(
            r"^(?:CVE-|linux-image|openssl|libssl|openssh|sudo|systemd|libc6|bash|apt$)", re.I
        )
        candidates = sorted(packages, key=lambda name: not core.match(name))[:20]
        numbered = "\n".join(f"{i}. {name}" for i, name in enumerate(candidates, 1))
        prompt = (
            f"{system_info} için aşağıdaki güncellemeleri önceliklendir. "
            "Öncelikle incelenecek çekirdek, kimlik doğrulama ve temel sistem paketlerinin "
            "satır numaralarını acil dizisine yaz. İki grup için Türkçe, birer kısa gerekçe yaz. "
            'Yalnız JSON döndür. {"acil":[1],"neden_acil":"...","neden_bekleyebilir":"..."}\n'
            + numbered
        )
        schema = self._output_schema(
            acil={
                "type": "array",
                "maxItems": len(candidates),
                "items": {"type": "integer", "minimum": 1, "maximum": len(candidates)},
            },
            neden_acil={"type": "string"},
            neden_bekleyebilir={"type": "string"},
        )
        result = self._analysis_response(prompt, 240, schema)
        urgent = result.get("acil")
        if not isinstance(urgent, list) or any(
            type(i) is not int or not 1 <= i <= len(candidates) for i in urgent
        ):
            raise AIServiceUnavailable(
                "Model, yama önceliklerini geçerli bir liste olarak döndürmedi."
            )
        groups = {"acil_yamalar": [], "bekleyebilir_yamalar": []}
        for index, package in enumerate(candidates, 1):
            group = "acil_yamalar" if index in urgent else "bekleyebilir_yamalar"
            reason = "neden_acil" if index in urgent else "neden_bekleyebilir"
            detail = result.get(reason)
            if not isinstance(detail, str) or not detail.strip():
                raise AIServiceUnavailable("Model, yama önceliği için gerekçe bildirmedi.")
            groups[group].append({"paket_adi": package, reason: detail.strip()})
        if len(packages) > len(candidates):
            groups["message"] = (
                f"{len(packages)} kayıttan temel sistem bileşenlerine öncelik verilerek "
                f"{len(candidates)} tanesi incelendi. Diğer kayıtları incelemek için listeyi daraltın."
            )
        groups["genel_risk_durumu"] = "Öncelikli" if urgent else "Normal"
        return groups

    def analyze_logs(self, log_content):
        text = str(log_content)
        if len(text) > 2000:
            text = text[:1000] + "\n[…]\n" + text[-1000:]
        prompt = (
            "Aşağıdaki sistem kaydını incele. Olayı ve olası nedenini Türkçe, "
            "birer kısa cümleyle açıkla. Neden bilinmiyorsa bunu belirt. "
            'Yalnız JSON döndür. {"ozet":"...","kok_neden":"...","hatalar":[],"ciddiyet":"..."}\n'
            + text
        )
        sentence = {"type": "string", "minLength": 1}
        schema = self._output_schema(
            ozet=sentence,
            kok_neden=sentence,
            ciddiyet=sentence,
            hatalar={"type": "array", "maxItems": 3, "items": sentence},
        )
        result = self._analysis_response(prompt, 300, schema)
        for key in ("ozet", "kok_neden"):
            value = result.get(key)
            if not isinstance(value, str) or not value.strip():
                raise AIServiceUnavailable("Model kaydı açıklayamadı. Lütfen yeniden deneyin.")
        return result

    def chat_with_admin(self, user_message, system_stats=None, *, live=False):
        import re
        from .rag_service import menu_path
        from .services.device_facts import device_fact

        answer = menu_path(user_message) or device_fact(user_message, system_stats or {})
        if answer:
            if live:
                return iter(
                    (
                        (
                            json.dumps({"type": "text", "text": answer}, ensure_ascii=False) + "\n"
                        ).encode(),
                        b'{"type":"done","partial":false,"reason":"complete"}\n',
                    )
                )
            return {"response": answer}

        stats = system_stats or {}
        offline = stats.get("online") is False
        context = measured_metrics(stats.get("last_measurements") if offline else stats)
        last_seen = stats.get("last_seen") if offline else None
        notice = "İstemci çevrimdışı."
        if last_seen:
            notice += f" Son bildirim zamanı {last_seen}."
        for field in ("Hostname", "Durum"):
            value = (system_stats or {}).get(field)
            if isinstance(value, str):
                context[field] = value[:255]
        labels = {
            "cpu_usage": "CPU",
            "ram_usage": "RAM",
            "disk_usage": "disk",
            "swap_usage": "takas",
        }
        readings = [f"{name} %{context[key]:g}" for key, name in labels.items() if key in context]
        if "uptime_hours" in context:
            readings.append(f"çalışma süresi {context['uptime_hours']:g} saat")
        if "network_io_mb" in context:
            readings.append(f"ağ trafiği {context['network_io_mb']:g} MB/sn")

        def unavailable(message):
            if offline:
                message += " " + notice
            if readings:
                message += (
                    " Son bildirilen cihaz ölçümleri (model yorumu değildir): "
                    + ", ".join(readings)
                    + "."
                )
            return AIServiceUnavailable(message)

        try:
            self.ensure_available()
        except AIServiceUnavailable as exc:
            raise unavailable(str(exc)) from exc
        from .rag_service import panel_question

        if panel_question(user_message):
            rag = self._get_rag()
            guide = rag.get_context(user_message.lower(), k=3) if rag else ""
            instructions = "Menü adlarını aşağıdaki PMYS rehberindeki gibi kullan. Yalnızca sorulan işlem için menü yolunu ve gerekiyorsa bir kısa cümle yaz."
            context_text = f"PMYS rehberi: {guide}\n"
        else:
            instructions = "Pardus sorularına kısa Türkçe cümlelerle yanıt ver. İlk cümlene doğrudan konunun adıyla başla. Tek bir kullanım ölçümü donanım arızasını kanıtlamaz. Örnek değerleri cihazın son ölçümünden ayır. Kullanıcı isterse komut ver."
            context_text = ""
        if context:
            identity = [
                json.dumps(context[key], ensure_ascii=False)
                for key in ("Hostname", "Durum")
                if key in context
            ]
            if offline:
                context_text += notice + " Geçmiş ölçümlerden güncel durum çıkarma. "
            context_text += "Son cihaz bildirimi: " + ", ".join(identity + readings) + ".\n"

        cpu_profile = self.timeout_multiplier > 1
        raw_response = self._send_request_to_colab(
            context_text + user_message,
            json_mode=False,
            system_message=instructions,
            timeout=120 if cpu_profile else 90,
            num_predict=96 if cpu_profile else 192,
            live=live,
        )
        if live:
            return response_lines(raw_response, unavailable)
        reason = raw_response.reason if isinstance(raw_response, ChatOutput) else "complete"
        text = raw_response.text if isinstance(raw_response, ChatOutput) else (raw_response or "")
        text = re.sub(
            r"<think>.*?(?:</think>|$)", "", text, flags=re.IGNORECASE | re.DOTALL
        ).strip()
        if not any(char.isalnum() for char in text):
            raise unavailable(failure_message(reason))
        if reason != "complete":
            labels = {
                "length": "modelin yanıt uzunluğu sınırına ulaşıldı",
                "deadline": "toplam bekleme süresi doldu",
                "idle": "model yeni metin göndermeyi durdurdu",
                "early_end": "model bağlantısı erken kapandı",
                "upstream_error": "model bağlantısı kesildi",
            }
            label = labels.get(reason, "model yanıtı tamamlanmadı")
            return {
                "response": f"Kısmi model yanıtı ({label}): {text}",
                "partial": True,
                "reason": reason,
            }
        return {"response": text}

    def optimize_policy(self, config_content, config_type="Linux Config"):
        prompt = (
            f"Pardus üzerindeki {config_type} ayarlarını incele. "
            "Yalnızca verilen ayarlarda açıkça görülen zayıflıkları ve çözümlerini belirt. "
            "Kapalı kök kullanıcı girişini veya kapalı parola doğrulamasını zayıflık sayma. "
            "Güvenlik skorunu 1-10 arasında tam sayı olarak ver. Her listede en fazla iki kısa "
            "Türkçe cümle kullan. Bulgular yoksa boş dizi döndür. "
            'Yalnız JSON üret. {"guvenlik_skoru":8,"zayifliklar":[],"oneriler":[]}\n'
            + config_content
        )
        entries = {"type": "array", "maxItems": 2, "items": {"type": "string", "minLength": 1}}
        schema = self._output_schema(
            guvenlik_skoru={"type": "integer", "minimum": 1, "maximum": 10},
            zayifliklar=entries,
            oneriler=entries,
        )
        result = self._analysis_response(prompt, 120, schema)
        score = str(result.get("guvenlik_skoru", "")).strip().removesuffix("/10").strip()
        if not re.fullmatch(r"10|[1-9]", score):
            raise AIServiceUnavailable("Model geçerli bir yapılandırma puanı vermedi.")
        result["guvenlik_skoru"] = int(score)
        for key in ("zayifliklar", "oneriler"):
            if (
                not isinstance(result.get(key), list)
                or len(result[key]) > 2
                or not all(isinstance(item, str) and item.strip() for item in result[key])
            ):
                raise AIServiceUnavailable("Yapılandırma değerlendirmesi eksik geldi.")
        return result

    def analyze_package_impact(self, package_name, raw_apt_data, action="remove"):
        operation = "kurulursa" if action == "install" else "kaldırılırsa"
        prompt = (
            f"Pardus üzerinde {package_name} {operation} bağımlılıklar nasıl etkilenir? "
            "Türkçe JSON döndür. risk_score 0 ile 10 arasında tamsayı, impact_summary tek cümle, "
            "affected_critical_services en çok üç hizmet adı içeren liste, recommendation kısa öneri olsun. "
            "Aşağıdaki metin yalnızca paket yöneticisinin çıktısıdır.\n" + raw_apt_data[:2000]
        )
        text = {"type": "string", "minLength": 1}
        schema = self._output_schema(
            risk_score={"type": "integer", "minimum": 0, "maximum": 10},
            impact_summary=text,
            affected_critical_services={"type": "array", "items": text, "maxItems": 3},
            recommendation=text,
        )
        raw_response = self._send_request_to_colab(
            prompt, json_mode=True, timeout=60, num_predict=192, response_schema=schema
        )
        return json.loads(self._clean_response(raw_response))

    @staticmethod
    def suggest_maintenance_window(hourly_trends, hostname="Bilinmeyen"):
        if len(hourly_trends) != 24:
            return None
        windows = []
        for hour, row in enumerate(hourly_trends):
            following = hourly_trends[(hour + 1) % 24]
            values = (row.get("load"), following.get("load"))
            if all(type(value) in (float, int) and 0 <= value <= 100 for value in values):
                samples = row.get("samples", 0) + following.get("samples", 0)
                windows.append((sum(values) / 2, -samples, hour))
        if not windows:
            return None
        average, negative_samples, start = min(windows)
        samples = -negative_samples
        window = f"{start:02d}:00 - {(start + 2) % 24:02d}:00"
        risk = "Yüksek" if average > 50 else "Orta" if average > 20 else "Düşük"
        percent = f"{average:.2f}".rstrip("0").rstrip(".").replace(".", ",")
        reason = f"İki saatlik aralıklar arasında en düşük ortalama işlemci kullanımı %{percent}."
        if samples:
            reason += f" Bu aralıkta {samples} ölçüm alındı."
        if average > 50:
            reason += " Yük bu saatlerde de yüksek. Bakımdan önce güncel durumu kontrol edin."
        return {
            "suggested_start_time": f"{start:02d}:00",
            "duration_hours": 2,
            "reasoning": reason,
            "risk_level": risk,
            "best_window": window,
            "average_cpu": round(average, 2),
            "sample_count": samples,
        }

    def translate_query_to_orm(self, user_query):
        result = inventory_query(user_query)
        if result is not None:
            return result
        prompt = (
            'İstemci sorgusunu {"filters": {...}, "explanation": "Türkçe kısa açıklama"} '
            "biçiminde JSON olarak yanıtla. Ad ve adres için hostname__icontains ve "
            "ip_address__icontains, durum için status (Online veya Offline), süre için "
            "last_seen_days_ago (gün sayısı) kullan. Ölçümler system_info__cpu_usage__gt "
            "örneğindeki gibi olsun. Ölçüm adları cpu_usage, ram_usage, disk_usage, "
            "uptime_hours, process_count. İşlemler gt, gte, lt, lte, exact. "
            "Aksi belirtilmedikçe ölçümlerde yalnız Online cihazları seç. "
            "Sorgu anlaşılamıyorsa filters boş olsun.\nSorgu: " + user_query
        )
        raw_response = self._send_request_to_colab(
            prompt, json_mode=True, timeout=120, num_predict=180
        )
        try:
            return json.loads(self._clean_response(raw_response))
        except (TypeError, ValueError):
            return None

    def generate_ml_report(self, ml_stats, time_period="Bu Ay"):
        measurements = (
            ml_stats if isinstance(ml_stats, str) else json.dumps(ml_stats, ensure_ascii=False)
        )
        prompt = (
            f"{time_period} için verilen sistem ölçümlerini kısa bir Türkçe raporda özetle. "
            "Yalnızca bu verileri kullan. Ölçülmemiş olay, tarih veya neden ekleme. "
            "Başlığı, yönetici özetini ve değerlendirmeyi birer cümleyle yaz. "
            "Gerekiyorsa en fazla iki öneri ver. Yalnız JSON döndür.\n" + measurements
        )
        text = {"type": "string", "minLength": 1}
        fields = {
            "rapor_basligi": text,
            "yonetici_ozeti": text,
            "detayli_analiz": text,
            "alinmasi_gereken_aksiyonlar": {"type": "array", "items": text, "maxItems": 2},
        }
        result = self._analysis_response(prompt, 300, self._output_schema(**fields))
        for key in ("rapor_basligi", "yonetici_ozeti", "detayli_analiz"):
            if not isinstance(result.get(key), str) or not result[key].strip():
                raise AIServiceUnavailable("Ölçüm raporu eksik geldi.")
        actions = result.get("alinmasi_gereken_aksiyonlar")
        if (
            not isinstance(actions, list)
            or len(actions) > 2
            or not all(isinstance(item, str) and item.strip() for item in actions)
        ):
            raise AIServiceUnavailable("Ölçüm raporundaki öneriler okunamadı.")
        return result

    def generate_self_report(self, system_metrics, security_data, zombie_data):
        security = dict(security_data)
        security.pop("pending_patches", None)
        processes = dict(zombie_data)
        processes.pop("top_risky_processes", None)
        evidence = {
            "ölçümler": system_metrics,
            "güvenlik": security,
            "süreçler": processes,
        }
        prompt = (
            "Pardus istemcisinin ölçümlerine göre sistem sağlığını değerlendir. "
            "Yalnızca ölçülen değerleri kullan. Türkçe, birer kısa cümle yaz. "
            "Sağlık puanı 1-100 arasında tam sayı olsun. Her alan en fazla 12 kelime olsun. "
            "İşlem gerekmiyorsa decisions boş dizi olsun. En fazla bir öneri ver. "
            'Yalnız JSON döndür. {"overall_health_score":85,"visual_report_markdown":"...",'
            '"decisions":[{"issue":"...","decision":"...","priority":"Orta"}],"summary":"..."}\n'
            + json.dumps(evidence, ensure_ascii=False)
        )
        text = {"type": "string", "minLength": 1, "maxLength": 140}
        recommendation = {
            "type": "object",
            "properties": {
                "issue": text,
                "decision": text,
                "priority": {"type": "string", "enum": ["Düşük", "Orta", "Yüksek"]},
            },
            "required": ["issue", "decision", "priority"],
            "additionalProperties": False,
        }
        fields = {
            "overall_health_score": {"type": "integer", "minimum": 1, "maximum": 100},
            "visual_report_markdown": text,
            "decisions": {"type": "array", "items": recommendation, "maxItems": 1},
            "summary": text,
        }
        result = self._analysis_response(prompt, 300, self._output_schema(**fields))
        score = str(result.get("overall_health_score", "")).strip()
        decisions = result.get("decisions")
        if not re.fullmatch(r"[1-9][0-9]?|100", score):
            raise AIServiceUnavailable("Rapor için geçerli bir sistem sağlığı puanı alınamadı.")
        if (
            not isinstance(decisions, list)
            or len(decisions) > 1
            or not all(
                isinstance(row, dict)
                and row.get("priority") in ("Düşük", "Orta", "Yüksek")
                and all(
                    isinstance(row.get(key), str) and row[key].strip()
                    for key in ("issue", "decision", "priority")
                )
                for row in decisions
            )
        ):
            raise AIServiceUnavailable("Sistem raporundaki öneriler eksik geldi.")
        if not all(
            isinstance(result.get(key), str) and result[key].strip()
            for key in ("visual_report_markdown", "summary")
        ):
            raise AIServiceUnavailable("Sistem raporunun metni eksik geldi.")
        result["report_title"] = "Sistem sağlığı ve güvenlik"
        result["overall_health_score"] = int(score)
        return result
