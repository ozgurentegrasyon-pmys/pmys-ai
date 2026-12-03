FROM cserma/pmys-ai@sha256:cae6bcdf68e5d33ec0f335308cacfdfa4bcd760e121487df671aa6138ccbe15f AS dependencies

FROM python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1
LABEL org.opencontainers.image.title="PMYS Yapay Zekâ" org.opencontainers.image.licenses="GPL-3.0-only"
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 AI_HOST=http://ollama:11434 AI_MODEL=sysadmin-ai AI_MODEL_DIR=/app/models AI_VECTOR_DIR=/app/data/vector_db HF_HOME=/app/data/huggingface PMYS_AI_LOG_ARCHIVE_DIR=/app/pmys/security_log_backups
COPY --from=dependencies /usr/local/lib/python3.11/site-packages/ /usr/local/lib/python3.11/site-packages/
COPY --from=dependencies /usr/local/bin/gunicorn /usr/local/bin/gunicorn
COPY --from=dependencies /usr/lib/x86_64-linux-gnu/libgomp.so.1.0.0 /usr/lib/x86_64-linux-gnu/libgomp.so.1
COPY --from=dependencies /usr/share/doc/gcc-12-base/copyright /usr/share/doc/libgomp1/copyright
COPY --from=dependencies /app/models/*.pkl /app/models/*.json /app/models/
COPY models.sha256 /app/models.sha256
RUN cd /app/models && sha256sum --check --strict ../models.sha256 && chmod 0555 /app/models && chmod 0444 /app/models/* \
    && groupadd --gid 10001 pmys && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /app/data pmys \
    && install -d -o pmys -g pmys /app/static /app/data /app/pmys/security_log_backups
COPY client client
COPY config config
COPY policy policy
COPY user user
COPY documents documents
COPY LICENSE manage.py module.json entrypoint.sh ./
USER pmys
ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "2", "--threads", "4", "--timeout", "400", "--access-logfile", "-", "config.wsgi:application"]
