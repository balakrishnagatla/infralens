# MCP server image (Streamable HTTP on :8080). Also runs `infralens daily` for watch mode.
FROM python:3.15-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install ".[aws,k8s,ai]" && useradd -r -u 10001 infralens && mkdir -p /data && chown infralens /data
ENV INFRALENS_DB=/data/state.db INFRALENS_AUDIT_LOG=/data/audit.jsonl PORT=8080
USER infralens
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:8080/healthz')" || exit 1
ENTRYPOINT ["infralens"]
CMD ["serve", "--http", "--host", "0.0.0.0", "--port", "8080"]
