FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /opt/siem
COPY scripts/resource_guardrails.py scripts/resource_guardrail_worker.py ./scripts/
COPY config/resource-guardrail-profile.example.json ./config/
RUN mkdir -p /delegated-cgroup /output

ENTRYPOINT []
