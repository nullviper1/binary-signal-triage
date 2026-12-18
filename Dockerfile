FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS builder
WORKDIR /build
COPY requirements.txt .
RUN python -m pip wheel --wheel-dir=/wheels --only-binary=:all: --require-hashes -r requirements.txt
COPY pyproject.toml README.md LICENSE ./
COPY triage/ ./triage/
RUN python -m pip wheel --no-deps --wheel-dir=/wheels .

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 BST_DB=/state/triage.db
RUN --mount=type=bind,from=builder,source=/wheels,target=/wheels python -m pip install --no-index --no-cache-dir --find-links=/wheels binary-signal-triage && mkdir /state && chown 10001:10001 /state
WORKDIR /srv
COPY fixtures/example.mail .
USER 10001:10001
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=5 CMD ["python","-c","import http.client;c=http.client.HTTPConnection('127.0.0.1',8765,timeout=2);c.request('GET','/healthz');exit(c.getresponse().status!=200)"]
CMD ["uvicorn","triage.api:factory","--factory","--host","0.0.0.0","--port","8765","--limit-concurrency","8","--no-access-log","--no-proxy-headers"]
