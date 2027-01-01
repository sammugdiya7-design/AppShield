FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends openjdk-17-jre-headless \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md LICENSE ./
COPY appshield ./appshield

RUN pip install --no-cache-dir .

ENV APPSHIELD_AUTH_MODE=production \
    APPSHIELD_AUTH_HOST=0.0.0.0 \
    APPSHIELD_AUTH_PORT=8443 \
    APPSHIELD_AUTH_DB_PATH=/var/lib/appshield/auth.db

VOLUME ["/var/lib/appshield"]
EXPOSE 8443

CMD ["python", "-m", "appshield.auth_server_app"]
