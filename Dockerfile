FROM python:3.12-slim-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential libcurl4-openssl-dev libssl-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY setup.py setup.cfg setup.yml pyproject.toml MANIFEST.in README.md LICENSE VERSION RELEASE requirements.txt requirements-packaged.txt ./
COPY certlord/ certlord/
COPY bin/ bin/
COPY etc/ etc/
RUN python -m pip wheel --wheel-dir /wheels '.[textual]' -r requirements-packaged.txt 'autond==1.3.7'

FROM python:3.12-slim-bookworm
ARG VERSION=1.3.5
LABEL org.opencontainers.image.title="CertLord" \
      org.opencontainers.image.description="TLS certificate lifecycle automation with ACME, Vault storage and Auton deployment." \
      org.opencontainers.image.source="https://github.com/decryptus/certlord" \
      org.opencontainers.image.version=$VERSION \
      org.opencontainers.image.licenses="GPL-3.0-or-later"
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libcurl4 libmagic1 openssh-client && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 certlord && useradd --uid 10001 --gid certlord --create-home certlord
COPY --from=build /wheels /wheels
RUN python -m pip install --no-index --find-links=/wheels certlord certbot certbot-httpreq acme-http-connector auton autond textual && rm -rf /wheels \
    && mkdir -p /var/lib/certlord /var/lib/auton && chown certlord:certlord /var/lib/certlord /var/lib/auton
COPY docker/ /opt/certlord-docker/
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
WORKDIR /var/lib/certlord
EXPOSE 8667
STOPSIGNAL SIGTERM
CMD ["certlord", "-f", "-c", "/etc/certlord/certlord.yml", "-p", "/var/lib/certlord/certlord.pid", "--logfile", "/var/lib/certlord/certlord.log"]
