FROM debian:trixie-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    bind9 bind9-utils dns-root-data python3-dnspython python3-unbound unbound && rm -rf /var/lib/apt/lists/*
WORKDIR /fixture
COPY apps/explorer_api/_validator.py apps/explorer_api/validator.conf ./
COPY tests/integration/validator/run.sh .
CMD ["sh", "run.sh"]
