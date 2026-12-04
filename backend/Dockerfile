# Build the security tools with a patched Go standard library and patched modules.
FROM golang:1.27.4-bookworm AS security-tools-builder

ARG NUCLEI_VERSION=3.11.1
ARG FFUF_VERSION=2.3.0

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /out

RUN git clone --depth 1 --branch "v${NUCLEI_VERSION}" https://github.com/projectdiscovery/nuclei.git /src/nuclei \
    && cd /src/nuclei \
    && go get golang.org/x/net@v0.60.0 golang.org/x/text@v0.41.0 google.golang.org/grpc@v1.83.2 \
    && go mod tidy \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/nuclei ./cmd/nuclei/main.go

RUN git clone --depth 1 --branch "v${FFUF_VERSION}" https://github.com/ffuf/ffuf.git /src/ffuf \
    && cd /src/ffuf \
    && go get golang.org/x/net@v0.60.0 golang.org/x/text@v0.41.0 \
    && go mod tidy \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ffuf .

# Runtime image: Python 3.13 slim, running as an unprivileged user.
FROM python:3.15-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PATH="/usr/local/bin:${PATH}"

WORKDIR /app

# 工具池：固定版本，构建期下载 Linux 二进制；失败即构建失败，避免运行期“假可用”
# PostgreSQL 17 客户端用于应用内备份/恢复演练；必须与生产 PG 大版本匹配。
RUN . /etc/os-release \
    && apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates \
    && install -d /usr/share/postgresql-common/pgdg \
    && curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc \
       -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc \
    && echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt ${VERSION_CODENAME}-pgdg main" \
       > /etc/apt/sources.list.d/pgdg.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends postgresql-client-17 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m app

COPY --from=security-tools-builder /out/nuclei /out/ffuf /usr/local/bin/

RUN chmod +x /usr/local/bin/nuclei /usr/local/bin/ffuf \
    && nuclei -version && ffuf -V

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY resources ./resources
COPY alembic ./alembic
COPY alembic.ini ./alembic.ini
COPY scripts ./scripts
COPY entrypoint.sh ./entrypoint.sh
RUN chmod +x /app/entrypoint.sh && mkdir -p /app/storage && chown -R app:app /app/storage /app

USER app

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/health/live || exit 1

CMD ["/app/entrypoint.sh"]
