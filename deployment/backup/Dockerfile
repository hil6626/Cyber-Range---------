FROM postgres:17-alpine

RUN apk add --no-cache bash curl tar gzip ca-certificates \
    && curl -fsSL https://dl.min.io/client/mc/release/linux-amd64/mc -o /usr/local/bin/mc \
    && chmod +x /usr/local/bin/mc

COPY backup.sh /usr/local/bin/backup.sh
COPY backup-loop.sh /usr/local/bin/backup-loop.sh
COPY restore.sh /usr/local/bin/restore.sh
COPY verify-restore.sh /usr/local/bin/verify-restore.sh
RUN chmod +x /usr/local/bin/backup.sh /usr/local/bin/backup-loop.sh \
    /usr/local/bin/restore.sh /usr/local/bin/verify-restore.sh

ENTRYPOINT ["/usr/local/bin/backup-loop.sh"]
