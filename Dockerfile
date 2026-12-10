FROM alpine:3.25@sha256:9a02d613f3a6d99870f9a9dd74a8cd2fe7cd1e61ff8d0b44381464e26b8b8d0d

RUN apk add --no-cache ca-certificates tini \
    && addgroup -S -g 10001 modern-rtx \
    && adduser -S -D -H -u 10001 -h /app -G modern-rtx modern-rtx \
    && mkdir -p /app/web /data/attachments \
    && chown 10001:10001 /data/attachments

ENV HOME=/app \
    MODERN_RTX_WEB_ROOT=/app/web \
    MODERN_RTX_ATTACHMENTS_DIR=/data/attachments

WORKDIR /app
COPY --chmod=0755 image-context/modern-rtx-server /usr/local/bin/modern-rtx-server
COPY --chmod=0644 image-context/LICENSE /app/LICENSE
COPY image-context/web/ /app/web/
RUN chmod -R a=rX /app/web

USER 10001:10001
VOLUME ["/data"]
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["wget", "--quiet", "--spider", "http://127.0.0.1:8787/health"]
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/modern-rtx-server", "--bind", "0.0.0.0:8787"]
