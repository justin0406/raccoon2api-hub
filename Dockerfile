FROM python:3.11-slim

# 与 aliyun-hk 上其他 2api 服务保持一致的加固基线：非 root、无多余能力
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin raccoon \
    && mkdir -p /data && chown 10001:10001 /data

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    RACCOON_DATA_DIR=/data \
    RACCOON_HOST=0.0.0.0 \
    RACCOON_PORT=8788

WORKDIR /app

COPY raccoon2api.py raccoon_client.py raccoon_msg_norm.py raccoon_settings.py \
     raccoon_sanitize.py raccoon_media.py raccoon_anthropic.py \
     raccoon_loopguard.py raccoon_scheduler.py panel.html ./

# 源码在宿主上权限各异（0600 时非 root 读不到），统一放开只读位
RUN chmod -R a+rX /app

VOLUME ["/data"]
EXPOSE 8788
USER 10001:10001

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import sys,urllib.request; \
sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8788/health', timeout=4).status == 200 else 1)"

ENTRYPOINT ["python3", "raccoon2api.py"]
CMD ["--host", "0.0.0.0"]
