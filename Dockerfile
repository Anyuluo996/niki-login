FROM python:3.11-slim

WORKDIR /app

ARG PIP_INDEX_URL=""

ENV PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app \
    HOST=0.0.0.0 \
    PORT=7862

COPY pyproject.toml ./

# 依赖层与业务代码分离: 改模板或业务代码时命中依赖缓存; 固定 UID=1000 对齐挂载卷属主
RUN python -c "import pathlib, tomllib; print('\n'.join(tomllib.loads(pathlib.Path('pyproject.toml').read_text())['project']['dependencies']))" > /tmp/requirements.txt \
    && pip install --no-cache-dir ${PIP_INDEX_URL:+-i "$PIP_INDEX_URL"} -r /tmp/requirements.txt \
    && rm -f /tmp/requirements.txt \
    && useradd -u 1000 --system --no-create-home niki \
    && chown -R niki:niki /app

COPY --chown=niki:niki nikilogin ./nikilogin

USER niki

EXPOSE 7862

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:7862/health', timeout=3)" || exit 1

CMD ["python", "-m", "nikilogin.main"]
