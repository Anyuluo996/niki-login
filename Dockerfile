FROM python:3.11-slim

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOST=0.0.0.0 \
    PORT=7862

COPY pyproject.toml ./
COPY nikilogin ./nikilogin

RUN pip install --no-cache-dir . \
    && useradd --system --no-create-home niki \
    && chown -R niki:niki /app

USER niki

EXPOSE 7862

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:7862/health', timeout=3)" || exit 1

CMD ["python", "-m", "nikilogin.main"]
