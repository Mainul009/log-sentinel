FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

COPY pyproject.toml README.md ./
COPY logsentinel ./logsentinel
RUN pip install ".[api]"

# Run as an unprivileged user, not root.
RUN useradd --create-home --uid 10001 sentinel
USER sentinel

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"
CMD ["uvicorn", "logsentinel.api:app", "--host", "0.0.0.0", "--port", "8000"]
