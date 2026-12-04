FROM python:3.12-slim

WORKDIR /app

RUN groupadd --gid 10001 appuser && useradd --uid 10001 --gid appuser --create-home appuser

COPY requirements.lock ./
RUN pip install --no-cache-dir -r requirements.lock

COPY . .

RUN chown -R appuser:appuser /app

USER appuser

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=5)"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]