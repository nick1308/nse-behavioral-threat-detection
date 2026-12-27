FROM python:3.11-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app/src THREAT_DETECTION_DB_PATH=/app/data/events.sqlite3
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && mkdir /app/data && chown 10001:10001 /app/data
COPY src ./src
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=5s --start-period=60s --retries=3 CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/ready', timeout=4).close()"]
CMD ["uvicorn", "threat_detection.api.deployment:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
