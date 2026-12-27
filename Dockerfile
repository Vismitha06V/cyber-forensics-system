# Runs the API and the page together. Build: docker build -t evidence-integrity .
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt

COPY api.py ./
COPY backend ./backend
COPY evidence_core ./evidence_core
COPY evidence_cli ./evidence_cli
COPY frontend ./frontend
# The sealed sample is copied in only if it exists. Keep the 717 MB source CSV out of the image.
COPY data/models ./data/models

RUN useradd --create-home appuser && chown -R appuser /app
USER appuser

ENV DATA_DIR=/app/data/models
EXPOSE 8000

# --proxy-headers makes client IPs (used for rate limits) come from the host's forwarding header.
CMD ["sh", "-c", "uvicorn api:app --host 0.0.0.0 --port ${PORT:-8000} --workers ${WEB_CONCURRENCY:-2} --proxy-headers --forwarded-allow-ips='*'"]
