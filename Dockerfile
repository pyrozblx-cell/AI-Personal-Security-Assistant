FROM python:3.12-slim

ARG INSTALL_ML_INFERENCE=false

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    APP_ENV=production \
    LOG_LEVEL=INFO \
    FRONTEND_DIR=/app/frontend

WORKDIR /app

# Install runtime-only dependencies (no dev/test tools, no pandas).
COPY backend/requirements.txt ./requirements.txt
COPY backend/requirements-inference.txt ./requirements-inference.txt
RUN if [ "$INSTALL_ML_INFERENCE" = "true" ]; then \
        pip install --no-cache-dir -r requirements-inference.txt; \
    else \
        pip install --no-cache-dir -r requirements.txt; \
    fi \
    && rm -f ./requirements.txt ./requirements-inference.txt

# Copy only application code and static frontend assets.
COPY backend/app ./app
COPY frontend ./frontend

# Create and switch to a non-root user.
RUN groupadd --system --gid 10001 appgroup \
    && useradd --system --uid 10001 --gid appgroup --no-create-home --shell /usr/sbin/nologin appuser \
    && chown -R appuser:appgroup /app

USER appuser

EXPOSE 8000

STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
