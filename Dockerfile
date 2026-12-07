# Stage 1: Build React + TypeScript + Tailwind UI bundle
FROM node:22-slim AS frontend-builder
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# Stage 2: Production CyberSentinel Python runtime (API + Collector + Workers)
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    CS_CLOUD_MODE=true \
    CS_BIND_HOST=0.0.0.0 \
    CS_DATA_DIR=/var/cybersentinel/data \
    CS_SANDBOX_ROOT=/var/cybersentinel/sandbox \
    LAB_MODE=true

WORKDIR /app

COPY pyproject.toml README.md ./
COPY backend ./backend
COPY collector ./collector
COPY lab ./lab
COPY eval ./eval
COPY config ./config
COPY run.py cloud_entrypoint.py ./
COPY --from=frontend-builder /build/frontend/dist ./frontend/dist

RUN pip install --no-cache-dir . && \
    mkdir -p /var/cybersentinel/data /var/cybersentinel/sandbox

EXPOSE 8080
CMD ["python", "cloud_entrypoint.py"]
