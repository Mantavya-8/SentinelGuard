FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SENTINELGUARD_INSTANCE=/var/lib/sentinelguard \
    SENTINELGUARD_DEMO_PORT=8080 \
    SENTINELGUARD_DEMO_HOST=0.0.0.0

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN mkdir -p /var/lib/sentinelguard

EXPOSE 8080
CMD ["python", "demo_pack/load_demo.py"]
