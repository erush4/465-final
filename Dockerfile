FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --uid 10001 --create-home app && mkdir /data && chown app:app /data
COPY backend /app/backend
COPY frontend /app/frontend
USER app
CMD ["gunicorn", "--bind=0.0.0.0:3000", "--workers=2", "--threads=4", "--timeout=30", "--worker-tmp-dir=/tmp", "--access-logfile=-", "frontend.server:create_app()"]
