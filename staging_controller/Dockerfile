FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py .
RUN mkdir -p /var/lib/staging
VOLUME ["/var/lib/staging"]
EXPOSE 9100
# This service controls the local Docker daemon; keep it private and token-authenticated.
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "9100"]
