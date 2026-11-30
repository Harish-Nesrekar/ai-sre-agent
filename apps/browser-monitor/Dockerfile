
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt \
    && playwright install --with-deps chromium

COPY main.py .

RUN useradd --create-home --uid 10001 monitor \
    && mkdir -p /var/lib/browser-monitor \
    && chown -R monitor:monitor /app /var/lib/browser-monitor \
    && chmod -R a+rX /ms-playwright

ENV BROWSER_MONITOR_STATE_PATH=/var/lib/browser-monitor/state.sqlite3

USER monitor

CMD ["python", "main.py"]
