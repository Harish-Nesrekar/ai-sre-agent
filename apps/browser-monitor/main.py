"""Playwright-based monitor for explicitly registered public HTTPS targets."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import sqlite3
import time
import uuid
from urllib.parse import urlsplit

import requests
from playwright.sync_api import sync_playwright

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO").upper(),
                    format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("browser-monitor")

API_URL = os.getenv("BROWSER_MONITOR_API_URL", "http://api:8000").rstrip("/")
TOKEN = os.getenv("BROWSER_MONITOR_TOKEN", "").strip()
POLL_SECONDS = max(30, int(os.getenv("BROWSER_MONITOR_POLL_SECONDS", "60")))
RECOVERY_POLLS = max(1, int(os.getenv("BROWSER_MONITOR_RECOVERY_POLLS", "3")))
TIMEOUT_MS = max(3000, int(os.getenv("BROWSER_MONITOR_TIMEOUT_MS", "20000")))
STATE_PATH = os.getenv("BROWSER_MONITOR_STATE_PATH", "/var/lib/browser-monitor/state.sqlite3")
EGRESS_PROXY = os.getenv("BROWSER_MONITOR_EGRESS_PROXY", "http://egress-proxy:3128").strip()
MAX_TEXT = 4000

if not TOKEN:
    raise RuntimeError("BROWSER_MONITOR_TOKEN must be configured")
if not EGRESS_PROXY.startswith("http://"):
    raise RuntimeError("BROWSER_MONITOR_EGRESS_PROXY must be an HTTP proxy URL")


def db():
    state_dir = os.path.dirname(os.path.abspath(STATE_PATH))
    os.makedirs(state_dir, exist_ok=True)
    connection = sqlite3.connect(STATE_PATH, timeout=15)
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA synchronous=FULL")
    connection.row_factory = sqlite3.Row
    connection.execute("""CREATE TABLE IF NOT EXISTS incidents (
        fingerprint TEXT PRIMARY KEY, target_id TEXT NOT NULL,
        incident_type TEXT NOT NULL, service TEXT NOT NULL,
        details TEXT NOT NULL, healthy_polls INTEGER NOT NULL DEFAULT 0,
        active INTEGER NOT NULL DEFAULT 1, last_seen REAL NOT NULL
    )""")
    connection.execute("""CREATE TABLE IF NOT EXISTS target_schedule (
        target_id TEXT PRIMARY KEY,
        last_checked REAL NOT NULL
    )""")
    connection.execute("""CREATE TABLE IF NOT EXISTS outbox (
        event_id TEXT PRIMARY KEY,
        payload TEXT NOT NULL,
        created_at REAL NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt_at REAL NOT NULL DEFAULT 0,
        last_error TEXT,
        dead_lettered_at REAL
    )""")
    existing_columns = {
        row[1] for row in connection.execute("PRAGMA table_info(outbox)")
    }
    for name, declaration in (
        ("attempts", "INTEGER NOT NULL DEFAULT 0"),
        ("next_attempt_at", "REAL NOT NULL DEFAULT 0"),
        ("last_error", "TEXT"),
        ("dead_lettered_at", "REAL"),
    ):
        if name not in existing_columns:
            connection.execute(f"ALTER TABLE outbox ADD COLUMN {name} {declaration}")
    return connection


def validate_target(raw: str):
    """Validate target syntax without resolving DNS in the isolated monitor."""
    parsed = urlsplit(raw)
    host = (parsed.hostname or "").rstrip(".").lower()

    if (
        parsed.scheme != "https"
        or not host
        or parsed.username
        or parsed.password
        or parsed.port not in (None, 443)
        or parsed.fragment
    ):
        raise ValueError(
            "Target must be a credential-free HTTPS URL on port 443"
        )

    # Validate IP literals locally. Hostname DNS resolution is deliberately
    # delegated to Squid, which enforces the destination IP restrictions.
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        try:
            ascii_host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("Invalid target hostname") from exc

        labels = ascii_host.split(".")
        host = ascii_host
        if (
            len(ascii_host) > 253
            or len(labels) < 2
            or any(
                not label
                or len(label) > 63
                or not label[0].isalnum()
                or not label[-1].isalnum()
                or any(not (char.isalnum() or char == "-") for char in label)
                for label in labels
            )
        ):
            raise ValueError("Invalid target hostname")
    else:
        if not address.is_global:
            raise ValueError("Target IP must be globally routable")

    return parsed, host


def target_is_due(connection, target, now=None):
    now = time.time() if now is None else float(now)
    interval = max(30, int(target.get("check_interval_seconds") or POLL_SECONDS))
    row = connection.execute(
        "SELECT last_checked FROM target_schedule WHERE target_id=?",
        (str(target["id"]),),
    ).fetchone()
    return row is None or now - float(row["last_checked"]) >= interval


def mark_target_checked(connection, target_id, checked_at=None):
    checked_at = time.time() if checked_at is None else float(checked_at)
    connection.execute(
        """
        INSERT INTO target_schedule(target_id,last_checked) VALUES(?,?)
        ON CONFLICT(target_id) DO UPDATE SET last_checked=excluded.last_checked
        """,
        (str(target_id), checked_at),
    )
    connection.commit()


def fingerprint(target_id: str, kind: str, identity: str) -> str:
    return hashlib.sha256(f"{target_id}|{kind}|{identity}".encode()).hexdigest()[:64]


def queue_event(connection, payload):
    event_id = str(uuid.uuid4())
    connection.execute("INSERT INTO outbox(event_id,payload,created_at) VALUES(?,?,?)",
                       (event_id, json.dumps(payload, separators=(",", ":")), time.time()))
    connection.commit()


def deliver(connection):
    """Deliver durable events without letting a poison event block the outbox."""
    now = time.time()
    rows = connection.execute(
        """
        SELECT event_id, payload, attempts, next_attempt_at
        FROM outbox
        WHERE dead_lettered_at IS NULL
        ORDER BY created_at
        LIMIT 50
        """
    ).fetchall()

    blocked_fingerprints = set()
    for row in rows:
        event_id = row["event_id"]
        attempts = int(row["attempts"] or 0)
        try:
            payload = json.loads(row["payload"])
        except (TypeError, ValueError) as exc:
            connection.execute(
                """
                UPDATE outbox
                SET attempts = attempts + 1,
                    last_error = ?,
                    dead_lettered_at = ?
                WHERE event_id = ?
                """,
                (f"Invalid persisted event payload: {str(exc)[:500]}", time.time(), event_id),
            )
            connection.commit()
            continue

        fingerprint_value = payload.get("fingerprint")
        if fingerprint_value and fingerprint_value in blocked_fingerprints:
            continue
        if float(row["next_attempt_at"] or 0) > now:
            if fingerprint_value:
                blocked_fingerprints.add(fingerprint_value)
            continue

        try:
            response = requests.post(
                f"{API_URL}/incidents/events",
                json=payload,
                headers={
                    "X-Browser-Monitor-Token": TOKEN,
                    "X-Detector-Event-ID": event_id,
                },
                timeout=10,
                allow_redirects=False,
            )
            status_code = int(response.status_code)
            retryable_client_errors = {401, 403, 408, 409, 425, 429}
            if 400 <= status_code < 500 and status_code not in retryable_client_errors:
                message = f"Permanent API rejection (HTTP {status_code})"
                connection.execute(
                    """
                    UPDATE outbox
                    SET attempts = attempts + 1,
                        last_error = ?,
                        dead_lettered_at = ?
                    WHERE event_id = ?
                    """,
                    (message, time.time(), event_id),
                )
                connection.commit()
                log.error("Browser event moved to dead letter: %s (%s)", event_id, message)
                continue

            if not 200 <= status_code < 300:
                raise requests.RequestException(
                    f"Unexpected incident-ingestion response HTTP {status_code}"
                )
            connection.execute("DELETE FROM outbox WHERE event_id=?", (event_id,))
            connection.commit()
        except requests.RequestException as exc:
            if fingerprint_value:
                blocked_fingerprints.add(fingerprint_value)
            next_attempt = attempts + 1
            message = str(exc)[:1000]
            if next_attempt >= 12:
                connection.execute(
                    """
                    UPDATE outbox
                    SET attempts = ?,
                        last_error = ?,
                        dead_lettered_at = ?
                    WHERE event_id = ?
                    """,
                    (next_attempt, message, time.time(), event_id),
                )
                log.error("Browser event exhausted retries and was dead-lettered: %s", event_id)
            else:
                delay = min(300, 2 ** min(next_attempt, 8))
                connection.execute(
                    """
                    UPDATE outbox
                    SET attempts = ?,
                        next_attempt_at = ?,
                        last_error = ?
                    WHERE event_id = ?
                    """,
                    (next_attempt, time.time() + delay, message, event_id),
                )
                log.warning(
                    "Incident delivery deferred: event=%s attempt=%s retry_in=%ss error=%s",
                    event_id, next_attempt, delay, message,
                )
            connection.commit()


def record_active(connection, target, kind, message, page_url, stack=""):
    target_id = str(target["id"])
    first_stack_line = stack.splitlines()[0][:300] if stack.splitlines() else ""
    identity = (message.strip() + "|" + first_stack_line).strip("|")
    fp = fingerprint(target_id, kind, identity)
    now = time.time()
    details = {
        "source": "playwright-browser-monitor",
        "recovery_scope": "browser",
        "browser_event_type": kind,
        "monitoring_target_id": target_id,
        "repository": target["repository"],
        "target_url": target["target_url"],
        "page_url": page_url[:2048],
        "message": message[:MAX_TEXT],
        "stack": stack[:MAX_TEXT],
        "captured_at": now,
    }
    existing = connection.execute(
        "SELECT active FROM incidents WHERE fingerprint=?", (fp,)
    ).fetchone()
    connection.execute("""INSERT INTO incidents
        (fingerprint,target_id,incident_type,service,details,healthy_polls,active,last_seen)
        VALUES(?,?,?,?,?,0,1,?)
        ON CONFLICT(fingerprint) DO UPDATE SET details=excluded.details,
        healthy_polls=0,active=1,last_seen=excluded.last_seen""",
        (fp,target_id,"javascript_runtime_error" if kind=="pageerror" else
         "browser_console_error" if kind=="console" else "browser_navigation_error",
         f"browser:{target['repository']}",
         json.dumps(details),now))
    if not existing or not existing["active"]:
        queue_event(connection, {
            "fingerprint": fp, "state": "active",
            "incident_type": ("javascript_runtime_error" if kind == "pageerror"
                              else "browser_console_error" if kind == "console"
                              else "browser_navigation_error"),
            "service": f"browser:{target['repository']}",
            "endpoint": None, "status_code": None, "severity": "critical" if kind=="pageerror" else "warning",
            "detected_at": now, "details": details,
        })


def finish_poll(connection, target_id, observed):
    rows = connection.execute(
        "SELECT * FROM incidents WHERE target_id=? AND active=1", (target_id,)
    ).fetchall()
    for row in rows:
        if row["fingerprint"] in observed:
            continue
        healthy = row["healthy_polls"] + 1
        if healthy >= RECOVERY_POLLS:
            details = json.loads(row["details"])
            details["resolved_at"] = time.time()
            queue_event(connection, {
                "fingerprint": row["fingerprint"], "state": "resolved",
                "incident_type": row["incident_type"], "service": row["service"],
                "severity": "info", "resolved_at": time.time(), "details": details,
            })
            connection.execute("UPDATE incidents SET active=0,healthy_polls=? WHERE fingerprint=?",
                               (healthy,row["fingerprint"]))
        else:
            connection.execute("UPDATE incidents SET healthy_polls=? WHERE fingerprint=?",
                               (healthy,row["fingerprint"]))
    connection.commit()


def inspect_target(browser, target, connection, host):
    errors = []
    context = browser.new_context(ignore_https_errors=False)
    page = context.new_page()

    # Only the exact registered host is navigable. Chromium uses the isolated
    # egress proxy, which rejects private/reserved destination IPs after DNS.
    # Redirects and subresources to other hosts/schemes are aborted here.
    context.route("**/*", lambda route: route.continue_() if (
        urlsplit(route.request.url).scheme == "https"
        and (urlsplit(route.request.url).hostname or "").lower().rstrip(".") == host
        and urlsplit(route.request.url).port in (None, 443)
    ) else route.abort())

    page.on("pageerror", lambda error: errors.append(("pageerror", str(error), str(error.stack or ""))))
    page.on("console", lambda message: errors.append(("console", message.text, "")) if message.type == "error" else None)
    try:
        page.goto(target["target_url"], wait_until="domcontentloaded", timeout=TIMEOUT_MS)
        page.wait_for_timeout(1000)
    except Exception as exc:
        errors.append(("navigation", str(exc), ""))

    observed = set()
    for kind, message, stack in errors:
        if kind == "pageerror":
            actual_kind = "pageerror"
        elif kind == "console":
            actual_kind = "console"
        else:
            # Navigation failure is operational evidence, not a JS defect.
            actual_kind = "navigation"
        record_active(connection, target, actual_kind, message, page.url, stack)
        first_stack_line = stack.splitlines()[0][:300] if stack.splitlines() else ""
        identity = (message.strip() + "|" + first_stack_line).strip("|")
        observed.add(fingerprint(str(target["id"]), actual_kind, identity))
    context.close()
    finish_poll(connection, str(target["id"]), observed)
    log.info("Checked target %s: %d browser errors", target["id"], len(errors))


def main():
    connection = db()
    session = requests.Session()
    session.headers.update({"Authorization": f"Bearer {TOKEN}", "Accept": "application/json"})
    # API traffic is routed over the private monitor network. External browser
    # traffic is forced through Chromium's explicitly configured egress proxy.
    with sync_playwright() as playwright:
        while True:
            started = time.monotonic()
            try:
                response = session.get(f"{API_URL}/internal/browser-monitor/targets", timeout=10)
                response.raise_for_status()
                targets = response.json()
                for target in targets:
                    if not target_is_due(connection, target):
                        continue
                    try:
                        parsed, host = validate_target(target["target_url"])
                        browser = playwright.chromium.launch(
                            headless=True,
                            proxy={"server": EGRESS_PROXY},
                            args=["--disable-quic", "--disable-features=UseDnsHttpsSvcbAlpn"],
                        )
                        try:
                            inspect_target(browser, target, connection, host)
                        finally:
                            browser.close()
                        mark_target_checked(connection, target["id"])
                    except Exception as exc:
                        log.error("Target %s check failed: %s", target.get("id"), exc)
                deliver(connection)
            except Exception:
                log.exception("Browser monitor poll failed")
            elapsed = time.monotonic() - started
            time.sleep(max(1, POLL_SECONDS - elapsed))


if __name__ == "__main__":
    main()
