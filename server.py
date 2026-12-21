#!/usr/bin/env python3
"""Self-registering VPS monitor over HTTP; Python standard library only."""
import base64, hashlib, hmac, ipaddress, json, os, re, secrets, sqlite3, time, urllib.parse, urllib.request, threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
CONFIG_PATH = Path(os.environ.get("VPSMON_CONFIG", ROOT / "config.json"))
DB_PATH = Path(os.environ.get("VPSMON_DB", ROOT / "vpsmon.sqlite3"))
cfg = json.loads(CONFIG_PATH.read_text())
HOST = cfg.get("host", "0.0.0.0")
PORT = int(cfg.get("port", 8080))
OFFLINE_AFTER = int(cfg.get("offline_after_seconds", 180))
ADMIN_USER = cfg["admin_user"]
ADMIN_PASSWORD = cfg["admin_password"]
ENROLLMENT_KEY = cfg["enrollment_key"]
PAGE_SIZE = 50
# Bounded request workers: avoid creating an unbounded thread per incoming connection.
HTTP_WORKERS = max(16, int(cfg.get("http_workers", 64)))
HTTP_MAX_PENDING = max(HTTP_WORKERS, int(cfg.get("http_max_pending", 2048)))
HTTP_BACKLOG = max(HTTP_MAX_PENDING, int(cfg.get("http_backlog", 2048)))
SQLITE_BUSY_TIMEOUT_MS = max(5000, int(cfg.get("sqlite_busy_timeout_ms", 30000)))
LAST_BLOCK_API_URL = str(cfg.get("last_block_api_url", "http://157.230.45.47:22825/api/1.0")).strip()
LAST_BLOCK_API_KEY = str(cfg.get("last_block_api_key", "")).strip()
LAST_BLOCK_FILE = Path(cfg.get("last_block_file", str(ROOT / "lastBlock.txt")))
LAST_BLOCK_DEFAULT_FROM = str(cfg.get("last_block_from_block", "184846"))
# Blocks are produced about every 15 minutes; poll every minute to detect new blocks promptly without excessive API traffic.
LAST_BLOCK_POLL_SECONDS = max(30, int(cfg.get("last_block_poll_seconds", 60)))
_last_block_value = None
_last_block_checked = 0
_last_block_error = ""
_last_block_lock = threading.Lock()

def get_last_block(force=False):
    """Fetch the latest mining block, caching API calls for 30 seconds."""
    global _last_block_value, _last_block_checked, _last_block_error
    now = time.time()
    if not force and now - _last_block_checked < 30:
        return _last_block_value, _last_block_error
    with _last_block_lock:
        now = time.time()
        if not force and now - _last_block_checked < 30:
            return _last_block_value, _last_block_error
        _last_block_checked = now
        if not LAST_BLOCK_API_KEY:
            _last_block_error = "Chưa cấu hình last_block_api_key trong config.json"
            return _last_block_value, _last_block_error
        from_block = LAST_BLOCK_DEFAULT_FROM
        if not from_block or from_block.strip().lower() == "null":
            from_block = "184846"
        try:
            if LAST_BLOCK_FILE.is_file():
                saved = LAST_BLOCK_FILE.read_text().strip()
                if saved and saved.lower() != "null":
                    from_block = saved
        except OSError:
            pass
        payload = {"method": "getMiningBlocksWithTreasury", "params": {"fromBlockId": str(from_block), "limit": "1"}, "token": LAST_BLOCK_API_KEY}
        try:
            req = urllib.request.Request(LAST_BLOCK_API_URL, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json", "User-Agent": "Custom-VPS-Monitor/1.0"}, method="POST")
            with urllib.request.urlopen(req, timeout=5) as response:
                body = response.read(65536).decode("utf-8", "replace")
            match = re.search(r'"id"\s*:\s*(\d+)', body)
            if not match:
                raise ValueError("API response không chứa trường id dạng số")
            _last_block_value = int(match.group(1))
            _last_block_error = ""
        except Exception as exc:
            _last_block_error = str(exc)[:240]
        return _last_block_value, _last_block_error

def last_block_worker():
    """Poll the mining API in the background once per minute by default, with brief retries on errors."""
    while True:
        for attempt in range(3):
            value, error = get_last_block(force=True)
            if value is not None and not error:
                break
            if attempt < 2:
                time.sleep(10)
        # A new block is expected about every 15 minutes. Poll every 60 seconds by default
        # so new blocks are picked up promptly without repeatedly hammering the API.
        time.sleep(LAST_BLOCK_POLL_SECONDS)

CONFIG_COLUMNS = {
    "cpu_model": "TEXT NOT NULL DEFAULT ''", "cpu_cores": "INTEGER",
    "cpu_usage": "TEXT NOT NULL DEFAULT ''", "ram_total": "TEXT NOT NULL DEFAULT ''",
    "ram_used": "TEXT NOT NULL DEFAULT ''", "os_name": "TEXT NOT NULL DEFAULT ''",
    "disk_total": "TEXT NOT NULL DEFAULT ''", "disk_used": "TEXT NOT NULL DEFAULT ''",
    "uam_uptime": "TEXT NOT NULL DEFAULT ''",
    "uam_processed": "TEXT NOT NULL DEFAULT ''", "uam_logs": "TEXT NOT NULL DEFAULT ''",
    "uam_screenshot": "TEXT NOT NULL DEFAULT ''",
    "uam_mining_status": "TEXT NOT NULL DEFAULT ''",
    "uam_screenshot_processed": "INTEGER NOT NULL DEFAULT 0",
    "uam_logs_has_processed": "INTEGER NOT NULL DEFAULT 0",
    "uam_traffic_zero_since": "INTEGER",
    "uam_traffic_zero_fields": "TEXT NOT NULL DEFAULT ''",
    "network_interface": "TEXT NOT NULL DEFAULT ''",
    "network_inbound": "TEXT NOT NULL DEFAULT ''",
    "network_outbound": "TEXT NOT NULL DEFAULT ''",
    "docker_network": "TEXT NOT NULL DEFAULT ''",
    "uam_links": "TEXT NOT NULL DEFAULT ''"
}

TRAFFIC_SCREENSHOT_LABELS = (
    ("Packets received", re.compile(r"^\s*Packets\s*/\s*Bytes\s+received\s+(\d+)\s*/\s*(\d+)\s*$", re.I)),
    ("Packets sent", re.compile(r"^\s*Packets\s*/\s*Bytes\s+sent\s+(\d+)\s*/\s*(\d+)\s*$", re.I)),
    ("Rx rate / Tx rate", re.compile(r"^\s*Rx\s+rate\s*/\s*Tx\s+rate\s+(\d+)\s*/\s*(\d+)\s*$", re.I)),
)
TRAFFIC_ALERT_THRESHOLD = 1000
TRAFFIC_MIN_UPTIME_SECONDS = 10 * 60

def parse_uam_uptime_seconds(uptime_text):
    """Parse Tmux or Docker uptime in numeric, abbreviated, or human-readable forms."""
    lines = [line.strip() for line in (uptime_text or "").splitlines() if line.strip()]
    units = (
        (r"(\d+(?:\.\d+)?)\s*(?:years?|yrs?|y)(?=\s|$)", 31536000),
        (r"(\d+(?:\.\d+)?)\s*(?:months?|mos?)(?=\s|$)", 2592000),
        (r"(\d+(?:\.\d+)?)\s*(?:weeks?|wks?|w)(?=\s|$)", 604800),
        (r"(\d+(?:\.\d+)?)\s*(?:ngày|ngay|day(?:\(s\))?s?|d)(?=\s|$)", 86400),
        (r"(\d+(?:\.\d+)?)\s*(?:giờ|gio|hours?|hrs?|h)(?=\s|$)", 3600),
        (r"(\d+(?:\.\d+)?)\s*(?:phút|phut|minutes?|mins?|m)(?=\s|$)", 60),
        (r"(\d+(?:\.\d+)?)\s*(?:giây|giay|seconds?|secs?|s)(?=\s|$)", 1),
    )
    parsed_values = []
    for line in lines:
        # Remove instance labels commonly used by the Agent for Tmux and Docker.
        line = re.sub(r"^(?:Docker\s+[^:]+|Tmux\s+UAM)\s*[-:]\s*", "", line, flags=re.I)
        line = re.sub(r"^(?:Up|uptime)\s+", "", line, flags=re.I)
        line = re.sub(r"\b(?:about|around|approximately)\s+", "", line, flags=re.I)
        line = re.sub(r"\b(?:an|a)\s+(?=(?:second|minute|hour|day|week|month|year)s?\b)", "1 ", line, flags=re.I)

        # Clock-style durations: HH:MM:SS or MM:SS.
        clock = re.fullmatch(r"\s*(\d+):(\d{1,2})(?::(\d{1,2}))?\s*", line)
        if clock:
            first, second, third = clock.groups()
            parsed_values.append(int(first) * (3600 if third is not None else 60) + int(second) * (60 if third is not None else 1) + (int(third) if third is not None else 0))
            continue

        total = 0.0
        found = False
        for pattern, multiplier in units:
            for match in re.finditer(pattern, line, re.I):
                total += float(match.group(1)) * multiplier
                found = True
        if found:
            parsed_values.append(int(total))
            continue

        # A bare numeric uptime is interpreted as minutes (matching common
        # Tmux/Docker human-readable uptime displays such as '26 minutes').
        if re.fullmatch(r"\d+(?:\.\d+)?", line):
            parsed_values.append(int(float(line) * 60))
    return max(parsed_values) if parsed_values else None

def parse_uam_session_time_seconds(screenshot):
    """Read the UAM instance session time directly from its screenshot."""
    for line in (screenshot or "").splitlines():
        for cell in re.split(r"[│┃|]", line):
            cell = cell.strip()
            match = re.match(r"^Session\s*time\s+(.+?)\s*$", cell, re.I)
            if not match:
                continue
            value = match.group(1).strip()
            days = 0
            day_match = re.search(r"(\d+)\s*day(?:\(s\))?s?\b", value, re.I)
            if day_match:
                days = int(day_match.group(1))
            clock = re.search(r"(?<!\d)(\d{1,}):([0-5]\d):([0-5]\d)(?!\d)", value)
            if clock:
                hours, minutes, seconds = map(int, clock.groups())
                return days * 86400 + hours * 3600 + minutes * 60 + seconds
            # Also accept session-time values such as "29 minutes" or "26m".
            parsed = parse_uam_uptime_seconds(value)
            if parsed is not None:
                return days * 86400 + parsed
    return None


def parse_uam_traffic_alert(screenshot, uptime_text=None):
    """Alert when any screenshot traffic value is below 1000 after 10m Session time."""
    # Use Session time shown in uam_screenshot as the authoritative UAM uptime.
    # Do not depend on the separate Agent uam_uptime field.
    uptime_seconds = parse_uam_session_time_seconds(screenshot)
    if not screenshot or uptime_seconds is None or uptime_seconds < TRAFFIC_MIN_UPTIME_SECONDS:
        return False, []

    low_fields = []
    labels = (
        (r"Packets\s*/\s*Bytes\s+received", ("Packets received", "Bytes received")),
        (r"Packets\s*/\s*Bytes\s+sent", ("Packets sent", "Bytes sent")),
        (r"Rx\s+rate\s*/\s*Tx\s+rate", ("Rx rate", "Tx rate")),
    )
    for line in screenshot.splitlines():
        # Split the double-width terminal frame into independent cells.
        for cell in re.split(r"[│┃|]", line):
            cell = cell.strip()
            for label_pattern, names in labels:
                match = re.search(
                    label_pattern + r"\s+([\d,]+)\s*/\s*([\d,]+)",
                    cell, re.I
                )
                if match:
                    values = [int(match.group(1).replace(",", "")),
                              int(match.group(2).replace(",", ""))]
                    low_fields.extend(
                        name for name, value in zip(names, values)
                        if value < TRAFFIC_ALERT_THRESHOLD
                    )
                    break
    return bool(low_fields), low_fields

def parse_uam_links(screenshot):
    """Extract Links incoming / outgoing separately for Tmux or each Docker container."""
    screenshot = screenshot or ""
    if not screenshot.strip():
        return ""

    def find_links(section):
        for line in section.splitlines():
            match = re.search(
                r"\bLinks\s+incoming\s*/\s*outgoing\s+([\d,]+)\s*/\s*([\d,]+)\b",
                line, re.I
            )
            if match:
                incoming = match.group(1).replace(",", "")
                outgoing = match.group(2).replace(",", "")
                return f"{incoming} / {outgoing}"
        return None

    # Agent separates Docker screenshots with a stable container-name header.
    docker_sections = re.split(r"(?m)^===== Docker (.+?) =====\s*$", screenshot)
    if len(docker_sections) > 1:
        rows = []
        for index in range(1, len(docker_sections), 2):
            name = docker_sections[index].strip()
            section = docker_sections[index + 1] if index + 1 < len(docker_sections) else ""
            value = find_links(section)
            if value is not None:
                rows.append(f"{name}: {value}")
        return "\n".join(rows)

    value = find_links(screenshot)
    return f"Tmux UAM: {value}" if value is not None else ""

def screenshot_has_processed(screenshot):
    """True only when the screenshot contains a positive numeric Processed block value."""
    for line in (screenshot or "").splitlines():
        match = re.search(r"\bProcessed\s+block\s*[:#]?\s*([\d,]+)\b", line, re.I)
        if match:
            try:
                if int(match.group(1).replace(",", "")) > 0:
                    return True
            except ValueError:
                pass
    return False

def parse_uam_mining_status(screenshot):
    """Extract Mining status even when terminal box-drawing characters prefix the label."""
    for line in (screenshot or "").splitlines():
        # UAM screenshots commonly contain borders such as "││Mining ... Inactive".
        # Search within the line instead of anchoring at its first character.
        match = re.search(r"\bMining\s+(Inactive|Active)\b", line, re.I)
        if match:
            return match.group(1).capitalize()
    return ""

def token_hash(token): return hashlib.sha256(token.encode()).hexdigest()
def db():
    con = sqlite3.connect(DB_PATH, timeout=SQLITE_BUSY_TIMEOUT_MS / 1000, cached_statements=256)
    con.row_factory = sqlite3.Row
    con.execute(f"PRAGMA busy_timeout={SQLITE_BUSY_TIMEOUT_MS}")
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA synchronous=NORMAL")
    # Per-connection cache: keep aggregate memory bounded across HTTP workers.
    con.execute("PRAGMA cache_size=-2000")
    return con

def init_db():
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS agents (
            agent_id TEXT PRIMARY KEY, token_hash TEXT NOT NULL, first_seen INTEGER NOT NULL
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS heartbeats (
            agent_id TEXT PRIMARY KEY REFERENCES agents(agent_id), hostname TEXT NOT NULL DEFAULT '',
            ip TEXT NOT NULL DEFAULT '', received_at INTEGER NOT NULL, uptime_seconds INTEGER,
            load1 TEXT NOT NULL DEFAULT '', memory TEXT NOT NULL DEFAULT '', disk TEXT NOT NULL DEFAULT '',
            uam TEXT NOT NULL DEFAULT 'unknown', cpu_model TEXT NOT NULL DEFAULT '', cpu_cores INTEGER,
            cpu_usage TEXT NOT NULL DEFAULT '', ram_total TEXT NOT NULL DEFAULT '', ram_used TEXT NOT NULL DEFAULT '',
            os_name TEXT NOT NULL DEFAULT '', disk_total TEXT NOT NULL DEFAULT '', disk_used TEXT NOT NULL DEFAULT '',
            uam_threads INTEGER, uam_pbkey TEXT NOT NULL DEFAULT '', uam_terminal TEXT NOT NULL DEFAULT '', uam_version TEXT NOT NULL DEFAULT '', uam_uptime TEXT NOT NULL DEFAULT '', uam_processed TEXT NOT NULL DEFAULT '', uam_logs TEXT NOT NULL DEFAULT '', uam_screenshot TEXT NOT NULL DEFAULT ''
        )""")
        existing = {r["name"] for r in con.execute("PRAGMA table_info(heartbeats)")}
        for name, declaration in CONFIG_COLUMNS.items():
            if name not in existing:
                con.execute(f"ALTER TABLE heartbeats ADD COLUMN {name} {declaration}")
        con.execute("""CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL, event TEXT NOT NULL, at INTEGER NOT NULL
        )""")
        con.execute("""CREATE TABLE IF NOT EXISTS ip_geo_cache (
            ip TEXT PRIMARY KEY, isp TEXT NOT NULL DEFAULT '', org TEXT NOT NULL DEFAULT '',
            country TEXT NOT NULL DEFAULT '', region TEXT NOT NULL DEFAULT '', city TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT '', message TEXT NOT NULL DEFAULT '', checked_at INTEGER NOT NULL
        )""")
        # WAL allows dashboard readers while heartbeat/register writes are committed.
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=NORMAL")
        con.execute("PRAGMA wal_autocheckpoint=1000")
        con.execute("CREATE INDEX IF NOT EXISTS idx_heartbeats_received_at ON heartbeats(received_at DESC)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_heartbeats_ip ON heartbeats(ip)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_events_id_desc ON events(id DESC)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_events_agent_id ON events(agent_id)")

def iso(ts):
    if not ts: return "—"
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

def basic_ok(header):
    if not header or not header.startswith("Basic "): return False
    try: user, password = base64.b64decode(header[6:], validate=True).decode().split(":", 1)
    except Exception: return False
    return hmac.compare_digest(user, ADMIN_USER) and hmac.compare_digest(password, ADMIN_PASSWORD)

class Handler(BaseHTTPRequestHandler):
    server_version = "VPSMonitor/3.0"
    def log_message(self, fmt, *args):
        # Per-heartbeat access logging creates avoidable CPU and disk I/O at scale.
        if self.path.startswith(("/api/register", "/api/heartbeat")):
            return
        if os.environ.get("VPSMON_ACCESS_LOG", "0") == "1":
            print("%s - %s" % (self.client_address[0], fmt % args), flush=False)
    def send_json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body))); self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff"); self.end_headers(); self.wfile.write(body)
    def read_json(self, limit=8192):
        size = int(self.headers.get("Content-Length", "0"))
        if size <= 0 or size > limit: raise ValueError("invalid body size")
        return json.loads(self.rfile.read(size).decode("utf-8"))
    def require_admin(self):
        if basic_ok(self.headers.get("Authorization")): return True
        self.send_response(401); self.send_header("WWW-Authenticate", 'Basic realm="VPS Monitor"')
        self.send_header("Cache-Control", "no-store"); self.end_headers(); return False
    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/api/register":
            if not hmac.compare_digest(self.headers.get("X-Enrollment-Key", ""), ENROLLMENT_KEY):
                self.send_json(401, {"error": "invalid enrollment key"}); return
            try:
                data = self.read_json(); aid = str(data.get("agent_id", ""))
                if len(aid) < 16 or len(aid) > 80 or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for c in aid):
                    self.send_json(400, {"error": "invalid agent_id"}); return
                token = secrets.token_urlsafe(32); now = int(time.time())
                with db() as con:
                    if con.execute("SELECT 1 FROM agents WHERE agent_id=?", (aid,)).fetchone():
                        self.send_json(409, {"error": "agent already registered; preserve its local token file"}); return
                    con.execute("INSERT INTO agents(agent_id,token_hash,first_seen) VALUES(?,?,?)", (aid, token_hash(token), now))
                    con.execute("INSERT INTO events(agent_id,event,at) VALUES(?,?,?)", (aid, "registered", now))
                self.send_json(201, {"ok": True, "agent_id": aid, "token": token})
            except Exception: self.send_json(400, {"error": "invalid registration request"})
            return
        if path in ("/api/delete", "/api/delete-offline-bulk", "/api/delete-selected"):
            if not self.require_admin(): return
            try:
                data = self.read_json()
                with db() as con:
                    now = int(time.time())
                    if path == "/api/delete":
                        aid = str(data.get("id", ""))
                        row = con.execute("SELECT h.received_at AS last_seen FROM agents a LEFT JOIN heartbeats h ON a.agent_id=h.agent_id WHERE a.agent_id=?", (aid,)).fetchone()
                        if not row:
                            self.send_json(404, {"error": "VPS không tồn tại trong database"}); return
                        # A registered agent with no heartbeat is already OFFLINE in /api/status.
                        # Do not make it wait OFFLINE_AFTER seconds based on first_seen.
                        if row["last_seen"] is not None and now - row["last_seen"] <= OFFLINE_AFTER:
                            self.send_json(409, {"error": "VPS vẫn đang ONLINE hoặc vừa gửi heartbeat; hãy tải lại danh sách rồi thử xóa khi OFFLINE"}); return
                        con.execute("DELETE FROM events WHERE agent_id=?", (aid,))
                        con.execute("DELETE FROM heartbeats WHERE agent_id=?", (aid,))
                        con.execute("DELETE FROM agents WHERE agent_id=?", (aid,))
                        self.send_json(200, {"ok": True, "deleted": 1})
                    elif path == "/api/delete-selected":
                        raw_ids = data.get("ids", [])
                        if not isinstance(raw_ids, list) or len(raw_ids) > 5000:
                            self.send_json(400, {"error": "Danh sách VPS không hợp lệ"}); return
                        ids = list(dict.fromkeys(str(x)[:80] for x in raw_ids if x))
                        deleted = []
                        for aid in ids:
                            row = con.execute("SELECT h.received_at AS last_seen FROM agents a LEFT JOIN heartbeats h ON a.agent_id=h.agent_id WHERE a.agent_id=?", (aid,)).fetchone()
                            # Keep deletion eligibility consistent with /api/status: no heartbeat = OFFLINE.
                            if row and (row["last_seen"] is None or now - row["last_seen"] > OFFLINE_AFTER):
                                deleted.append(aid)
                        for offset in range(0, len(deleted), 500):
                            batch = deleted[offset:offset + 500]
                            marks = ",".join("?" for _ in batch)
                            con.execute(f"DELETE FROM events WHERE agent_id IN ({marks})", batch)
                            con.execute(f"DELETE FROM heartbeats WHERE agent_id IN ({marks})", batch)
                            con.execute(f"DELETE FROM agents WHERE agent_id IN ({marks})", batch)
                        self.send_json(200, {"ok": True, "deleted": len(deleted), "skipped": len(ids)-len(deleted)})
                    else:
                        cutoff = now - 86400
                        ids = [r[0] for r in con.execute("SELECT a.agent_id FROM agents a LEFT JOIN heartbeats h ON a.agent_id=h.agent_id WHERE COALESCE(h.received_at,a.first_seen)<=?", (cutoff,)).fetchall()]
                        for offset in range(0, len(ids), 500):
                            batch = ids[offset:offset + 500]
                            marks = ",".join("?" for _ in batch)
                            con.execute(f"DELETE FROM events WHERE agent_id IN ({marks})", batch)
                            con.execute(f"DELETE FROM heartbeats WHERE agent_id IN ({marks})", batch)
                            con.execute(f"DELETE FROM agents WHERE agent_id IN ({marks})", batch)
                        self.send_json(200, {"ok": True, "deleted": len(ids)})
            except Exception: self.send_json(400, {"error": "invalid delete request"})
            return
        if path != "/api/heartbeat": self.send_json(404, {"error": "not found"}); return
        aid = self.headers.get("X-Agent-ID", ""); auth = self.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if size < 0 or size > 262144: self.send_json(413, {"error": "payload too large"}); return
            from urllib.parse import parse_qs
            form = parse_qs(self.rfile.read(size).decode("utf-8"), keep_blank_values=True)
            def val(key, default=""):
                limit = 4096 if key in ("uam_pbkey", "uam_processed") else (2048 if key == "uam_version" else (80000 if key in ("uam_logs", "uam_screenshot") else 512))
                return form.get(key, [default])[0][:limit]
            def integer(key):
                try: return max(0, min(int(val(key, "0")), 10**12))
                except ValueError: return None
            now = int(time.time())
            fields = ["hostname", "ip", "received_at", "uptime_seconds", "load1", "memory", "disk", "uam", "cpu_model", "cpu_cores", "cpu_usage", "ram_total", "ram_used", "os_name", "disk_total", "disk_used", "uam_threads", "uam_pbkey", "uam_terminal", "uam_version", "uam_uptime", "uam_processed", "uam_logs", "uam_screenshot", "network_interface", "network_inbound", "network_outbound", "docker_network", "uam_links"]
            values = [val("hostname"), self.client_address[0], now, integer("uptime"), val("load1"), val("memory"), val("disk"), val("uam", "unknown"), val("cpu_model"), integer("cpu_cores"), val("cpu_usage"), val("ram_total"), val("ram_used"), val("os_name"), val("disk_total"), val("disk_used"), integer("uam_threads"), val("uam_pbkey")[:4096], val("uam_terminal"), val("uam_version")[:2048], val("uam_uptime")[:4096], val("uam_processed")[:4096], val("uam_logs")[:80000], val("uam_screenshot")[:80000], val("network_interface"), val("network_inbound"), val("network_outbound"), val("docker_network")[:4096], parse_uam_links(val("uam_screenshot"))]
            with db() as con:
                agent = con.execute("SELECT token_hash FROM agents WHERE agent_id=?", (aid,)).fetchone()
                if not agent or not hmac.compare_digest(agent["token_hash"], token_hash(token)):
                    self.send_json(401, {"error": "unknown agent or invalid token"}); return
                old = con.execute("SELECT received_at,uam_traffic_zero_since,uam_traffic_zero_fields FROM heartbeats WHERE agent_id=?", (aid,)).fetchone()
                placeholders = ",".join("?" for _ in fields)
                updates = ",".join(f"{f}=excluded.{f}" for f in fields if f != "agent_id")
                con.execute(f"INSERT INTO heartbeats(agent_id,{','.join(fields)}) VALUES(?,{placeholders}) ON CONFLICT(agent_id) DO UPDATE SET {updates}", [aid]+values)
                screenshot = val("uam_screenshot")
                mining_status = parse_uam_mining_status(screenshot)
                # Mining is meaningful only when a fresh screenshot is supplied; clear stale state otherwise.
                con.execute("UPDATE heartbeats SET uam_mining_status=?,uam_screenshot_processed=?,uam_logs_has_processed=? WHERE agent_id=?",
                            (mining_status, 1 if screenshot_has_processed(screenshot) else 0,
                             1 if re.search(r"\bProcessed\s+block\b", val("uam_logs"), re.I) else 0, aid))
                traffic_alert, low_fields = parse_uam_traffic_alert(screenshot, val("uam_uptime"))
                if traffic_alert:
                    con.execute("UPDATE heartbeats SET uam_traffic_zero_since=?,uam_traffic_zero_fields=? WHERE agent_id=?", (now, ", ".join(low_fields), aid))
                else:
                    con.execute("UPDATE heartbeats SET uam_traffic_zero_since=NULL,uam_traffic_zero_fields='' WHERE agent_id=?", (aid,))
                if old is None: con.execute("INSERT INTO events(agent_id,event,at) VALUES(?,?,?)", (aid, "first_heartbeat", now))
                elif now - old["received_at"] > OFFLINE_AFTER: con.execute("INSERT INTO events(agent_id,event,at) VALUES(?,?,?)", (aid, "back_online", now))
            self.send_json(200, {"ok": True, "server_time": now})
        except Exception: self.send_json(400, {"error": "invalid request"})
    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/healthz": self.send_json(200, {"ok": True}); return
        if path not in ("/", "/api/status", "/api/events", "/api/ip-info", "/api/details"):
            self.send_json(404, {"error": "not found"}); return
        if not self.require_admin(): return
        if path == "/api/ip-info":
            params = urllib.parse.parse_qs(urlparse(self.path).query)
            aid = (params.get("id") or [""])[0]
            with db() as con:
                row = con.execute("SELECT ip FROM heartbeats WHERE agent_id=?", (aid,)).fetchone()
                if not row or not row["ip"]:
                    self.send_json(404, {"error": "Chưa có địa chỉ IP của VPS này"}); return
                ip = row["ip"]
                cached = con.execute("SELECT * FROM ip_geo_cache WHERE ip=?", (ip,)).fetchone()
            try:
                parsed_ip = ipaddress.ip_address(ip)
            except ValueError:
                self.send_json(400, {"error": "Địa chỉ IP không hợp lệ"}); return
            if not parsed_ip.is_global:
                self.send_json(200, {"ip": ip, "isp": "—", "org": "—", "country": "IP nội bộ/không công khai", "region": "—", "city": "—", "note": "Không thể tra cứu vị trí địa lý của IP riêng hoặc IP không công khai."}); return
            now = int(time.time())
            if cached and now - cached["checked_at"] < 7 * 86400:
                self.send_json(200, {"ip": ip, "isp": cached["isp"] or "—", "org": cached["org"] or "—", "country": cached["country"] or "—", "region": cached["region"] or "—", "city": cached["city"] or "—", "note": cached["message"] or "Dữ liệu tra cứu IP được lưu cache tối đa 7 ngày."}); return
            try:
                url = "http://ip-api.com/json/" + urllib.parse.quote(ip, safe="") + "?fields=status,message,country,regionName,city,isp,org,query"
                req = urllib.request.Request(url, headers={"User-Agent": "Custom-VPS-Monitor/1.0"})
                with urllib.request.urlopen(req, timeout=5) as response:
                    geo = json.loads(response.read(8192).decode("utf-8"))
                if geo.get("status") != "success":
                    raise RuntimeError(str(geo.get("message", "Không tra cứu được IP")))
                values = (ip, geo.get("isp", ""), geo.get("org", ""), geo.get("country", ""), geo.get("regionName", ""), geo.get("city", ""), "success", "", now)
                with db() as con:
                    con.execute("""INSERT INTO ip_geo_cache(ip,isp,org,country,region,city,status,message,checked_at) VALUES(?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(ip) DO UPDATE SET isp=excluded.isp,org=excluded.org,country=excluded.country,region=excluded.region,city=excluded.city,status=excluded.status,message=excluded.message,checked_at=excluded.checked_at""", values)
                self.send_json(200, {"ip": ip, "isp": geo.get("isp") or "—", "org": geo.get("org") or "—", "country": geo.get("country") or "—", "region": geo.get("regionName") or "—", "city": geo.get("city") or "—", "note": "Thông tin định vị IP từ dịch vụ tra cứu bên thứ ba; vị trí có thể gần đúng."})
            except Exception as exc:
                if cached:
                    self.send_json(200, {"ip": ip, "isp": cached["isp"] or "—", "org": cached["org"] or "—", "country": cached["country"] or "—", "region": cached["region"] or "—", "city": cached["city"] or "—", "note": "Không lấy được dữ liệu mới; đang hiển thị cache cũ. " + str(exc)}); return
                self.send_json(502, {"error": "Không tra cứu được thông tin IP. Kiểm tra kết nối Internet của server hoặc thử lại sau. " + str(exc)}); return
        if path == "/api/details":
            params = urllib.parse.parse_qs(urlparse(self.path).query)
            aid = (params.get("id") or [""])[0]
            if not aid or len(aid) > 80:
                self.send_json(400, {"error": "agent_id không hợp lệ"}); return
            with db() as con:
                row = con.execute("SELECT uam_logs,uam_screenshot FROM heartbeats WHERE agent_id=?", (aid,)).fetchone()
            if not row:
                self.send_json(404, {"error": "Không tìm thấy dữ liệu VPS"}); return
            self.send_json(200, {"uam_logs": row["uam_logs"] or "", "uam_screenshot": row["uam_screenshot"] or ""}); return
        if path == "/api/status":
            now = int(time.time())
            with db() as con:
                rows = con.execute("""SELECT a.agent_id,a.first_seen,h.hostname,h.ip,h.received_at,h.uptime_seconds,h.load1,h.memory,h.disk,h.uam,
                    h.cpu_model,h.cpu_cores,h.cpu_usage,h.ram_total,h.ram_used,h.os_name,h.disk_total,h.disk_used,
                    h.uam_threads,h.uam_pbkey,h.uam_terminal,h.uam_version,h.uam_uptime,h.uam_processed,h.uam_mining_status,h.uam_screenshot_processed,h.uam_logs_has_processed,
                    h.network_interface,h.network_inbound,h.network_outbound,h.docker_network,h.uam_links,h.uam_traffic_zero_since,h.uam_traffic_zero_fields,CASE WHEN COALESCE(h.uam_screenshot, '') <> '' THEN 1 ELSE 0 END AS has_uam_screenshot,COALESCE(g.isp,'') AS isp,COALESCE(g.org,'') AS org
                    FROM agents a LEFT JOIN heartbeats h ON a.agent_id=h.agent_id LEFT JOIN ip_geo_cache g ON g.ip=h.ip ORDER BY COALESCE(h.received_at,a.first_seen) DESC""").fetchall()
            last_block, last_block_error = _last_block_value, _last_block_error
            result = []
            for row in rows:
                r = dict(row); last = r["received_at"] or r["first_seen"]
                status = "ONLINE" if r["received_at"] and now-last <= OFFLINE_AFTER else "OFFLINE"
                result.append({"id":r["agent_id"],"status":status,"last_seen":iso(r["received_at"]),"seconds_ago":now-last if last else None,
                    "hostname":r["hostname"] or "","ip":r["ip"] or "","uptime_seconds":r["uptime_seconds"],
                    "load1":r["load1"] or "","memory":r["memory"] or "","disk":r["disk"] or "","uam":r["uam"] or "unknown",
                    "cpu_model":r["cpu_model"] or "","cpu_cores":r["cpu_cores"],"cpu_usage":r["cpu_usage"] or "",
                    "ram_total":r["ram_total"] or "","ram_used":r["ram_used"] or "","os_name":r["os_name"] or "",
                    "disk_total":r["disk_total"] or "","disk_used":r["disk_used"] or "",
                    "uam_threads":r["uam_threads"],"uam_pbkey":r["uam_pbkey"] or "","uam_terminal":r["uam_terminal"] or "","uam_version":r["uam_version"] or "","uam_uptime":r["uam_uptime"] or "","uam_processed":r["uam_processed"] or "","uam_mining_status":r["uam_mining_status"] or "","uam_screenshot_processed":bool(r["uam_screenshot_processed"]),"uam_logs_has_processed":bool(r["uam_logs_has_processed"]),"network_interface":r["network_interface"] or "","network_inbound":r["network_inbound"] or "","network_outbound":r["network_outbound"] or "","docker_network":r["docker_network"] or "","uam_links":r["uam_links"] or "","has_uam_screenshot":bool(r["has_uam_screenshot"]),"uam_traffic_zero_since":r["uam_traffic_zero_since"],"uam_traffic_zero_fields":r["uam_traffic_zero_fields"] or "","uam_traffic_blocked":bool(r["uam_traffic_zero_since"]),"uam_traffic_zero_minutes":max(0,(now-r["uam_traffic_zero_since"])//60) if r["uam_traffic_zero_since"] else 0,"isp":r["isp"] or "","org":r["org"] or ""})
            self.send_json(200, {"total":len(result),"online":sum(x["status"]=="ONLINE" for x in result),
                "offline":sum(x["status"]=="OFFLINE" for x in result),"last_block":last_block,"last_block_error":last_block_error,"servers":result}); return
        if path == "/api/events":
            with db() as con: rows = con.execute("SELECT agent_id,event,at FROM events ORDER BY id DESC LIMIT 100").fetchall()
            self.send_json(200, [dict(r, at=iso(r["at"])) for r in rows]); return
        html = r'''<!doctype html><html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>VPS Monitor</title><style>
:root{color-scheme:light}body{font:14px system-ui,Arial;margin:22px;background:#f5f7fa;color:#172033}h1{margin:0 0 5px}.muted{color:#667085}.cards{display:flex;gap:12px;flex-wrap:wrap;margin:18px 0}.card{background:white;padding:15px 19px;border-radius:10px;min-width:110px;box-shadow:0 1px 4px #0001}.num{font-size:28px;font-weight:700}.wrap{overflow:auto;background:white;border-radius:10px;box-shadow:0 1px 4px #0001}table{border-collapse:collapse;width:100%;min-width:850px}th,td{text-align:left;padding:10px 12px;border-bottom:1px solid #e8ecf2;white-space:nowrap}th{background:#edf1f7;position:sticky;top:0}.sort-header{border:0;background:transparent;padding:0;margin:0;font:inherit;font-weight:700;color:inherit;cursor:pointer;white-space:nowrap}.sort-header:hover{text-decoration:underline}.sort-header span{color:#475467;margin-left:4px}.online{color:#137547;font-weight:700}.offline{color:#c02626;font-weight:700}.pill{padding:3px 8px;border-radius:99px;background:#e8f7ef}.pill.offline{background:#ffeded}.inactive-label{display:inline-block;color:#b42318;background:#ffeded;border:1px solid #fecdca;border-radius:6px;padding:2px 6px;font-weight:800}.tabs{display:flex;gap:8px;flex-wrap:wrap;margin:14px 0}.btn{border:1px solid #d0d5dd;border-radius:7px;background:#fff;padding:8px 12px;cursor:pointer;color:#172033}.btn.active{background:#1d2939;color:white;border-color:#1d2939}.btn.danger{background:#b42318;color:white;border-color:#b42318}.btn:disabled{opacity:.45;cursor:not-allowed}.small{padding:5px 8px;font-size:12px}.pagination{display:flex;gap:10px;align-items:center;justify-content:flex-end;padding:12px;background:#fff}.actions{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:10px 0}.empty{text-align:center;padding:24px;color:#667085}.modal-back{display:none;position:fixed;inset:0;background:#10182899;z-index:10;align-items:center;justify-content:center;padding:16px}.modal-back.show{display:flex}.modal{background:#fff;border-radius:12px;padding:20px;width:min(560px,100%);max-height:85vh;overflow:auto;box-shadow:0 10px 40px #0003}.modal-head{display:flex;justify-content:space-between;gap:10px;align-items:center}.modal h2{font-size:18px;margin:0}.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin-top:16px}.metric{border:1px solid #e4e7ec;border-radius:9px;padding:12px;min-width:0}.metric-label{font-size:12px;color:#667085}.metric-value{font-weight:700;margin:5px 0;overflow-wrap:anywhere;white-space:pre-line}.log-card{grid-column:span 1;min-width:0}.log-pre{white-space:pre-wrap;overflow-wrap:anywhere;max-height:55vh;overflow:auto;margin:8px 0 0;font:12px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace}#modalBack.screenshot-mode .modal{width:min(1800px,96vw);max-width:96vw;max-height:94vh;padding:18px}#modalBack.screenshot-mode .grid{margin-top:10px}#modalBack.screenshot-mode .metric{overflow:hidden}#modalBack.screenshot-mode .log-pre{white-space:pre;overflow:auto;max-width:100%;max-height:calc(88vh - 120px);font:12px/1.35 ui-monospace,SFMono-Regular,Consolas,monospace;tab-size:4}.bar{height:7px;border-radius:8px;background:#eaecf0;overflow:hidden;margin-top:8px}.bar span{display:block;height:100%;background:#12b76a;width:0}.bar.warn span{background:#f79009}.bar.high span{background:#f04438}.note{margin-top:14px;color:#667085;font-size:12px}@media(min-width:900px){.log-card{grid-column:span 1}}@media(max-width:600px){body{margin:12px}.grid{grid-template-columns:1fr}.num{font-size:24px}}
</style></head><body>
<h1>VPS Monitor</h1><div class="muted">Tự đăng ký VPS · Làm mới mỗi 15 giây · Thời gian UTC</div>
<div class="cards" id="summaryCards"><div class="card">VPS<div class="num" id="total">—</div></div><div class="card">Online<div class="num online" id="online">—</div></div><div class="card">Offline<div class="num offline" id="offline">—</div></div><div class="card">CPU Core<div class="num" id="onlineCpuCores">—</div><div class="muted" id="onlineCpuCoresNote">VPS online</div></div><div class="card">RAM<div class="num" id="onlineRamTotal">—</div><div class="muted" id="onlineRamTotalNote">VPS online</div></div><div class="card">Disk /<div class="num" id="onlineDiskTotal">—</div><div class="muted" id="onlineDiskTotalNote">VPS online</div></div><div class="card">Traffic In (RX)<div class="num" id="onlineTrafficIn">—</div><div class="muted" id="onlineTrafficInNote">VPS online</div></div><div class="card">Traffic Out (TX)<div class="num" id="onlineTrafficOut">—</div><div class="muted" id="onlineTrafficOutNote">VPS online</div></div><div class="card">UAM Online<div class="num" id="onlineUamTotal">—</div><div class="muted">Total Threads của VPS online</div></div><div class="card">UAM Active<div class="num online" id="uamActiveTotal">—</div><div class="muted">Processed block đang hoạt động</div></div><div class="card">UAM Inactive<div class="num offline" id="uamInactiveTotal">—</div><div class="muted">Processed block không có giá trị</div></div><div class="card">UAM Tmux Online<div class="num" id="onlineTmuxTotal">—</div></div><div class="card">UAM Docker Online<div class="num" id="onlineDockerTotal">—</div></div><div class="card">Last Block<div class="num" id="lastBlock">—</div><div class="muted" id="lastBlockNote">Đang tải…</div></div></div>
<div class="tabs"><button class="btn active" data-tab="all">Tất cả (<span id="allCount">0</span>)</button><button class="btn" data-tab="online">Online (<span id="onlineCount">0</span>)</button><button class="btn" data-tab="offline">Offline (<span id="offlineCount">0</span>)</button><button class="btn" data-tab="no-terminal">Không có Terminal (<span id="noTerminalCount">0</span>)</button><button class="btn" data-tab="alerts">Cảnh báo tài nguyên &gt;95% (<span id="alertsCount">0</span>)</button><button class="btn" data-tab="missing-block">Block thiếu ≥10 (<span id="missingBlockCount">0</span>)</button><button class="btn" data-tab="traffic-blocked">Traffic UAM bị chặn (<span id="trafficBlockedCount">0</span>)</button></div>
<div class="actions"><label for="ipSearch"><b>Tìm kiếm:</b></label><input id="ipSearch" class="btn" type="search" placeholder="Tìm theo VPS ID, IP, PBKey, ISP hoặc Terminal" autocomplete="off"><label for="ispFilter"><b>ISP:</b></label><select id="ispFilter" class="btn"><option value="all">Tất cả ISP</option></select><label for="terminalFilter"><b>Terminal:</b></label><select id="terminalFilter" class="btn"><option value="all">Tất cả Terminal</option><option value="tmux">Tmux UAM</option><option value="docker">Docker UAM</option></select><label for="pbkeyFilter"><b>PBKey:</b></label><select id="pbkeyFilter" class="btn"><option value="all">Tất cả PBKey</option></select><label for="processedFilter"><b>Processed block:</b></label><select id="processedFilter" class="btn"><option value="all">Tất cả trạng thái</option><option value="active">Active</option><option value="inactive">Inactive (Pending)</option><option value="frozen">Inactive (Frozen)</option></select><button class="btn danger" id="deleteIspOffline">Xóa VPS offline theo ISP đang chọn</button></div>
<div class="actions"><button class="btn danger" id="deleteSelected">Xóa VPS offline đã chọn (0)</button><button class="btn" id="selectVisibleOffline">Chọn VPS offline trên trang</button><button class="btn" id="clearSelected">Bỏ chọn</button><button class="btn danger" id="bulkDelete">Xóa VPS offline từ 24 tiếng trở lên</button><span class="muted" id="bulkHint">Chỉ xóa VPS offline ít nhất 24 giờ.</span></div>
<div class="wrap"><table><thead><tr><th>Chọn</th><th>IP</th><th>ISP / Nhà cung cấp</th><th>Trạng thái</th><th>Last seen</th><th>Offline bao lâu</th><th>Uptime</th><th>Total Threads</th><th>Terminal</th><th><button type="button" id="sortUamUptime" class="sort-header" title="Bấm lần 1: tăng dần; lần 2: giảm dần; lần 3: tắt sắp xếp cột này">Processed block UAM <span id="uamSortIndicator">↕</span></button></th><th><button type="button" id="sortLinksIn" class="sort-header" title="Bấm lần 1: tăng dần; lần 2: giảm dần; lần 3: tắt sắp xếp cột này">Links In / Out <span id="linksInSortIndicator">↕</span></button></th><th><button type="button" id="sortMissingBlock" class="sort-header" title="Bấm lần 1: tăng dần; lần 2: giảm dần; lần 3: tắt sắp xếp cột này">Missing Block <span id="missingBlockSortIndicator">↕</span></button></th><th>CPU load</th><th>RAM</th><th>Disk /</th><th>Thông tin UAM</th><th>UAM logs</th><th>UAM screenshot</th><th>Cấu hình</th><th>Thao tác</th></tr></thead><tbody id="rows"><tr><td colspan="20" class="empty">Đang tải…</td></tr></tbody></table></div>
<div class="pagination"><span id="pageInfo" class="muted">Trang 1/1</span><button class="btn" id="prev">Trước</button><button class="btn" id="next">Sau</button></div><p class="muted" id="updated"></p>
<div class="modal-back" id="modalBack" role="dialog" aria-modal="true" aria-labelledby="modalTitle"><div class="modal"><div class="modal-head"><h2 id="modalTitle">Cấu hình VPS</h2><button class="btn" id="closeModal">Đóng</button></div><div class="muted" id="modalSubtitle"></div><div class="grid" id="configGrid"></div><div class="note" id="modalNote">Thông số được agent gửi định kỳ. Mức CPU là mẫu đo gần nhất; RAM và disk là mức sử dụng tại thời điểm heartbeat.</div></div></div>
<script>
const PAGE_SIZE=50;let allServers=[],tab='all',page=1,uamUptimeSort='none',missingBlockSort='none',linksInSort='none',sortPriority=[],selectedIds=new Set(),ispLookupQueue=[],ispLookupRunning=false,ispLookupQueued=new Set();
function esc(x){return String(x??'—').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function dur(s){if(s==null)return '—';s=Math.max(0,Math.floor(s));let d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);return d+'d '+h+'h '+m+'m';}
function offlineDur(s){if(s==null)return 'Chưa phản hồi';if(s<=OFFLINE_AFTER)return '—';let m=Math.floor(s/60);return m<60?m+' phút':Math.floor(m/60)+' giờ '+m%60+' phút';}
function terminalText(s){return String(s.uam_terminal||'').toLowerCase();}
function hasTmux(s){return terminalText(s).includes('tmux uam');}
function hasDocker(s){return terminalText(s).includes('docker uam');}
function hasTerminal(s){return hasTmux(s)||hasDocker(s);}
function isHighUsage(s){return [s.cpu_usage,s.memory,s.disk].some(v=>{const p=parsePct(v);return p!==null&&p>95;});}
function ispKey(value){let x=String(value||'').toLowerCase().normalize('NFKD').replace(/[\u0300-\u036f]/g,'').replace(/&/g,' and ').replace(/[^a-z0-9]+/g,' ').trim();x=x.replace(/\b( llc| inc| incorporated| ltd| limited| corp| corporation| company| co| gmbh| sarl| pte| plc)\b/g,' ').replace(/\s+/g,' ').trim();return x.replace(/\s+/g,'');}
function pbkeyValues(s){return [...new Set(String(s.uam_pbkey||'').split('\n').map(x=>{const m=x.match(/^[^:]+:\s*(.*)$/);return (m?m[1]:x).trim();}).filter(x=>x&& !/không đọc được|không có pbkey|^—$|^-$|^n\/a$/i.test(x)))];}
function processedStatus(s){if(!hasTerminal(s))return 'none';return blockRows(s).some(x=>x.status==='active')?'active':'inactive';}
function uptimeSecondsForLine(s,line){
 const raw=uptimeForLine(s,line);if(!raw||raw==='—')return null;
 let text=String(raw).toLowerCase().trim().replace(/^up\s+/,'').replace(/[(),]/g,' ').replace(/\s+/g,' ');
 // Docker human-readable durations: 'About an hour', '2 hours', 'Less than a second', etc.
 if(/less than a second|a few seconds|under a second/.test(text))return 0;
 text=text.replace(/\babout\s+/g,'').replace(/\baround\s+/g,'').replace(/\bapproximately\s+/g,'');
 text=text.replace(/\ban\s+(?=(?:second|minute|hour|day|week|month|year)s?\b)/g,'1 ').replace(/\ba\s+(?=(?:second|minute|hour|day|week|month|year)s?\b)/g,'1 ');
 const units=[
  {re:/(\d+(?:\.\d+)?)\s*(?:years?|yrs?|y)(?=\s|$)/g,f:31536000},
  {re:/(\d+(?:\.\d+)?)\s*(?:months?|mos?)(?=\s|$)/g,f:2592000},
  {re:/(\d+(?:\.\d+)?)\s*(?:weeks?|wks?|w)(?=\s|$)/g,f:604800},
  {re:/(\d+(?:\.\d+)?)\s*(?:ngày|ngay|day(?:\(s\))?s?|d)(?=\s|$)/g,f:86400},
  {re:/(\d+(?:\.\d+)?)\s*(?:giờ|gio|hours?|hrs?|h)(?=\s|$)/g,f:3600},
  {re:/(\d+(?:\.\d+)?)\s*(?:phút|phut|minutes?|mins?|m)(?=\s|$)/g,f:60},
  {re:/(\d+(?:\.\d+)?)\s*(?:giây|giay|seconds?|secs?|s)(?=\s|$)/g,f:1}
 ];
 let total=0,found=false;for(const unit of units){let m;while((m=unit.re.exec(text))!==null){total+=Number(m[1])*unit.f;found=true;}}
 return found&&Number.isFinite(total)?Math.floor(total):null;
}
function uamHasScreenshot(s){return !!s.has_uam_screenshot;}
function uamHasProcessed(s){return uamHasScreenshot(s)?(!!s.uam_screenshot_processed||!!s.uam_logs_has_processed):!!s.uam_logs_has_processed;}
function uamIsFrozen(s){return uamHasScreenshot(s)&&/^inactive$/i.test(String(s.uam_mining_status||'').trim());}
function blockRows(s){const last=Number.parseInt(window.currentLastBlock,10);if(!hasTerminal(s))return [{label:'Không phát hiện',missing:null,status:'none'}];let raw=String(s.uam_processed||'').split('\n').map(x=>x.trim()).filter(Boolean);if(!raw.length||raw.every(x=>/^Không có Processed block UAM$/i.test(x))){raw=[];if(hasTmux(s))raw.push('Tmux UAM - Inactive');if(hasDocker(s)){const names=[...String(s.uam_uptime||'').split('\n'),...String(s.uam_pbkey||'').split('\n')].map(x=>{const m=x.match(/^Docker\s+([^:]+):/i);return m?m[1]:''}).filter(Boolean);for(const name of [...new Set(names)])raw.push(name+' - Inactive');if(!names.length)raw.push('Docker UAM - Inactive');}}return raw.map(line=>{const parts=line.split(/\s+-\s+/),label=(parts[0]||'').replace(/^Docker\s+/i,'').trim(),block=processedBlockNumber(line),difference=block!==null&&Number.isFinite(last)?last-block:null,uptime=uptimeSecondsForLine(s,line);let status='pending';if(uptime!==null&&uptime>=86400&&block!==null){status=uamIsFrozen(s)?'frozen':'active';}return {label,missing:difference!==null&&difference>=0?difference:null,block,status};});}
function hasInactiveBlock(s){return hasTerminal(s)&&blockRows(s).some(x=>x.status==='pending'||x.status==='frozen');}
function hasFrozenBlock(s){return hasTerminal(s)&&blockRows(s).some(x=>x.status==='frozen');}
function hasMissingBlock(s){return blockRows(s).some(x=>x.missing!==null&&x.missing>=10);}
function uamUptimeSortValue(s){const values=processedLines(s).map(line=>uptimeSecondsForLine(s,line)).filter(v=>v!==null&&Number.isFinite(v));return values.length?Math.max(...values):null;}
function missingBlockSortValue(s){const values=blockRows(s).map(row=>row.missing).filter(v=>v!==null&&Number.isFinite(v)&&v>=0);return values.length?Math.max(...values):null;}
function linksInSortValue(s){const values=String(s.uam_links||'').split('\n').map(line=>{const m=line.match(/:\s*([\d,]+)\s*\//);return m?Number(m[1].replace(/,/g,'')):null;}).filter(v=>v!==null&&Number.isFinite(v));return values.length?Math.max(...values):null;}
function missingCell(s){const rows=blockRows(s);if(rows.length===1&&rows[0].label==='Không phát hiện')return '<span>Không phát hiện</span>';const html=rows.map(r=>{const hideZero=(/^uam_1$/i.test(r.label)||/^Tmux UAM$/i.test(r.label))&&r.missing===0;return `<span style="display:block;white-space:nowrap;${r.status==='inactive'||(r.missing!==null&&r.missing>=10)?'color:#c00;font-weight:700':''}">${esc(r.label)}${r.status==='inactive'?' · Inactive':r.missing===null||hideZero?'':' - '+r.missing}</span>`;}).join('');if(rows.length>5)return `<button class="btn small" data-missing="${esc(s.id)}">Xem ${rows.length} mục</button>`;return html;}
function currentList(){const isp=document.getElementById('ispFilter')?.value||'all',term=document.getElementById('terminalFilter')?.value||'all',pbkey=document.getElementById('pbkeyFilter')?.value||'all',processed=document.getElementById('processedFilter')?.value||'all',query=(document.getElementById('ipSearch')?.value||'').trim().toLowerCase();return allServers.filter(s=>{const tabMatch=tab==='all'||(tab==='online'&&s.status==='ONLINE')||(tab==='offline'&&s.status==='OFFLINE')||(tab==='no-terminal'&&!hasTerminal(s))||(tab==='alerts'&&isHighUsage(s))||(tab==='missing-block'&&hasMissingBlock(s))||(tab==='traffic-blocked'&&s.uam_traffic_blocked);const ispMatch=isp==='all'?true:isp==='unknown'?!s.isp:ispKey(s.isp)===isp;const termMatch=term==='all'||(term==='tmux'&&hasTmux(s))||(term==='docker'&&hasDocker(s));const pbkeyMatch=pbkey==='all'||pbkeyValues(s).some(x=>x===pbkey);const states=blockRows(s).map(x=>x.status);const processedMatch=processed==='all'||(processed==='inactive'&&states.includes('pending'))||(processed==='frozen'&&states.includes('frozen'))||(processed==='active'&&states.includes('active'));const haystack=[s.id,s.ip,s.uam_pbkey,s.isp,s.org,s.uam_terminal].map(v=>String(v||'')).join(' ').toLowerCase();const searchMatch=!query||haystack.includes(query);return tabMatch&&ispMatch&&termMatch&&pbkeyMatch&&processedMatch&&searchMatch;}).sort((a,b)=>{for(const sortMode of sortPriority){const direction=sortMode==='links'?linksInSort:sortMode==='missing'?missingBlockSort:uamUptimeSort;if(direction==='none')continue;const av=sortMode==='links'?linksInSortValue(a):sortMode==='missing'?missingBlockSortValue(a):uamUptimeSortValue(a),bv=sortMode==='links'?linksInSortValue(b):sortMode==='missing'?missingBlockSortValue(b):uamUptimeSortValue(b);if(av===null&&bv===null)continue;if(av===null)return 1;if(bv===null)return -1;if(av!==bv)return direction==='asc'?av-bv:bv-av;}return 0;});}
function populateIspFilter(){const sel=document.getElementById('ispFilter'),old=sel.value,groups=new Map();for(const s of allServers){const name=(s.isp||'').trim();if(!name)continue;const key=ispKey(name);if(!groups.has(key))groups.set(key,name);}const entries=[...groups.entries()].sort((a,b)=>a[1].localeCompare(b[1]));sel.innerHTML='<option value="all">Tất cả ISP</option>'+entries.map(([k,n])=>`<option value="${esc(k)}">${esc(n)}</option>`).join('')+'<option value="unknown">Chưa xác định ISP</option>';if(old==='all'||entries.some(([k])=>k===old)||old==='unknown')sel.value=old;else sel.value='all';}
function pbkeyOnlineCounts(key){const counts={tmuxActive:0,tmuxInactive:0,dockerActive:0,dockerInactive:0};for(const s of allServers){if(s.status!=='ONLINE')continue;for(const row of blockRows(s)){if(row.status!=='active'&&row.status!=='pending'&&row.status!=='frozen')continue;const line=/^Tmux UAM$/i.test(row.label)?'Tmux UAM - status':`${row.label} - status`;if(pbkeyForLine(s,line)!==key)continue;if(/^Tmux UAM$/i.test(row.label)){if(row.status==='active')counts.tmuxActive++;else counts.tmuxInactive++;}else if(hasDocker(s)){if(row.status==='active')counts.dockerActive++;else counts.dockerInactive++;}}}counts.tmux=counts.tmuxActive+counts.tmuxInactive;counts.docker=counts.dockerActive+counts.dockerInactive;counts.total=counts.tmux+counts.docker;return counts;}
function populatePbkeyFilter(){const sel=document.getElementById('pbkeyFilter'),old=sel.value,keys=[...new Set(allServers.flatMap(pbkeyValues))].map(k=>({key:k,counts:pbkeyOnlineCounts(k)})).sort((a,b)=>b.counts.total-a.counts.total||a.key.localeCompare(b.key));const boldNum=n=>String(n);sel.innerHTML='<option value="all">Tất cả PBKey</option>'+keys.map(({key:k,counts:c})=>{const parts=[];const statusCounts=(active,inactive)=>[active>0?`🟢(${boldNum(active)})`:null,inactive>0?`🔴(${boldNum(inactive)})`:null].filter(Boolean).join(' ');if(c.tmux>0)parts.push(`${statusCounts(c.tmuxActive,c.tmuxInactive)} UAM Tmux Online`);if(c.docker>0)parts.push(`${statusCounts(c.dockerActive,c.dockerInactive)} UAM Docker Online`);const activeTotal=c.tmuxActive+c.dockerActive,inactiveTotal=c.tmuxInactive+c.dockerInactive,totalParts=[activeTotal>0?`🟢 ${boldNum(activeTotal)}`:null,inactiveTotal>0?`🔴 ${boldNum(inactiveTotal)}`:null].filter(Boolean);const countLabel=c.total>0?` [${parts.join(' - ')} (Total: ${totalParts.join(' + ')} = ${boldNum(c.total)})]`:'';return `<option value="${esc(k)}">${esc(k)}${countLabel}</option>`;}).join('');sel.value=keys.some(x=>x.key===old)?old:'all';}
function parseCapacityBytes(value){const m=String(value??'').trim().replace(/,/g,'').match(/([0-9]+(?:\.[0-9]+)?)\s*(bytes?|[kmgtpe]?i?b?|[kmgtpe])?\b/i);if(!m)return null;const n=Number(m[1]),unit=(m[2]||'').toUpperCase();if(!Number.isFinite(n)||n<0)return null;const powers={'':0,'B':0,'BYTE':0,'BYTES':0,'K':1,'KB':1,'KIB':1,'M':2,'MB':2,'MIB':2,'G':3,'GB':3,'GIB':3,'T':4,'TB':4,'TIB':4,'P':5,'PB':5,'PIB':5,'E':6,'EB':6,'EIB':6};if(!(unit in powers))return null;return n*Math.pow(1024,powers[unit]);}
function formatCapacity(bytes){if(bytes===null||!Number.isFinite(bytes))return '—';const gib=bytes/Math.pow(1024,3);if(gib>=1024)return (gib/1024).toFixed(2).replace(/\.?0+$/,'')+' TiB';return gib.toFixed(2).replace(/\.?0+$/,'')+' GiB';}
function parseNetworkRateMbps(value){const text=String(value??'').trim();if(!text)return null;const matches=[...text.matchAll(/([0-9]+(?:\.[0-9]+)?)\s*(Gbps|Gbit\/s|Mbps|Mbit\/s|Kbps|Kbit\/s|MB\/s|MiB\/s|KB\/s|KiB\/s|GB\/s|GiB\/s|B\/s)\b/ig)];if(!matches.length)return null;const priority={gbps:1,'gbit/s':1,mbps:2,'mbit/s':2,'mb/s':3,'mib/s':3,kbps:4,'kbit/s':4,'kb/s':5,'kib/s':5,'gb/s':1,'gib/s':1,'b/s':6};matches.sort((a,b)=>(priority[a[2].toLowerCase()]||99)-(priority[b[2].toLowerCase()]||99));const m=matches[0],n=Number(m[1]),u=m[2].toLowerCase();if(!Number.isFinite(n)||n<0)return null;const factors={gbps:1000,'gbit/s':1000,'gb/s':8000,'gib/s':8192,mbps:1,'mbit/s':1,'mb/s':8,'mib/s':8.388608,kbps:0.001,'kbit/s':0.001,'kb/s':0.008,'kib/s':0.008192,'b/s':0.000008};return n*factors[u];}
function formatNetworkRate(mbps){if(!Number.isFinite(mbps))return '—';if(mbps>=1000)return (mbps/1000).toFixed(2).replace(/\.?0+$/,'')+' Gbps';if(mbps>=1)return mbps.toFixed(2).replace(/\.?0+$/,'')+' Mbps';return (mbps*1000).toFixed(2).replace(/\.?0+$/,'')+' Kbps';}
function renderOnlineHardwareSummary(online){const cores=online.reduce((sum,s)=>sum+(Number.isFinite(Number(s.cpu_cores))&&Number(s.cpu_cores)>0?Number(s.cpu_cores):0),0);const ramValues=online.map(s=>parseCapacityBytes(s.ram_total)).filter(v=>v!==null);const diskValues=online.map(s=>parseCapacityBytes(s.disk_total)).filter(v=>v!==null);const inbound=online.map(s=>parseNetworkRateMbps(s.network_inbound)).filter(v=>v!==null);const outbound=online.map(s=>parseNetworkRateMbps(s.network_outbound)).filter(v=>v!==null);document.getElementById('onlineCpuCores').textContent=cores.toLocaleString();document.getElementById('onlineCpuCoresNote').textContent=`${online.filter(s=>Number(s.cpu_cores)>0).length}/${online.length} VPS có dữ liệu`;document.getElementById('onlineRamTotal').textContent=formatCapacity(ramValues.reduce((a,b)=>a+b,0));document.getElementById('onlineRamTotalNote').textContent=`${ramValues.length}/${online.length} VPS có dữ liệu`;document.getElementById('onlineDiskTotal').textContent=formatCapacity(diskValues.reduce((a,b)=>a+b,0));document.getElementById('onlineDiskTotalNote').textContent=`${diskValues.length}/${online.length} VPS có dữ liệu`;document.getElementById('onlineTrafficIn').textContent=formatNetworkRate(inbound.reduce((a,b)=>a+b,0));document.getElementById('onlineTrafficInNote').textContent=`${inbound.length}/${online.length} VPS có dữ liệu`;document.getElementById('onlineTrafficOut').textContent=formatNetworkRate(outbound.reduce((a,b)=>a+b,0));document.getElementById('onlineTrafficOutNote').textContent=`${outbound.length}/${online.length} VPS có dữ liệu`; }
function renderUamSummary(){const online=allServers.filter(s=>s.status==='ONLINE');renderOnlineHardwareSummary(online);const total=online.reduce((sum,s)=>sum+Math.max(0,Number.parseInt(s.uam_threads,10)||0),0);let tmux=0,docker=0,activeBlocks=0,inactiveBlocks=0;for(const s of online){const threads=Math.max(0,Number.parseInt(s.uam_threads,10)||0);if(hasTmux(s))tmux+=1;if(hasDocker(s))docker+=Math.max(0,threads-(hasTmux(s)?1:0));if(hasTerminal(s)){for(const block of blockRows(s)){if(block.status==='pending'||block.status==='frozen')inactiveBlocks++;else if(block.status==='active')activeBlocks++;}}}document.getElementById('onlineUamTotal').textContent=total;document.getElementById('uamActiveTotal').textContent=activeBlocks;document.getElementById('uamInactiveTotal').textContent=inactiveBlocks;document.getElementById('onlineTmuxTotal').textContent=tmux;document.getElementById('onlineDockerTotal').textContent=docker;const groups=new Map();for(const s of online){const raw=(s.isp||'').trim(),key=ispKey(raw)||'unknown',name=raw||'Chưa xác định ISP';if(!groups.has(key))groups.set(key,{name,count:0});groups.get(key).count+=Math.max(0,Number.parseInt(s.uam_threads,10)||0);if(name.length<groups.get(key).name.length&&raw)groups.get(key).name=name;}const cards=[...groups.values()].sort((a,b)=>a.name.localeCompare(b.name)).map(({name,count})=>`<div class="card" data-isp-uam-card="1">UAM Online · ${esc(name)}<div class="num">${count}</div><div class="muted">Total Threads</div></div>`).join('');document.querySelectorAll('[data-isp-uam-card]').forEach(el=>el.remove());document.getElementById('summaryCards').insertAdjacentHTML('beforeend',cards);}
function queueIspLookups(){for(const s of allServers){if(s.ip&&!s.isp&&!ispLookupQueued.has(s.id)){ispLookupQueued.add(s.id);ispLookupQueue.push(s.id);}}if(!ispLookupRunning)processIspLookupQueue();}
async function processIspLookupQueue(){if(ispLookupRunning)return;ispLookupRunning=true;while(ispLookupQueue.length){const id=ispLookupQueue.shift();try{const r=await fetch('/api/ip-info?id='+encodeURIComponent(id),{cache:'no-store'});if(r.ok){const d=await r.json(),s=allServers.find(x=>x.id===id);if(s){s.isp=(d.isp&&d.isp!=='—')?d.isp:'';s.org=d.org||'';populateIspFilter();render();}}}catch{}await new Promise(resolve=>setTimeout(resolve,1400));}ispLookupRunning=false;}
function render(){renderUamSummary();document.getElementById('uamSortIndicator').textContent=uamUptimeSort==='asc'?'↑':uamUptimeSort==='desc'?'↓':'↕';document.getElementById('missingBlockSortIndicator').textContent=missingBlockSort==='asc'?'↑':missingBlockSort==='desc'?'↓':'↕';document.getElementById('linksInSortIndicator').textContent=linksInSort==='asc'?'↑':linksInSort==='desc'?'↓':'↕';document.getElementById('noTerminalCount').textContent=allServers.filter(s=>!hasTerminal(s)).length;document.getElementById('alertsCount').textContent=allServers.filter(isHighUsage).length;document.getElementById('missingBlockCount').textContent=allServers.filter(hasMissingBlock).length;document.getElementById('trafficBlockedCount').textContent=allServers.filter(s=>s.uam_traffic_blocked).length;let list=currentList(),pages=Math.max(1,Math.ceil(list.length/PAGE_SIZE));page=Math.min(page,pages);let start=(page-1)*PAGE_SIZE,shown=list.slice(start,start+PAGE_SIZE);document.getElementById('rows').innerHTML=shown.length?shown.map(s=>`<tr${(isHighUsage(s)||hasMissingBlock(s)||s.uam_traffic_blocked)?' style="background:#fff1f0"':''}><td>${s.status==='OFFLINE'?`<input type="checkbox" aria-label="Chọn VPS offline ${esc(s.ip)}" data-select="${esc(s.id)}" ${selectedIds.has(s.id)?'checked':''}>`:'—'}</td><td><button class="btn small ip-button" data-ip-info="${esc(s.id)}">${esc(s.ip||'—')}</button></td><td>${esc(s.isp||'Đang tra cứu…')}</td><td><span class="pill ${s.status==='ONLINE'?'':'offline'} ${s.status==='ONLINE'?'online':'offline'}">${esc(s.status)}</span>${isHighUsage(s)?' <span class="pill offline" title="CPU/RAM/Disk vượt 95%">Cảnh báo</span>':''}</td><td>${esc(s.last_seen)}</td><td>${s.status==='OFFLINE'?esc(offlineDur(s.seconds_ago)):'—'}</td><td>${esc(dur(s.uptime_seconds))}</td><td>${esc(s.uam_threads??'—')}</td><td>${esc(s.uam_terminal||'Không có Terminal')}</td><td>${processedCell(s)}</td><td style="white-space:pre-line">${linksCell(s)}</td><td>${missingCell(s)}</td><td>${esc(s.cpu_usage||'—')}</td><td>${esc(s.memory||'—')}</td><td>${esc(s.disk||'—')}</td><td><button class="btn small" data-uam-info="${esc(s.id)}">Xem thông tin UAM</button></td><td><button class="btn small" data-uam-logs="${esc(s.id)}">Xem logs</button></td><td><button class="btn small" data-uam-screenshot="${esc(s.id)}" ${s.has_uam_screenshot?'':'disabled'}>Xem screenshot</button></td><td><button class="btn small" data-config="${esc(s.id)}">Xem cấu hình</button></td><td>${s.status==='OFFLINE'?`<button class="btn danger small" data-delete="${esc(s.id)}">Xóa</button>`:'—'}</td></tr>`).join(''):`<tr><td colspan="20" class="empty">Không có VPS trong danh sách này.</td></tr>`;document.getElementById('pageInfo').textContent=`Trang ${page}/${pages} · ${list.length} VPS`;document.getElementById('prev').disabled=page<=1;document.getElementById('next').disabled=page>=pages;document.getElementById('bulkDelete').disabled=!allServers.some(s=>s.status==='OFFLINE'&&s.seconds_ago!==null&&s.seconds_ago>=86400);document.getElementById('bulkHint').textContent=`Xóa tất cả VPS offline từ 24 giờ trở lên, không phụ thuộc bộ lọc.`;document.getElementById('deleteSelected').textContent=`Xóa VPS offline đã chọn (${[...selectedIds].filter(id=>allServers.some(s=>s.id===id&&s.status==='OFFLINE')).length})`;document.getElementById('deleteSelected').disabled=![...selectedIds].some(id=>allServers.some(s=>s.id===id&&s.status==='OFFLINE'));const isp=document.getElementById('ispFilter').value;const ispOffline=allServers.filter(s=>s.status==='OFFLINE'&&(isp==='all'?false:isp==='unknown'?!s.isp:ispKey(s.isp)===isp));document.getElementById('deleteIspOffline').disabled=isp==='all'||ispOffline.length===0;document.querySelectorAll('[data-tab]').forEach(b=>b.classList.toggle('active',b.dataset.tab===tab));}
function formatTmuxUptime(value){return String(value||'').replace(/ngày|ngay/gi,'day').replace(/giờ|gio/gi,'hour');}
function processedBlockNumber(line){const parts=String(line||'').split(/\s+-\s+/).map(x=>x.trim());for(let i=1;i<parts.length;i++){if(/^\d+$/.test(parts[i]))return Number.parseInt(parts[i],10);}const m=String(line||'').match(/(?:^|\s-\s)(\d+)\s*$/);return m?Number.parseInt(m[1],10):null;}
function uptimeForLine(s,line){const uptime=String(s.uam_uptime||'').split('\n').map(x=>x.trim()).filter(Boolean);if(/^Tmux UAM\s*-/.test(line)){const t=uptime.find(x=>!/^Docker\s+/i.test(x));return t||'—';}const m=String(line||'').match(/^(.+?)\s+-\s+/);if(m){const name=m[1].trim().replace(/^Docker\s+/i,'');const d=uptime.find(x=>{const q=x.match(/^Docker\s+([^:]+):\s*(.*)$/i);return q&&q[1].trim()===name;});if(d){const q=d.match(/^Docker\s+[^:]+:\s*(.*)$/i);return q?q[1].trim():'—';}}return '—';}
function pbkeyForLine(s,line){const values=String(s.uam_pbkey||'').split('\n').map(x=>x.trim()).filter(Boolean);if(/^Tmux UAM\s*-/.test(line)){const row=values.find(x=>/^Tmux UAM\s*:/i.test(x));return row?row.replace(/^Tmux UAM\s*:\s*/i,'').trim():'—';}const m=line.match(/^(.+?)\s+-\s+/);if(m){const name=m[1].trim();const row=values.find(x=>{const q=x.match(/^Docker\s+([^:]+):\s*(.*)$/i);return q&&q[1].trim()===name;});if(row){const q=row.match(/^Docker\s+[^:]+:\s*(.*)$/i);return q?q[1].trim():'—';}}return '—';}
function processedLines(s){if(!hasTerminal(s))return ['Không phát hiện'];const raw=String(s.uam_processed||'').split('\n').map(x=>x.trim()).filter(Boolean);let lines=raw;if(!lines.length||lines.every(x=>/^Không có Processed block UAM$/i.test(x))){lines=[];if(hasTmux(s))lines.push('Tmux UAM - Inactive');if(hasDocker(s)){const names=[...String(s.uam_uptime||'').split('\n'),...String(s.uam_pbkey||'').split('\n')].map(x=>{const m=x.match(/^Docker\s+([^:]+):/i);return m?m[1]:''}).filter(Boolean);for(const name of [...new Set(names)])lines.push(name+' - Inactive');if(!names.length)lines.push('Docker UAM - Inactive');}}return lines.map(line=>{const block=processedBlockNumber(line);const uptime=uptimeForLine(s,line),seconds=uptimeSecondsForLine(s,line);let state='pending';if(seconds!==null&&seconds>=86400&&block!==null){state=uamIsFrozen(s)?'frozen':'active';}const statusText=state==='frozen'?'Inactive (Frozen)':state==='pending'?'Inactive (Pending)':(block!==null?block:'Active');if(/^Tmux UAM\s*-/.test(line)){const shownUptime=formatTmuxUptime(uptime).replace(/\s+-\s+/g,', ');const pbkey=pbkeyForLine(s,line);return `Tmux UAM - ${statusText} - ${shownUptime} - ${pbkey}`;}const parts=line.split(/\s+-\s+/);const name=(parts[0]||'Không rõ container').replace(/^Docker\s+/i,'');const pbkey=pbkeyForLine(s,line);return `Docker ${name} - ${statusText} - ${uptime} - ${pbkey}`;});}
function processedCell(s){const lines=processedLines(s);if(lines.length>5)return `<button class="btn small" data-processed="${esc(s.id)}">Xem ${lines.length} mục</button>`;return lines.map(line=>{const inactive=/(?:^|\s-\s)Inactive(?:\s|$)/i.test(line);return `<span style="display:block;white-space:pre-line;${inactive?'color:#b42318;font-weight:800':''}">${esc(line)}</span>`;}).join('');}
function linksCell(s){const lines=String(s.uam_links||'').split('\n').map(x=>x.trim()).filter(Boolean);return lines.length?lines.map(line=>`<span style="display:block;white-space:pre-line">${esc(line)}</span>`).join(''):'—';}
function parsePct(x){let m=String(x??'').match(/[\d.]+/);return m?Math.max(0,Math.min(100,Number(m[0]))):null;}
function metric(label,value,pct){let p=pct===null?null:Math.max(0,Math.min(100,pct)),cls=p>=90?'high':p>=75?'warn':'';return `<div class="metric"><div class="metric-label">${esc(label)}</div><div class="metric-value">${esc(value||'Chưa có dữ liệu')}</div>${p===null?'':`<div class="bar ${cls}"><span style="width:${p}%"></span></div><div class="metric-label">Sử dụng ${p}%</div>`}</div>`;}
function showConfig(id){let s=allServers.find(x=>x.id===id);if(!s)return;document.getElementById('modalTitle').textContent='Cấu hình VPS';document.getElementById('modalSubtitle').textContent=s.id+' · '+(s.hostname||'')+' · '+(s.ip||'IP chưa rõ');let cpu=parsePct(s.cpu_usage),ram=parsePct(s.memory),disk=parsePct(s.disk);document.getElementById('configGrid').innerHTML=metric('CPU',`${s.cpu_model||'Chưa rõ CPU'} · ${s.cpu_cores??'—'} vCPU`,cpu)+metric('RAM',`${s.ram_used||'—'} / ${s.ram_total||'—'} (${s.memory||'—'})`,ram)+metric('Disk phân vùng /',`${s.disk_used||'—'} / ${s.disk_total||'—'} (${s.disk||'—'})`,disk)+metric('Hệ điều hành',s.os_name||'Chưa có dữ liệu',null)+metric('Load trung bình 1 phút',s.load1||'—',null)+metric('Uptime',dur(s.uptime_seconds),null);document.getElementById('modalNote').textContent='Thông số được agent gửi định kỳ. Mức CPU là mẫu đo gần nhất; RAM và disk là mức sử dụng tại thời điểm heartbeat.';document.getElementById('modalBack').classList.add('show');}
function showUamInfo(id){let s=allServers.find(x=>x.id===id);if(!s)return;document.getElementById('modalTitle').textContent='Thông tin UAM';document.getElementById('modalSubtitle').textContent=(s.ip||'IP chưa rõ')+' · '+s.status;document.getElementById('configGrid').innerHTML=metric('Total Threads',s.uam_threads??'Chưa có dữ liệu',null)+metric('PBKey',s.uam_pbkey||'Chưa có dữ liệu',null)+metric('Terminal',s.uam_terminal||'Không phát hiện UAM',null)+metric('Version',s.uam_version||'Chưa có dữ liệu',null)+metric('Uptime',(s.uam_uptime?String(s.uam_uptime).split('\n').map(x=>/^Docker\s+/i.test(x)?x:formatTmuxUptime(x)).join('\n'):'Chưa có dữ liệu'),null)+(hasDocker(s)&&!hasTmux(s)?metric('Docker network',(s.docker_network||'Chưa có dữ liệu (Agent chưa gửi)')+'\nNetwork interface: '+(s.network_interface||'Chưa có dữ liệu'),null):metric('Network interface',s.network_interface||'Chưa có dữ liệu',null))+metric('Inbound (RX)',s.network_inbound||'Chưa có dữ liệu',null)+metric('Outbound (TX)',s.network_outbound||'Chưa có dữ liệu',null);document.getElementById('modalNote').textContent='PBKey, Version và Uptime Docker được tách theo tên container; Uptime Tmux tính từ thời điểm tạo session Utopia. Tốc độ mạng là mẫu đo gần nhất do Agent gửi lên.';document.getElementById('modalBack').classList.add('show');}
async function showUamLogs(id){const s=allServers.find(x=>x.id===id);if(!s)return;document.getElementById('modalTitle').textContent='UAM logs (100 dòng gần nhất)';document.getElementById('modalSubtitle').textContent=(s.ip||'IP chưa rõ')+' · '+(s.uam_terminal||'Không phát hiện UAM');document.getElementById('configGrid').innerHTML='<div class="metric">Đang tải UAM logs…</div>';document.getElementById('modalNote').textContent='Chỉ tải logs khi mở cửa sổ này.';document.getElementById('modalBack').classList.add('show');try{const r=await fetch('/api/details?id='+encodeURIComponent(id),{cache:'no-store'});const d=await r.json();if(!r.ok)throw Error(d.error||('HTTP '+r.status));document.getElementById('configGrid').innerHTML=`<div class="metric" style="grid-column:1/-1"><div class="metric-label">Logs theo Terminal / container</div><pre class="log-pre">${esc(d.uam_logs||'Không có log UAM hoặc agent chưa gửi dữ liệu.')}</pre></div>`;}catch(e){document.getElementById('configGrid').innerHTML=`<div class="metric">Không tải được logs: ${esc(e.message)}</div>`;}document.getElementById('modalNote').textContent='Logs được lấy mỗi heartbeat từ tail -n 100 cho Tmux và docker logs --tail 100 cho từng container đang chạy.';}
async function showUamScreenshot(id){const s=allServers.find(x=>x.id===id);if(!s)return;document.getElementById('modalBack').classList.add('screenshot-mode');document.getElementById('modalTitle').textContent='UAM screenshot';document.getElementById('modalSubtitle').textContent=(s.ip||'IP chưa rõ')+' · '+(s.uam_terminal||'Không phát hiện Tmux UAM');document.getElementById('configGrid').innerHTML='<div class=\"metric\">Đang tải screenshot…</div>';document.getElementById('modalNote').textContent='Chỉ tải screenshot khi mở cửa sổ này.';document.getElementById('modalBack').classList.add('show');try{const r=await fetch('/api/details?id='+encodeURIComponent(id),{cache:'no-store'});const d=await r.json();if(!r.ok)throw Error(d.error||('HTTP '+r.status));document.getElementById('configGrid').innerHTML=`<div class=\"metric\" style=\"grid-column:1/-1\"><div class=\"metric-label\">Nội dung màn hình Tmux</div><pre class=\"log-pre\">${esc(d.uam_screenshot||'Chưa có screenshot. Agent sẽ gửi khi phát hiện session Tmux Utopia.')}</pre></div>`;}catch(e){document.getElementById('configGrid').innerHTML=`<div class=\"metric\">Không tải được screenshot: ${esc(e.message)}</div>`;}document.getElementById('modalNote').textContent='Screenshot là nội dung terminal được capture-pane; kích thước cửa sổ được yêu cầu là 200 × 60.';}
function showMissing(id){const s=allServers.find(x=>x.id===id);if(!s)return;document.getElementById('modalTitle').textContent='Missing Block';document.getElementById('modalSubtitle').textContent=(s.ip||'IP chưa rõ')+' · Last Block '+(window.currentLastBlock??'—');const rows=blockRows(s);document.getElementById('configGrid').innerHTML=`<div class="metric" style="grid-column:1/-1"><div class="metric-value" style="white-space:pre-line">${esc(rows.map(r=>r.label+' - Missing Block: '+(r.missing===null?'—':r.missing)).join('\n'))}</div></div>`;document.getElementById('modalNote').textContent='Missing Block = Last Block - Processed block. Chỉ hiển thị chênh lệch từ 0 trở lên; giá trị từ 10 trở lên được đánh dấu cảnh báo.';document.getElementById('modalBack').classList.add('show');}
function showProcessed(id){const s=allServers.find(x=>x.id===id);if(!s)return;document.getElementById('modalTitle').textContent='Processed block UAM';document.getElementById('modalSubtitle').textContent=(s.ip||'IP chưa rõ')+' · '+(s.uam_terminal||'Không phát hiện UAM');document.getElementById('configGrid').innerHTML=`<div class="metric" style="grid-column:1/-1"><div class="metric-value" style="white-space:pre-line">${processedLines(s).map(line=>/(?:^|\s-\s)Inactive(?:\s|$)/i.test(line)?'<span class=\"inactive-label\">'+esc(line)+'</span>':esc(line)).join('<br>')||'Không có dữ liệu Processed block.'}</div></div>`;document.getElementById('modalNote').textContent='Giá trị cuối cùng của Processed block được tìm trong 500 dòng log gần nhất của từng Terminal/container.';document.getElementById('modalBack').classList.add('show');}
async function showIpInfo(id){let s=allServers.find(x=>x.id===id);if(!s)return;document.getElementById('modalTitle').textContent='Thông tin IP';document.getElementById('modalSubtitle').textContent=s.id+' · '+(s.ip||'IP chưa rõ');document.getElementById('configGrid').innerHTML='<div class="metric">Đang tra cứu thông tin IP…</div>';document.getElementById('modalNote').textContent='Đang lấy thông tin ISP, tổ chức và vị trí địa lý.';document.getElementById('modalBack').classList.add('show');try{let r=await fetch('/api/ip-info?id='+encodeURIComponent(id),{cache:'no-store'});let d=await r.json();if(!r.ok)throw Error(d.error||('HTTP '+r.status));document.getElementById('configGrid').innerHTML=metric('IP',d.ip,null)+metric('ISP',d.isp,null)+metric('Organization (Org)',d.org,null)+metric('Country',d.country,null)+metric('Region',d.region,null)+metric('City',d.city,null);document.getElementById('modalNote').textContent=d.note||'Thông tin vị trí IP chỉ mang tính gần đúng.';}catch(e){document.getElementById('configGrid').innerHTML=metric('Không thể tra cứu',e.message,null);document.getElementById('modalNote').textContent='Hãy kiểm tra kết nối Internet của VPS trung tâm rồi thử lại.';}}
async function adminPost(path,payload){let r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload),cache:'no-store'});let d={};try{d=await r.json()}catch{}if(!r.ok)throw Error(d.error||('HTTP '+r.status));return d;}
async function deleteOne(id){let s=allServers.find(x=>x.id===id);if(!s||s.status!=='OFFLINE')return;if(!confirm(`Xóa VPS ${id}? Thao tác này xóa bản ghi khỏi danh sách và không thể hoàn tác.`))return;try{await adminPost('/api/delete',{id});await refresh();}catch(e){alert('Không xóa được: '+e.message);}}
async function deleteSelected(){const ids=[...selectedIds].filter(id=>allServers.some(s=>s.id===id&&s.status==='OFFLINE'));if(!ids.length)return;if(!confirm(`Xóa ${ids.length} VPS offline đã chọn? Thao tác này không thể hoàn tác.`))return;try{const d=await adminPost('/api/delete-selected',{ids});selectedIds.clear();alert(`Đã xóa ${d.deleted} VPS offline${d.skipped?`; bỏ qua ${d.skipped} VPS không còn offline`:''}.`);page=1;await refresh();}catch(e){alert('Không xóa được: '+e.message);}}
async function deleteOfflineByIsp(){const isp=document.getElementById('ispFilter').value;if(isp==='all')return;const ids=allServers.filter(s=>s.status==='OFFLINE'&&(isp==='unknown'?!s.isp:ispKey(s.isp)===isp)).map(s=>s.id);if(!ids.length)return;const label=isp==='unknown'?'chưa xác định ISP':isp;if(!confirm(`Xóa ${ids.length} VPS offline thuộc ISP ${label}? Thao tác này không thể hoàn tác.`))return;try{const d=await adminPost('/api/delete-selected',{ids});for(const id of ids)selectedIds.delete(id);alert(`Đã xóa ${d.deleted} VPS offline thuộc ISP ${label}.`);page=1;await refresh();}catch(e){alert('Không xóa được: '+e.message);}}
async function bulkDelete(){let count=allServers.filter(s=>s.status==='OFFLINE'&&s.seconds_ago!==null&&s.seconds_ago>=86400).length;if(!count)return;if(!confirm(`Xóa ${count} VPS offline từ 24 tiếng trở lên? Thao tác này không thể hoàn tác.`))return;try{let d=await adminPost('/api/delete-offline-bulk',{});alert(`Đã xóa ${d.deleted} VPS offline.`);page=1;await refresh();}catch(e){alert('Không xóa được: '+e.message);}}
async function refresh(){try{let r=await fetch('/api/status',{cache:'no-store'});if(!r.ok)throw Error('HTTP '+r.status);let d=await r.json();allServers=d.servers;window.currentLastBlock=d.last_block;populateIspFilter();populatePbkeyFilter();document.getElementById('lastBlock').textContent=d.last_block??'—';document.getElementById('lastBlockNote').textContent=d.last_block_error?'API chưa cập nhật':'Từ mining API';document.getElementById('total').textContent=d.total;document.getElementById('online').textContent=d.online;document.getElementById('offline').textContent=d.offline;document.getElementById('allCount').textContent=d.total;document.getElementById('onlineCount').textContent=d.online;document.getElementById('offlineCount').textContent=d.offline;render();queueIspLookups();document.getElementById('updated').textContent='Cập nhật lúc '+new Date().toLocaleString()+' · OFFLINE sau '+OFFLINE_AFTER+' giây không có heartbeat.';}catch(e){document.getElementById('updated').textContent='Không tải được dữ liệu: '+e.message;}}
document.querySelectorAll('[data-tab]').forEach(b=>b.addEventListener('click',()=>{tab=b.dataset.tab;page=1;render();}));function toggleSortColumn(key){const config={uptime:{get:()=>uamUptimeSort,set:v=>uamUptimeSort=v},missing:{get:()=>missingBlockSort,set:v=>missingBlockSort=v},links:{get:()=>linksInSort,set:v=>linksInSort=v}}[key];if(!config)return;const current=config.get();const next=current==='none'?'asc':current==='asc'?'desc':'none';config.set(next);if(next==='none')sortPriority=sortPriority.filter(x=>x!==key);else if(!sortPriority.includes(key))sortPriority.push(key);page=1;render();}document.getElementById('sortUamUptime').addEventListener('click',()=>toggleSortColumn('uptime'));document.getElementById('sortMissingBlock').addEventListener('click',()=>toggleSortColumn('missing'));document.getElementById('sortLinksIn').addEventListener('click',()=>toggleSortColumn('links'));document.getElementById('prev').onclick=()=>{if(page>1){page--;render();}};document.getElementById('next').onclick=()=>{page++;render();};document.getElementById('rows').addEventListener('click',e=>{let c=e.target.closest('[data-config]'),d=e.target.closest('[data-delete]'),ip=e.target.closest('[data-ip-info]'),u=e.target.closest('[data-uam-info]'),logs=e.target.closest('[data-uam-logs]'),screenshot=e.target.closest('[data-uam-screenshot]'),processed=e.target.closest('[data-processed]'),missing=e.target.closest('[data-missing]');if(c)showConfig(c.dataset.config);if(d)deleteOne(d.dataset.delete);if(ip)showIpInfo(ip.dataset.ipInfo);if(u)showUamInfo(u.dataset.uamInfo);if(logs)showUamLogs(logs.dataset.uamLogs);if(screenshot)showUamScreenshot(screenshot.dataset.uamScreenshot);if(processed)showProcessed(processed.dataset.processed);if(missing)showMissing(missing.dataset.missing);});document.getElementById('rows').addEventListener('change',e=>{const box=e.target.closest('[data-select]');if(!box)return;if(box.checked)selectedIds.add(box.dataset.select);else selectedIds.delete(box.dataset.select);render();});document.getElementById('ispFilter').addEventListener('change',()=>{page=1;render();});document.getElementById('terminalFilter').addEventListener('change',()=>{page=1;render();});document.getElementById('pbkeyFilter').addEventListener('change',()=>{page=1;render();});document.getElementById('processedFilter').addEventListener('change',()=>{page=1;render();});document.getElementById('ipSearch').addEventListener('input',()=>{page=1;render();});document.getElementById('deleteSelected').onclick=deleteSelected;document.getElementById('deleteIspOffline').onclick=deleteOfflineByIsp;document.getElementById('selectVisibleOffline').onclick=()=>{for(const s of currentList().slice((page-1)*PAGE_SIZE,page*PAGE_SIZE))if(s.status==='OFFLINE')selectedIds.add(s.id);render();};document.getElementById('clearSelected').onclick=()=>{selectedIds.clear();render();};document.getElementById('bulkDelete').onclick=bulkDelete;document.getElementById('closeModal').onclick=()=>{const m=document.getElementById('modalBack');m.classList.remove('show','screenshot-mode');};document.getElementById('modalBack').addEventListener('click',e=>{if(e.target.id==='modalBack')e.currentTarget.classList.remove('show','screenshot-mode');});document.addEventListener('keydown',e=>{if(e.key==='Escape')document.getElementById('modalBack').classList.remove('show','screenshot-mode');});refresh();setInterval(refresh,15000);
</script></body></html>'''.replace('OFFLINE_AFTER', str(OFFLINE_AFTER))
        body = html.encode(); self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body))); self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff"); self.end_headers(); self.wfile.write(body)

class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """Threaded HTTP server with a bounded worker pool and bounded accepted queue."""
    daemon_threads = True
    request_queue_size = HTTP_BACKLOG

    def __init__(self, server_address, RequestHandlerClass):
        super().__init__(server_address, RequestHandlerClass)
        self._executor = ThreadPoolExecutor(max_workers=HTTP_WORKERS, thread_name_prefix="vpsmon-http")
        self._slots = threading.BoundedSemaphore(HTTP_MAX_PENDING)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            try:
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nRetry-After: 2\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            self._executor.submit(self._run_request, request, client_address)
        except Exception:
            self._slots.release()
            self.shutdown_request(request)
            raise

    def _run_request(self, request, client_address):
        try:
            self.process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def server_close(self):
        super().server_close()
        self._executor.shutdown(wait=False, cancel_futures=True)

def main():
    init_db()
    threading.Thread(target=last_block_worker, name="last-block-poller", daemon=True).start()
    server = BoundedThreadingHTTPServer((HOST, PORT), Handler)
    print(f"VPS Monitor listening on http://{HOST}:{PORT} (workers={HTTP_WORKERS}, max_pending={HTTP_MAX_PENDING})")
    print("WARNING: HTTP is unencrypted. Restrict access with firewall/VPN; do not use on an untrusted public network.")
    server.serve_forever()
if __name__ == "__main__": main()
