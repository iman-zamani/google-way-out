#!/usr/bin/env python3
"""
google-way-out — SOCKS5 tunnel client.

Traffic path:
    browser --SOCKS5--> client.py --HTTPS--> Google Apps Script --> VPS server --> internet

This rewrite focuses on *not getting your Google accounts rate-limited*:

  * Long-poll transport. The server holds each request open until it has data
    (or `IDLE_HOLD` seconds pass), so an idle tunnel costs ~1 request every 25s
    instead of one every 1.5s. The daily URL-Fetch quota (20k/account) is what
    gets you "banned", and it is counted per *call*, not per byte.

  * Sticky fail-over account selection (NOT round-robin). One account is used
    for everything until it hits its daily budget or returns a quota error;
    only then do we move to the next account. This keeps your other accounts
    clean as reserves and avoids lighting up many accounts at once from the
    same machine.

  * Per-account daily budget + 24h cooldown, persisted to disk, so restarting
    the client does not re-hammer an account that was already near its limit.

  * Error classification: quota/ban errors cool an account down; transient
    network errors just back off briefly and retry the *same* account.

  * Opportunistic gzip (helps plaintext; skipped automatically for already-
    compressed / TLS traffic, which is most of what a SOCKS tunnel carries).
"""
import asyncio
import base64
import datetime
import gzip
import json
import logging
import os
import ssl
import struct
import time
import uuid
from urllib.parse import urlparse
from typing import Dict, List, Optional

# ── configuration ────────────────────────────────────────────────────────────
# Your Google Apps Script deployment URLs — one per Google account.
# They are used ONE AT A TIME (sticky fail-over), not round-robin.
SERVER_URLS = [
    "https://script.google.com/macros/s/your-GAS-path-1/exec",     # <-- change this
    "https://script.google.com/macros/s/your-GAS-path-2/exec",     # <-- change this
]
VPS_URL   = "http://VPS_IP:8080/tunnel"                            # <-- change this
AUTH_TOKEN = ""                                                    # must match server.py

# --- anti-ban knobs ----------------------------------------------------------
DAILY_BUDGET_PER_ACCOUNT = 15000   # stop using an account at this many calls/day
                                   # (real limit is 20000; margin absorbs retries)
QUOTA_COOLDOWN   = 24 * 3600 + 1800   # how long to rest an account after a quota hit
IDLE_HOLD        = 25.0            # seconds the server may hold an idle poll open
MAX_INFLIGHT     = 2              # max concurrent requests (1 drain + 1 upstream)
MIN_GAP          = 0.20          # min spacing between request starts (hot-loop guard)
POST_TIMEOUT     = IDLE_HOLD + 12.0

# Transient-failure backoff. A flaky VPS/Google link is the COMMON case during a
# blackout; without real backoff the sticky loop would re-hit the same account
# ~5x/sec and burn its whole daily budget in under an hour — a self-inflicted
# ban. Backoff is exponential, capped, and reset on the first success.
TRANSIENT_BASE   = 1.0           # first transient retry waits ~1s
TRANSIENT_CAP    = 60.0          # ...growing to at most 60s
PROBE_THRESHOLD  = 5             # after N straight transients, briefly let the
                                 # loop probe another account (the active one may
                                 # be genuinely dead, not just the shared path)

# Downstream loss handling: a poll can fail *after* the server already dropped
# the data it streamed (it never retransmits), leaving a permanent seq gap. We
# cap the reorder buffer and reap connections whose rx has stalled, so the
# browser gets a reset instead of hanging forever.
RX_BUFFER_CAP    = 512            # frames held out-of-order before we give up
RX_STALL_TIMEOUT = POST_TIMEOUT + 10.0   # > one poll, so normal reordering is safe
CONN_IDLE_TIMEOUT = 180.0         # drop a half-closed conn the server never acked
OUTBUF_CAP       = 8 * 1024 * 1024  # per-conn upstream buffer cap (backpressure)

# --- compression -------------------------------------------------------------
ENABLE_COMPRESSION = True
COMPRESS_MIN       = 256          # don't bother compressing tiny frames

# --- transport / routing (kept from the original; this is what works in-country)
GOOGLE_IPS_CANDIDATES = [
    "216.239.32.120", "216.239.34.120", "216.239.36.120", "216.239.38.120",
    "142.250.80.142", "142.250.80.138", "142.250.179.110", "142.250.185.110",
    "142.250.184.206", "142.250.190.238", "142.250.191.78", "172.217.1.206",
    "172.217.14.206", "172.217.16.142", "172.217.22.174", "172.217.164.110",
    "172.217.168.206", "172.217.169.206", "34.107.221.82", "142.251.32.110",
    "142.251.33.110", "142.251.46.206", "142.251.46.238", "142.250.80.170",
    "142.250.72.206", "142.250.64.206", "142.250.72.110",
]
SNI_HOSTS = ["www.google.com", "mail.google.com", "accounts.google.com"]

SOCKS5_HOST = "0.0.0.0"
SOCKS5_PORT = 1080
POOL_SIZE   = 8
CHUNK_SIZE  = 1048576
BIG         = 50000              # above this, do base64/gzip work in a thread
SESSION_ID  = str(uuid.uuid4())

BYPASS_EXACT_DOMAINS = {"mail.google.com", "www.google.com", "google.com"}
BYPASS_SUFFIXES = (".ir",)

ACCOUNTS_FILE = "gas_accounts.json"

logging.basicConfig(level=logging.INFO, format="%(asctime)s [CLIENT] %(levelname)-5s %(message)s")
log = logging.getLogger("tunnel.client")


def _mask(url: str) -> str:
    """Short, non-secret identifier for an account URL (for logs)."""
    try:
        token = url.split("/s/", 1)[1].split("/", 1)[0]
        return f"...{token[-6:]}"
    except Exception:
        return url[:24]


# ── compression helpers ──────────────────────────────────────────────────────
def _compress(raw: bytes):
    """Return (payload, z). z=1 means payload is gzip of raw. Cheap heuristic
    skips incompressible data (TLS, images) so we don't waste CPU on it."""
    if not ENABLE_COMPRESSION or len(raw) < COMPRESS_MIN:
        return raw, 0
    sample = raw[:1024]
    if len(gzip.compress(sample, 1)) >= len(sample) * 0.92:
        return raw, 0                      # looks incompressible — don't try
    gz = gzip.compress(raw, 1)
    return (gz, 1) if len(gz) < len(raw) else (raw, 0)


# ── per-account budget / fail-over state ─────────────────────────────────────
class Account:
    __slots__ = ("url", "window_start", "count", "cooldown_until",
                 "consec_transient", "retry_after", "transient_until")

    def __init__(self, url, window_start=0.0, count=0, cooldown_until=0.0):
        self.url = url
        self.window_start = window_start    # epoch of first call in 24h window
        self.count = count                  # calls made in current window
        self.cooldown_until = cooldown_until  # quota/budget rest until (epoch)
        self.consec_transient = 0           # consecutive transient failures
        self.retry_after = 0.0              # don't send again before this (epoch)
        self.transient_until = 0.0          # skip for probing another account


class AccountManager:
    """Sticky fail-over across accounts with per-account daily budgeting."""

    def __init__(self, urls: List[str], budget: int):
        self.budget = budget
        self.accounts = [Account(u) for u in urls]
        self.active: Optional[Account] = None
        self.lock = asyncio.Lock()
        self._load()

    def _load(self):
        try:
            if os.path.exists(ACCOUNTS_FILE):
                with open(ACCOUNTS_FILE) as fh:
                    data = json.load(fh)
                for a in self.accounts:
                    st = data.get(a.url)
                    if st:
                        a.window_start = st.get("window_start", 0.0)
                        a.count = st.get("count", 0)
                        a.cooldown_until = st.get("cooldown_until", 0.0)
        except Exception:
            pass

    def _snapshot(self) -> dict:
        return {a.url: {"window_start": a.window_start,
                        "count": a.count,
                        "cooldown_until": a.cooldown_until}
                for a in self.accounts}

    @staticmethod
    def _write_snapshot(snap: dict):
        try:
            tmp = ACCOUNTS_FILE + ".tmp"
            with open(tmp, "w") as fh:
                json.dump(snap, fh)
            os.replace(tmp, ACCOUNTS_FILE)
        except Exception:
            pass

    async def _persist(self, snap: dict):
        # write off the event loop and off the lock — never block the tunnel
        await asyncio.get_running_loop().run_in_executor(None, self._write_snapshot, snap)

    def _refresh_window(self, a: Account):
        now = time.time()
        if a.window_start and now - a.window_start >= 86400:
            a.window_start, a.count = 0.0, 0   # 24h window rolled over

    def _available(self, a: Account) -> bool:
        now = time.time()
        if now < a.cooldown_until:
            return False
        if now < a.transient_until:           # briefly skipped to probe another
            return False
        self._refresh_window(a)
        if a.count >= self.budget:
            a.cooldown_until = (a.window_start or now) + 86400
            return False
        return True

    async def get_active(self) -> Optional[Account]:
        async with self.lock:
            if self.active and self._available(self.active):
                return self.active                      # sticky: keep using it
            for a in self.accounts:                     # else first available
                if self._available(a):
                    if a is not self.active:
                        log.info(f"→ switching to account {_mask(a.url)} "
                                 f"({a.count}/{self.budget} calls used today)")
                    self.active = a
                    return a
            self.active = None
            return None

    async def record_call(self, a: Account):
        snap = None
        async with self.lock:
            self._refresh_window(a)
            if not a.window_start:
                a.window_start = time.time()
            a.count += 1
            if a.count % 100 == 0:
                snap = self._snapshot()
        if snap is not None:
            await self._persist(snap)

    async def mark_quota(self, a: Account, msg: str = ""):
        async with self.lock:
            a.cooldown_until = time.time() + QUOTA_COOLDOWN
            a.consec_transient = 0
            a.retry_after = 0.0
            a.transient_until = 0.0
            if self.active is a:
                self.active = None
            snap = self._snapshot()
        await self._persist(snap)
        log.warning(f"Account {_mask(a.url)} hit a quota/ban → resting ~24h. {msg[:120]}")

    async def mark_ok(self, a: Account):
        async with self.lock:
            a.consec_transient = 0
            a.retry_after = 0.0
            a.transient_until = 0.0

    async def mark_transient(self, a: Account) -> float:
        """Record a transient failure and return the backoff (seconds) to wait
        before the next attempt on this account."""
        async with self.lock:
            a.consec_transient += 1
            backoff = min(TRANSIENT_CAP, TRANSIENT_BASE * (2 ** (a.consec_transient - 1)))
            # small jitter so parallel polls don't resynchronize
            backoff += (a.consec_transient % 3) * 0.1
            a.retry_after = time.time() + backoff
            # After a run of failures the active account may itself be dead (e.g.
            # its deployment was removed) rather than the shared path being down.
            # Briefly make it unavailable so get_active() probes the next one.
            if a.consec_transient >= PROBE_THRESHOLD:
                a.transient_until = time.time() + backoff
            return backoff

    def earliest_retry(self) -> float:
        """Soonest FUTURE epoch any account might become usable again, folding in
        quota cooldown, budget-window reset, transient probe-skip, and per-account
        backoff — so we don't oversleep when the outage was only transient. Only
        future timestamps count; a stale past blocker (e.g. a lapsed retry_after
        while a long cooldown is still active) must not collapse the wait to the
        1s floor and busy-spin."""
        now = time.time()
        times = []
        for a in self.accounts:
            cands = [t for t in (a.cooldown_until, a.transient_until, a.retry_after) if t > now]
            if cands:
                times.append(min(cands))
        return min(times) if times else 0.0

    def status_line(self) -> str:
        return " | ".join(f"{_mask(a.url)}:{a.count}" for a in self.accounts)


# ── relay HTTP errors (so we can classify them) ──────────────────────────────
class RelayHTTPError(Exception):
    def __init__(self, status, snippet=""):
        self.status = status
        self.snippet = snippet
        super().__init__(f"HTTP {status}: {snippet[:80]}")


class RelayFormatError(Exception):
    def __init__(self, snippet=""):
        self.snippet = snippet
        super().__init__(f"non-JSON relay response: {snippet[:80]}")


# HIGH-CONFIDENCE throttle/ban phrases only. Matching one rests the account ~24h,
# so a false positive is expensive (a healthy account lost for a day) while a
# false negative is cheap (TRANSIENT just backs off). We deliberately do NOT
# include vague words like "unavailable"/"temporarily" — those appear in ordinary
# transient failures (a momentarily unreachable VPS, a Google 503) that must NOT
# sideline an account.
_QUOTA_HINTS = ("quota", "too many", "service invoked too many", "rate limit",
                "rate-limit", "limit exceeded", "unusual traffic",
                "unusual activity", "not a robot", "captcha")


def classify(exc: Exception) -> str:
    """Return 'QUOTA' or 'TRANSIENT' for a failed call.

    Only genuine throttling rests an account 24h. Everything ambiguous (403 from
    a blocked edge IP, 401/407, 5xx, dropped connections, non-JSON pages without a
    throttle phrase) is TRANSIENT, because TRANSIENT now backs off safely — a wrong
    QUOTA verdict would waste an account for a whole day."""
    if isinstance(exc, RelayHTTPError):
        if exc.status == 429:
            return "QUOTA"
        return "QUOTA" if any(h in exc.snippet.lower() for h in _QUOTA_HINTS) else "TRANSIENT"
    if isinstance(exc, RelayFormatError):
        return "QUOTA" if any(h in exc.snippet.lower() for h in _QUOTA_HINTS) else "TRANSIENT"
    return "TRANSIENT"


# ── per-SOCKS-connection state ───────────────────────────────────────────────
class Conn:
    __slots__ = ("cid", "reader", "writer", "host", "port", "outbuf",
                 "want_open", "local_eof", "tx_seq", "rx_seq", "rx_buffer",
                 "closed_sent", "rx_wait_since", "draining", "last_rx_at")

    def __init__(self, cid, reader, writer, host, port):
        self.cid = cid
        self.reader = reader
        self.writer = writer
        self.host = host
        self.port = port
        self.outbuf = bytearray()
        self.want_open = True
        self.local_eof = False
        self.tx_seq = 0
        self.rx_seq = 0
        self.rx_buffer = {}
        self.closed_sent = False
        self.rx_wait_since = 0.0      # epoch a still-open rx gap began (0 = none)
        self.draining = False         # a drain task is in flight for this conn
        self.last_rx_at = time.time() # epoch of last downstream byte (for GC)


# ── minimal HTTP/1.1 reader over a raw TLS socket (GAS needs redirect-follow) ─
async def _read_response_headers(reader, timeout):
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = await asyncio.wait_for(reader.read(8192), timeout)
        if not chunk:
            break
        buf.extend(chunk)
    if b"\r\n\r\n" not in buf:
        return 0, {}, b""
    idx = buf.index(b"\r\n\r\n")
    lines = buf[:idx].split(b"\r\n")
    try:
        status = int(lines[0].decode(errors="ignore").split()[1])
    except Exception:
        return 0, {}, b""
    headers = {ln.partition(b":")[0].strip().lower().decode(errors="ignore"):
               ln.partition(b":")[2].strip().decode(errors="ignore")
               for ln in lines[1:] if b":" in ln}
    return status, headers, bytes(buf[idx + 4:])


async def _read_chunked(reader, rest, timeout):
    cbuf = rest
    while True:
        while b"\r\n" not in cbuf:
            c = await asyncio.wait_for(reader.read(8192), timeout)
            if not c:
                return
            cbuf += c
        idx = cbuf.index(b"\r\n")
        try:
            size = int(cbuf[:idx].decode(errors="ignore").split(";")[0].strip(), 16)
        except Exception:
            break
        cbuf = cbuf[idx + 2:]
        if size == 0:
            break
        while len(cbuf) < size + 2:
            c = await asyncio.wait_for(reader.read(8192), timeout)
            if not c:
                return
            cbuf += c
        yield cbuf[:size]
        cbuf = cbuf[size + 2:]


async def _read_content_length(reader, rest, length, timeout):
    if rest:
        yield rest[:length]
    read_so_far = min(len(rest), length)
    while read_so_far < length:
        c = await asyncio.wait_for(reader.read(8192), timeout)
        if not c:
            break
        read_so_far += len(c)
        yield c


def _safe_int(s, default=-1):
    try:
        return int(s)
    except (TypeError, ValueError):
        return default


async def _read_until_eof(reader, rest, timeout):
    if rest:
        yield rest
    while True:
        try:
            c = await asyncio.wait_for(reader.read(8192), timeout=timeout)
            if not c:
                break
            yield c
        except asyncio.TimeoutError:
            break


class PrewarmedConn:
    """A persistent TLS connection to a Google edge IP, reused until TTL."""

    def __init__(self, ip: str, sni: str):
        self.ip = ip
        self.sni = sni
        self.reader = None
        self.writer = None
        self.created_at = 0.0

    async def connect(self):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])
        self.reader, self.writer = await asyncio.wait_for(
            asyncio.open_connection(self.ip, 443, ssl=ctx, server_hostname=self.sni),
            timeout=5.0)
        self.created_at = time.monotonic()

    def is_healthy(self) -> bool:
        if self.writer is None or self.writer.is_closing():
            return False
        if self.reader is not None and self.reader.at_eof():
            return False
        return True

    def close(self):
        if self.writer:
            try:
                self.writer.close()
            except Exception:
                pass
        self.writer, self.reader = None, None

    async def stream_post(self, url: str, payload: dict, timeout: float):
        parsed = urlparse(url)
        path = parsed.path + ("?" + parsed.query if parsed.query else "")
        loop = asyncio.get_running_loop()
        body_bytes = await loop.run_in_executor(None, lambda: json.dumps(payload).encode())

        req = (f"POST {path} HTTP/1.1\r\n"
               f"Host: {parsed.netloc}\r\n"
               f"Content-Type: application/json\r\n"
               f"Content-Length: {len(body_bytes)}\r\n"
               f"Connection: keep-alive\r\n\r\n").encode() + body_bytes
        self.writer.write(req)
        await self.writer.drain()

        status, headers, rest = await _read_response_headers(self.reader, timeout)

        # GAS answers with 302 -> googleusercontent.com -> 200; follow a few hops.
        for _ in range(3):
            if status not in (301, 302, 303, 307, 308):
                break
            loc = headers.get("location", "")
            if not loc:
                break
            chunked = "chunked" in headers.get("transfer-encoding", "")
            clen = _safe_int(headers.get("content-length", "-1"))
            if chunked:
                async for _ in _read_chunked(self.reader, rest, timeout):
                    pass
            elif clen >= 0:
                async for _ in _read_content_length(self.reader, rest, clen, timeout):
                    pass
            p = urlparse(loc)
            npath = p.path + ("?" + p.query if p.query else "")
            follow = (f"GET {npath} HTTP/1.1\r\nHost: {p.netloc}\r\n"
                      f"Connection: keep-alive\r\n\r\n").encode()
            self.writer.write(follow)
            await self.writer.drain()
            status, headers, rest = await _read_response_headers(self.reader, timeout)

        if status == 0:
            raise RelayHTTPError(0, "empty response (connection dropped by Google)")
        if status != 200:
            err = b""
            async for c in _read_until_eof(self.reader, rest, timeout):
                err += c
            raise RelayHTTPError(status, err[:200].decode(errors="ignore"))

        chunked = "chunked" in headers.get("transfer-encoding", "")
        content_len = _safe_int(headers.get("content-length", "-1"))

        async def fill():
            if chunked:
                async for c in _read_chunked(self.reader, rest, timeout):
                    yield c
            elif content_len >= 0:
                async for c in _read_content_length(self.reader, rest, content_len, timeout):
                    yield c
            else:
                async for c in _read_until_eof(self.reader, rest, timeout):
                    yield c

        line_buf = bytearray()
        saw_json = False
        async for chunk in fill():
            line_buf.extend(chunk)
            while b"\n" in line_buf:
                line, line_buf = line_buf.split(b"\n", 1)
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = (await loop.run_in_executor(None, json.loads, line)
                           if len(line) > BIG else json.loads(line))
                except Exception:
                    raise RelayFormatError(line[:200].decode(errors="ignore"))
                saw_json = True
                yield obj
        if line_buf.strip():
            last = line_buf.strip()
            try:
                yield (await loop.run_in_executor(None, json.loads, last)
                       if len(last) > BIG else json.loads(last))
                saw_json = True
            except Exception:
                raise RelayFormatError(last[:200].decode(errors="ignore"))
        # empty body (no frames) is a legitimate idle long-poll result
        _ = saw_json


# ── TLS connection pool ──────────────────────────────────────────────────────
class ConnectionPool:
    def __init__(self, target_size: int, active_ips: list):
        self.target_size = target_size
        self.active_ips = active_ips
        self.queue = asyncio.Queue()
        self.ip_idx = 0
        self.sni_idx = 0
        self.pending_tasks = set()
        self.is_active = False

    def _next_target(self):
        ip = self.active_ips[self.ip_idx % len(self.active_ips)]
        sni = SNI_HOSTS[self.sni_idx % len(SNI_HOSTS)]
        self.ip_idx += 1
        self.sni_idx += 1
        return ip, sni

    async def _replenish_loop(self):
        while True:
            try:
                alive = []
                while not self.queue.empty():
                    conn = self.queue.get_nowait()
                    if time.monotonic() - conn.created_at < 40.0 and conn.is_healthy():
                        alive.append(conn)
                    else:
                        conn.close()
                for conn in alive:
                    self.queue.put_nowait(conn)
                if self.is_active:
                    need = self.target_size - (self.queue.qsize() + len(self.pending_tasks))
                    for _ in range(max(0, need)):
                        ip, sni = self._next_target()
                        task = asyncio.create_task(self._build_conn(ip, sni))
                        self.pending_tasks.add(task)
                        task.add_done_callback(self.pending_tasks.discard)
                await asyncio.sleep(1.0)
            except Exception:
                await asyncio.sleep(1.0)

    async def _build_conn(self, ip, sni):
        conn = PrewarmedConn(ip, sni)
        try:
            await asyncio.wait_for(conn.connect(), timeout=3.5)
            await self.queue.put(conn)
        except Exception:
            conn.close()

    async def get(self) -> PrewarmedConn:
        while not self.queue.empty():
            conn = self.queue.get_nowait()
            if time.monotonic() - conn.created_at < 40.0 and conn.is_healthy():
                return conn
            conn.close()
        for _ in range(3):
            ip, sni = self._next_target()
            conn = PrewarmedConn(ip, sni)
            try:
                await asyncio.wait_for(conn.connect(), timeout=3.5)
                return conn
            except Exception:
                conn.close()
        raise Exception("timeout acquiring fallback TLS connection")

    def put_back(self, conn: PrewarmedConn):
        if time.monotonic() - conn.created_at < 40.0 and conn.is_healthy():
            self.queue.put_nowait(conn)
        else:
            conn.close()


# ── the tunnel client ────────────────────────────────────────────────────────
class TunnelClient:
    def __init__(self, server_urls, socks_host, socks_port):
        self.accounts = AccountManager(server_urls, DAILY_BUDGET_PER_ACCOUNT)
        self.socks_host = socks_host
        self.socks_port = socks_port
        self.conns: Dict[int, Conn] = {}
        self._nid = 0
        self._lock = asyncio.Lock()
        self.active_ips = []
        self.pool = None
        self.wakeup_event = asyncio.Event()
        self.slot_event = asyncio.Event()
        self.outbuf_event = asyncio.Event()   # fires when outbufs are flushed
        self._direct_tasks = set()
        self._rx_tasks = set()        # strong refs so decode/deliver can't be GC'd
        self._drain_tasks = set()     # strong refs for in-flight drains
        self._post_tasks = set()      # strong refs for in-flight polls
        self._inflight = 0
        self.total_calls = 0
        self.last_report = time.monotonic()

    # -- compression-aware (de)coders --------------------------------------
    async def _encode(self, raw: bytes):
        loop = asyncio.get_running_loop()
        if len(raw) > BIG:
            payload, z = await loop.run_in_executor(None, _compress, raw)
            b = await loop.run_in_executor(None, lambda p: base64.b64encode(p).decode(), payload)
        else:
            payload, z = _compress(raw)
            b = base64.b64encode(payload).decode()
        return b, z

    async def _decode(self, d: str, z: int) -> bytes:
        loop = asyncio.get_running_loop()
        raw = (await loop.run_in_executor(None, base64.b64decode, d)
               if len(d) > BIG else base64.b64decode(d))
        if z:
            raw = (await loop.run_in_executor(None, gzip.decompress, raw)
                   if len(raw) > BIG else gzip.decompress(raw))
        return raw

    # -- google edge IP scan (kept from original) --------------------------
    async def scan_google_ips(self):
        log.info(f"Scanning {len(GOOGLE_IPS_CANDIDATES)} Google edge IPs...")

        async def check(ip):
            start = time.monotonic()
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.set_alpn_protocols(["http/1.1"])
                r, w = await asyncio.wait_for(
                    asyncio.open_connection(ip, 443, ssl=ctx, server_hostname="www.google.com"),
                    timeout=2.0)
                w.close()
                return ip, time.monotonic() - start
            except Exception:
                return ip, 999.0

        backoff = 5.0
        while True:
            results = await asyncio.gather(*[check(ip) for ip in GOOGLE_IPS_CANDIDATES])
            working = sorted([r for r in results if r[1] < 999.0], key=lambda x: x[1])
            if working:
                break
            # Don't kill the process — IPs flap during a blackout. Wait and re-scan.
            log.error(f"All Google IPs are blocked/timed out right now. "
                      f"Re-scanning in {backoff:.0f}s...")
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 120.0)
        self.active_ips = [r[0] for r in working[:10]]
        avg = sum(r[1] for r in working[:10]) / len(self.active_ips)
        log.info(f"Scan done: {len(working)} IPs up, using top {len(self.active_ips)} "
                 f"(avg {avg*1000:.0f}ms).")

    # -- SOCKS5 plumbing ----------------------------------------------------
    def _next_id(self):
        self._nid += 1
        return self._nid

    def _should_bypass(self, host):
        return host in BYPASS_EXACT_DOMAINS or host.endswith(BYPASS_SUFFIXES)

    async def _socks5(self, reader, writer):
        try:
            hdr = await asyncio.wait_for(reader.readexactly(2), 15)
            if hdr[0] != 5:
                return None
            await reader.readexactly(hdr[1])
            writer.write(b"\x05\x00")
            await writer.drain()
            hdr = await reader.readexactly(4)
            if hdr[0] != 5 or hdr[1] != 1:
                writer.write(b"\x05\x07\x00\x01" + b"\x00" * 6)
                return None
            atyp = hdr[3]
            if atyp == 1:
                host = ".".join(map(str, await reader.readexactly(4)))
            elif atyp == 3:
                n = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(n)).decode()
            elif atyp == 4:
                import socket as _s
                host = _s.inet_ntop(_s.AF_INET6, await reader.readexactly(16))
            else:
                return None
            port = struct.unpack("!H", await reader.readexactly(2))[0]
            return host, port
        except Exception:
            return None

    async def _handle_local(self, reader, writer):
        should_close = True
        try:
            result = await self._socks5(reader, writer)
            if not result:
                return
            host, port = result

            if self._should_bypass(host):
                log.info(f"DIRECT -> {host}:{port}")
                try:
                    rr, rw = await asyncio.open_connection(host, port)
                except Exception as e:
                    log.error(f"direct connect failed {host}:{port}: {e}")
                    return
                writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                should_close = False

                async def relay(src, dst):
                    try:
                        while True:
                            data = await src.read(CHUNK_SIZE)
                            if not data or dst.is_closing():
                                break
                            dst.write(data)
                            await dst.drain()
                    except Exception:
                        pass
                    finally:
                        try:
                            dst.close()
                        except Exception:
                            pass

                for coro in (relay(reader, rw), relay(rr, writer)):
                    t = asyncio.create_task(coro)
                    self._direct_tasks.add(t)
                    t.add_done_callback(self._direct_tasks.discard)
                return

            cid = self._next_id()
            conn = Conn(cid, reader, writer, host, port)
            async with self._lock:
                self.conns[cid] = conn
            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            try:
                early = await asyncio.wait_for(reader.read(CHUNK_SIZE), timeout=0.2)
                if early:
                    async with self._lock:
                        conn.outbuf.extend(early)
                else:
                    conn.local_eof = True
            except asyncio.TimeoutError:
                pass
            self.wakeup_event.set()
            should_close = False
            await self._drain_local(conn)
        except Exception:
            pass
        finally:
            if should_close:
                try:
                    writer.close()
                except Exception:
                    pass

    async def _drain_local(self, conn: Conn):
        try:
            while True:
                # Backpressure: if our outbuf isn't draining (e.g. every account is
                # resting, or we're deep in transient backoff), stop pulling from
                # the browser so a stalled upload can't grow memory without bound.
                # The browser's own TCP send buffer fills and it pauses — no data
                # is dropped. Mirrors the server's pending_data backpressure.
                while len(conn.outbuf) >= OUTBUF_CAP and not conn.local_eof:
                    self.outbuf_event.clear()
                    try:
                        await asyncio.wait_for(self.outbuf_event.wait(), timeout=1.0)
                    except asyncio.TimeoutError:
                        pass
                data = await conn.reader.read(CHUNK_SIZE)
                if not data:
                    conn.local_eof = True
                    self.wakeup_event.set()
                    break
                async with self._lock:
                    conn.outbuf.extend(data)
                self.wakeup_event.set()
        except Exception:
            conn.local_eof = True
            self.wakeup_event.set()

    def _has_upstream(self) -> bool:
        for c in self.conns.values():
            if c.want_open or c.outbuf or (c.local_eof and not c.closed_sent):
                return True
        return False

    async def _gather_frames(self) -> list:
        # Phase 1 (lock held, sync only): snapshot raw bytes + assign seq. No
        # base64/gzip here, so a big upload chunk can't block RX delivery or new
        # connection registration while it encodes.
        specs = []
        async with self._lock:
            for cid, c in list(self.conns.items()):
                if c.want_open:
                    raw = bytes(c.outbuf)
                    c.outbuf.clear()
                    specs.append(("open", cid, c.host, c.port, c.tx_seq, raw))
                    c.tx_seq += 1
                    c.want_open = False
                elif c.outbuf:
                    raw = bytes(c.outbuf)
                    c.outbuf.clear()
                    specs.append(("data", cid, None, None, c.tx_seq, raw))
                    c.tx_seq += 1
                if c.local_eof and not c.closed_sent and not c.want_open:
                    specs.append(("close", cid, None, None, c.tx_seq, None))
                    c.tx_seq += 1
                    c.closed_sent = True
        # We just drained outbufs — wake any conn parked on backpressure.
        if specs:
            self.outbuf_event.set()
        # Phase 2 (lock released): encode, preserving per-conn seq order.
        frames = []
        for kind, cid, host, port, seq, raw in specs:
            if kind == "open":
                frame = {"t": "open", "id": cid, "h": host, "p": port, "seq": seq}
                if raw:
                    d, z = await self._encode(raw)
                    frame["d"] = d
                    if z:
                        frame["z"] = 1
                frames.append(frame)
            elif kind == "data":
                d, z = await self._encode(raw)
                f = {"t": "data", "id": cid, "seq": seq, "d": d}
                if z:
                    f["z"] = 1
                frames.append(f)
            else:  # close
                frames.append({"t": "close", "id": cid, "seq": seq})
        return frames

    def _reset_conn(self, c: Conn):
        """Tear a connection down (lock held). The browser sees a reset, not a hang."""
        c.local_eof = True
        try:
            c.writer.close()
        except Exception:
            pass
        self.conns.pop(c.cid, None)

    def _apply_rx(self, c: Conn, f: dict):
        """Write one already-decoded frame to the browser (lock held, sync only —
        no drain here; backpressure is handled off-lock by _schedule_drain)."""
        ft = f.get("t")
        if ft == "data":
            if f.get("_decerr"):
                self._reset_conn(c)
                return
            data = f.get("_raw")
            if data is None or c.writer.is_closing():
                return
            try:
                c.writer.write(data)
                c.last_rx_at = time.time()
            except Exception:
                self._reset_conn(c)
        elif ft in ("close", "error"):
            self._reset_conn(c)

    def _schedule_drain(self, c: Conn):
        """Drain one connection off the global lock, coalescing so a slow browser
        socket applies backpressure only to itself, never to the whole tunnel."""
        if c.draining:
            return
        c.draining = True

        async def _drain():
            try:
                await c.writer.drain()
            except Exception:
                async with self._lock:
                    self._reset_conn(c)
            finally:
                c.draining = False

        t = asyncio.create_task(_drain())
        self._drain_tasks.add(t)
        t.add_done_callback(self._drain_tasks.discard)

    async def _deliver(self, obj: dict):
        """Decode a downstream frame OFF the lock, then apply it in seq order."""
        if obj.get("t") == "data" and "d" in obj:
            try:
                obj["_raw"] = await self._decode(obj["d"], obj.get("z", 0))
            except Exception:
                obj["_decerr"] = True
        await self._handle_rx_frame(obj)

    async def _handle_rx_frame(self, f: dict):
        cid, seq = f.get("id"), f.get("seq")
        drain_conn = None
        async with self._lock:
            c = self.conns.get(cid)
            if not c:
                return
            if seq is not None:
                if seq < c.rx_seq:
                    return
                c.rx_buffer[seq] = f
                if len(c.rx_buffer) > RX_BUFFER_CAP:
                    # unfillable gap (a poll's data was lost and won't be resent)
                    log.debug(f"cid {cid}: rx buffer overflow, resetting")
                    self._reset_conn(c)
                    return
                while c.rx_seq in c.rx_buffer:
                    self._apply_rx(c, c.rx_buffer.pop(c.rx_seq))
                    c.rx_seq += 1
                # Track the age of an *open* gap: set the clock when a gap first
                # appears, leave it running while the gap persists (even as other
                # frames keep arriving), clear it once the gap closes. This way a
                # frame lost mid-stream still trips the stall reaper.
                if c.rx_buffer and not c.rx_wait_since:
                    c.rx_wait_since = time.time()
                elif not c.rx_buffer:
                    c.rx_wait_since = 0.0
            else:
                self._apply_rx(c, f)
            if c.cid in self.conns and c.writer and not c.writer.is_closing():
                drain_conn = c
        if drain_conn is not None:
            self._schedule_drain(drain_conn)

    async def _reaper_loop(self):
        """Reset connections whose downstream has stalled on an unfillable gap,
        so a lost poll becomes a clean reset instead of a permanent hang."""
        while True:
            try:
                await self._reap_once()
            except Exception as e:
                log.debug(f"reaper loop error (continuing): {e}")
                await asyncio.sleep(5.0)

    async def _reap_once(self):
        await asyncio.sleep(5.0)
        now = time.time()
        async with self._lock:
            for cid, c in list(self.conns.items()):
                if c.rx_wait_since and now - c.rx_wait_since > RX_STALL_TIMEOUT:
                    log.debug(f"cid {cid}: rx stalled {now - c.rx_wait_since:.0f}s, resetting")
                    self._reset_conn(c)
                elif (c.closed_sent and not c.rx_buffer
                      and now - c.last_rx_at > CONN_IDLE_TIMEOUT):
                    # We EOF'd upstream and no response bytes have arrived for a
                    # long time — reclaim the half-closed conn. An active
                    # download keeps last_rx_at fresh, so it is NOT reaped.
                    log.debug(f"cid {cid}: half-closed idle {now - c.last_rx_at:.0f}s, reclaiming")
                    self._reset_conn(c)

    def _drop_frames(self, frames):
        """A call failed; tear down the connections whose data we lost so the
        browser sees a clean reset instead of a hang."""
        for f in frames:
            cid = f.get("id")
            c = self.conns.get(cid)
            if c:
                try:
                    c.writer.close()
                except Exception:
                    pass
                self.conns.pop(cid, None)

    async def _do_post(self, acct: Account, frames: list, hold: float):
        try:
            payload = {"target": VPS_URL, "token": AUTH_TOKEN,
                       "body": {"sid": SESSION_ID, "frames": frames, "hold": hold}}
            try:
                conn = await asyncio.wait_for(self.pool.get(), timeout=10.0)
            except Exception as e:
                # No HTTP was sent → do NOT count it against the account budget.
                log.debug(f"pool starved: {e}")
                async with self._lock:
                    self._drop_frames(frames)
                return

            # Count the call only now that we are actually about to send it.
            await self.accounts.record_call(acct)
            self.total_calls += 1

            gas_err = None
            try:
                async for obj in conn.stream_post(acct.url, payload, POST_TIMEOUT):
                    if isinstance(obj, dict) and obj.get("_tun") == "err":
                        gas_err = obj
                        break
                    t = asyncio.create_task(self._deliver(obj))
                    self._rx_tasks.add(t)
                    t.add_done_callback(self._rx_tasks.discard)
            except (RelayHTTPError, RelayFormatError) as e:
                conn.close()
                if classify(e) == "QUOTA":
                    await self.accounts.mark_quota(acct, str(e))
                else:
                    backoff = await self.accounts.mark_transient(acct)
                    log.debug(f"transient on {_mask(acct.url)} (backoff {backoff:.1f}s): {e}")
                async with self._lock:
                    self._drop_frames(frames)
                return
            except Exception as e:
                conn.close()
                backoff = await self.accounts.mark_transient(acct)
                log.debug(f"network error on {_mask(acct.url)} (backoff {backoff:.1f}s): "
                          f"{type(e).__name__} {e}")
                async with self._lock:
                    self._drop_frames(frames)
                return

            if gas_err is not None:
                conn.close()
                etype = gas_err.get("etype", "TRANSPORT")
                msg = gas_err.get("msg", "")
                if etype == "QUOTA":
                    await self.accounts.mark_quota(acct, msg)
                elif etype == "BADREQ":
                    # Misconfiguration (unset ALLOWED_TARGET, token mismatch, bad
                    # target). Retrying won't help — make it loud instead of hiding
                    # it behind a silent transient retry.
                    await self.accounts.mark_transient(acct)
                    log.error(f"Relay rejected the request for {_mask(acct.url)}: {msg[:160]} "
                              f"— check ALLOWED_TARGET / AUTH_TOKEN in that Apps Script.")
                else:
                    backoff = await self.accounts.mark_transient(acct)
                    log.debug(f"relay transport error via {_mask(acct.url)} "
                              f"(backoff {backoff:.1f}s): {msg[:120]}")
                async with self._lock:
                    self._drop_frames(frames)
                return

            await self.accounts.mark_ok(acct)
            self.pool.put_back(conn)
        finally:
            self._inflight -= 1
            self.slot_event.set()
            self.wakeup_event.set()

    async def _report_loop(self):
        while True:
            try:
                await asyncio.sleep(60)
                log.info(f"calls this session: {self.total_calls} | "
                         f"per-account today: {self.accounts.status_line()} | "
                         f"open conns: {len(self.conns)}")
            except Exception as e:
                log.debug(f"report loop error (continuing): {e}")
                await asyncio.sleep(60)

    async def _poll_loop(self):
        last_start = 0.0
        while True:
            try:
                acct = await self.accounts.get_active()
                if acct is None:
                    resume = self.accounts.earliest_retry()
                    wait = (resume - time.time()) if resume else 60.0
                    wait = max(1.0, min(wait, 60.0))   # don't oversleep a transient dip
                    log.error(f"All accounts are resting. Retrying in {wait:.0f}s. "
                              f"If this persists it's quota — consider adding another account URL.")
                    await asyncio.sleep(wait)
                    continue

                # Keep a warm TLS pool even when idle so the ~1 call/IDLE_HOLD idle
                # poll doesn't pay a fresh-connect latency every time.
                self.pool.is_active = True

                # Respect transient backoff: don't launch a new poll on an account
                # that just failed until its backoff elapses. In-flight polls (if
                # any) keep running; this only gates *new* launches.
                now = time.time()
                if acct.retry_after > now:
                    await asyncio.sleep(min(acct.retry_after - now, 30.0))
                    continue

                if self._inflight >= MAX_INFLIGHT:
                    self.slot_event.clear()
                    try:
                        await asyncio.wait_for(self.slot_event.wait(), timeout=1.0)
                    except asyncio.TimeoutError:
                        pass
                    continue

                async with self._lock:
                    have_up = self._has_upstream()

                # If there's nothing to send and a drain poll is already open,
                # just wait — don't spend calls on redundant empty polls.
                if not have_up and self._inflight >= 1:
                    self.wakeup_event.clear()
                    try:
                        await asyncio.wait_for(self.wakeup_event.wait(), timeout=2.0)
                    except asyncio.TimeoutError:
                        pass
                    continue

                frames = await self._gather_frames()
                if not frames and self._inflight >= 1:
                    continue

                # space out call starts a touch to avoid hot-looping
                gap = MIN_GAP - (time.monotonic() - last_start)
                if gap > 0:
                    await asyncio.sleep(gap)

                self._inflight += 1
                last_start = time.monotonic()
                t = asyncio.create_task(self._do_post(acct, frames, IDLE_HOLD))
                self._post_tasks.add(t)
                t.add_done_callback(self._post_tasks.discard)
            except Exception as e:
                # Never let the poll loop die — that would freeze the whole tunnel.
                log.debug(f"poll loop error (continuing): {e}")
                await asyncio.sleep(0.5)

    async def run(self):
        await self.scan_google_ips()
        self.pool = ConnectionPool(POOL_SIZE, self.active_ips)
        server = await asyncio.start_server(self._handle_local, self.socks_host, self.socks_port)
        log.info(f"SOCKS5           {self.socks_host}:{self.socks_port}")
        log.info(f"accounts         {len(self.accounts.accounts)} (sticky fail-over, "
                 f"budget {DAILY_BUDGET_PER_ACCOUNT}/day each)")
        log.info(f"idle long-poll   {IDLE_HOLD:.0f}s hold  (≈{86400/IDLE_HOLD:.0f} calls/day idle)")
        # Keep strong refs to background loops so they can't be GC'd mid-run.
        self._bg_tasks = [
            asyncio.create_task(self.pool._replenish_loop()),
            asyncio.create_task(self._poll_loop()),
            asyncio.create_task(self._report_loop()),
            asyncio.create_task(self._reaper_loop()),
        ]
        async with server:
            await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(TunnelClient(SERVER_URLS, SOCKS5_HOST, SOCKS5_PORT).run())
    except KeyboardInterrupt:
        log.info("stopped.")
