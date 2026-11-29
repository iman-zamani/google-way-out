#!/usr/bin/env python3
"""
google-way-out — VPS server.

Receives tunneled frames (relayed by Google Apps Script), opens the real TCP
connections on behalf of the client, and streams data back over the same
request/response channel.

Changes in this rewrite:
  * Long-poll: the client tells us how long it may hold an idle request open
    (`hold`, clamped to <=28s). We return the instant downstream data is ready,
    otherwise we hold. This is what lets an idle tunnel cost ~1 Google call per
    25s instead of one per 1.5s — the single biggest factor in not tripping the
    daily URL-Fetch quota.
  * Opportunistic gzip on each direction (flag "z"), auto-skipped for data that
    doesn't compress (TLS, images) so we never waste CPU on it.
  * Protocol and multiplexing/fairness otherwise unchanged, so it stays
    compatible with the client's framing.
"""
import asyncio
import base64
import gzip
import json
import logging
import sys
import time
from typing import Dict, List
from aiohttp import web

BIND_HOST = "127.0.0.1"
BIND_PORT = 8080
AUTH_TOKEN = ""                 # must match the client; checked by the relay too

CONNECT_TIMEOUT = 8.0
SESSION_TTL     = 180
GC_INTERVAL     = 30
MAX_HOLD        = 28.0          # hard cap on long-poll hold time
GLOBAL_BUDGET   = 3145728       # max bytes returned per response (3 MB)
BIG             = 50000         # above this, do base64/gzip work in a thread
RX_BUFFER_CAP   = 512           # out-of-order frames held per conn before reset

ENABLE_COMPRESSION = True
COMPRESS_MIN       = 256

logging.basicConfig(level=logging.INFO, format="%(asctime)s [SERVER] %(message)s")
log = logging.getLogger("tunnel.server")


def _compress(raw: bytes):
    if not ENABLE_COMPRESSION or len(raw) < COMPRESS_MIN:
        return raw, 0
    sample = raw[:1024]
    if len(gzip.compress(sample, 1)) >= len(sample) * 0.92:
        return raw, 0
    gz = gzip.compress(raw, 1)
    return (gz, 1) if len(gz) < len(raw) else (raw, 0)


class ConnState:
    __slots__ = ("reader", "writer", "ready", "failed", "pending_data",
                 "outbound_buf", "remote_eof", "read_task", "tx_seq",
                 "rx_seq", "rx_buffer", "closed_sent", "pending_close")

    def __init__(self):
        self.reader = None
        self.writer = None
        self.ready = False
        self.failed = False
        self.pending_data = bytearray()
        self.outbound_buf = bytearray()
        self.remote_eof = False
        self.read_task = None
        self.tx_seq = 0
        self.rx_seq = 0
        self.rx_buffer = {}
        self.closed_sent = False
        self.pending_close = False   # client EOF'd upstream before we connected


class SessionState:
    def __init__(self):
        self.conns: Dict[int, ConnState] = {}
        self.error_queue: List[dict] = []
        self.lock = asyncio.Lock()
        self.last_active = time.monotonic()
        self.data_event = asyncio.Event()


sessions: Dict[str, SessionState] = {}
_sess_lock = asyncio.Lock()

# Strong refs to detached tasks so the event loop can't GC them mid-flight.
_bg_tasks: set = set()


def _spawn(coro):
    t = asyncio.create_task(coro)
    _bg_tasks.add(t)
    t.add_done_callback(_bg_tasks.discard)
    return t


async def _get_session(sid: str) -> SessionState:
    async with _sess_lock:
        if sid not in sessions:
            sessions[sid] = SessionState()
        s = sessions[sid]
        s.last_active = time.monotonic()
    return s


async def _background_reader(sess, cid, cs):
    try:
        while True:
            if len(cs.pending_data) > 5242880:     # 5 MB backpressure
                await asyncio.sleep(0.1)
                continue
            chunk = await cs.reader.read(65536)
            if not chunk:
                break
            async with sess.lock:
                cs.pending_data.extend(chunk)
                sess.data_event.set()
    except Exception:
        pass
    finally:
        async with sess.lock:
            cs.remote_eof = True
            sess.data_event.set()


async def _safe_write(writer, raw):
    try:
        writer.write(raw)
        await asyncio.wait_for(writer.drain(), timeout=0.5)
    except Exception:
        pass


def _half_close(writer):
    """Signal upstream EOF to the remote without tearing down its read side, so a
    request-then-EOF client can still receive the response. Falls back to a full
    close on transports that can't half-close."""
    try:
        if writer.can_write_eof():
            writer.write_eof()
        else:
            writer.close()
    except Exception:
        try:
            writer.close()
        except Exception:
            pass


async def _connect_task(sess, cid, host, port):
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=CONNECT_TIMEOUT)
    except Exception as e:
        async with sess.lock:
            if sess.conns.pop(cid, None):
                sess.error_queue.append({"t": "error", "id": cid, "msg": str(e)})
                sess.data_event.set()
        return
    pending = b""
    pend_close = False
    async with sess.lock:
        cs = sess.conns.get(cid)
        if not cs:
            w.close()
            return
        cs.reader, cs.writer, cs.ready = r, w, True
        if cs.outbound_buf:
            pending = bytes(cs.outbound_buf)
            cs.outbound_buf.clear()
        pend_close = cs.pending_close
        # Start reading the response even on a half-close, so a request-then-EOF
        # client still gets its reply.
        cs.read_task = asyncio.create_task(_background_reader(sess, cid, cs))
    if pending and not pend_close:
        _spawn(_safe_write(w, pending))
    elif pending and pend_close:
        await _safe_write(w, pending)      # flush the request BEFORE half-closing
    if pend_close:
        _half_close(w)


def _process_frame_server(sess, cid, cs, f, new_connects, writes_todo, eofs_todo):
    ft = f.get("t")
    if ft == "open":
        if "_raw" in f:
            cs.outbound_buf.extend(f["_raw"])
        new_connects.append((cid, f.get("h", ""), int(f.get("p", 0))))
    elif ft == "data":
        raw = f.get("_raw", b"")
        if cs.ready:
            writes_todo.append((cs.writer, raw))
        elif not cs.failed:
            cs.outbound_buf.extend(raw)
    elif ft == "close":
        # Client EOF'd its upstream. Half-close the remote AFTER any same-batch
        # data is flushed (handled in step 2); keep reading the response until the
        # remote EOFs, at which point extraction sends a close back to the client.
        if cs.ready and cs.writer:
            eofs_todo.append(cs.writer)
        else:
            cs.pending_close = True   # not connected yet; _connect_task handles it


async def handle_tunnel(req: web.Request) -> web.Response:
    start = time.monotonic()
    try:
        body = await req.json()
    except Exception:
        return web.Response(status=400)

    # Optional shared-secret check (defence in depth; the relay also checks it).
    if AUTH_TOKEN and req.headers.get("X-Tunnel-Token", "") != AUTH_TOKEN:
        return web.Response(status=403)

    sid = body.get("sid", "__anon__")
    frames = body.get("frames", [])
    hold = max(0.0, min(float(body.get("hold", 0.1)), MAX_HOLD))
    sess = await _get_session(sid)
    loop = asyncio.get_running_loop()
    new_connects, writes_todo, eofs_todo = [], [], []

    response = web.StreamResponse()
    response.content_type = "application/jsonl"
    await response.prepare(req)

    # 1a. Decode inbound (base64 + optional gunzip) off the lock.
    for f in frames:
        if f.get("t") in ("open", "data") and "d" in f:
            d = f["d"]
            raw = (await loop.run_in_executor(None, base64.b64decode, d)
                   if len(d) > BIG else base64.b64decode(d))
            if f.get("z"):
                raw = (await loop.run_in_executor(None, gzip.decompress, raw)
                       if len(raw) > BIG else gzip.decompress(raw))
            f["_raw"] = raw

    # 1b. Apply inbound under the lock (pure CPU, no awaits).
    err_frames = []
    async with sess.lock:
        if sess.error_queue:
            err_frames = sess.error_queue
            sess.error_queue = []
        for f in frames:
            cid, seq, ft = f.get("id"), f.get("seq"), f.get("t")
            if cid is None:
                continue
            if seq is not None:
                if ft == "open" and cid not in sess.conns:
                    sess.conns[cid] = ConnState()
                cs = sess.conns.get(cid)
                if cs:
                    if seq < cs.rx_seq:
                        continue
                    cs.rx_buffer[seq] = f
                    if len(cs.rx_buffer) > RX_BUFFER_CAP:
                        # unfillable gap (a client poll was lost) — drop the conn
                        if cs.read_task:
                            cs.read_task.cancel()
                        if cs.writer:
                            try:
                                cs.writer.close()
                            except Exception:
                                pass
                        sess.conns.pop(cid, None)
                        continue
                    while cs.rx_seq in cs.rx_buffer:
                        curr = cs.rx_buffer.pop(cs.rx_seq)
                        _process_frame_server(sess, cid, cs, curr, new_connects, writes_todo, eofs_todo)
                        cs.rx_seq += 1
            else:
                if ft == "open" and cid not in sess.conns:
                    sess.conns[cid] = ConnState()
                cs = sess.conns.get(cid)
                if cs:
                    _process_frame_server(sess, cid, cs, f, new_connects, writes_todo, eofs_todo)

    if err_frames:
        await response.write(("\n".join(json.dumps(f) for f in err_frames) + "\n").encode())

    # 2. Start connections and batch writes, THEN half-close. Writing before the
    #    EOF is what stops a final data+close in one batch from losing the data.
    for cid, host, port in new_connects:
        _spawn(_connect_task(sess, cid, host, port))
    drains = []
    for writer, raw in writes_todo:
        try:
            writer.write(raw)
            drains.append(writer)
        except Exception:
            pass
    if drains or eofs_todo:
        async def flush_then_eof():
            for w in drains:
                try:
                    await w.drain()
                except Exception:
                    pass
            for w in eofs_todo:          # upstream EOF, only after data is flushed
                _half_close(w)
        _spawn(flush_then_eof())

    # 3. Long-poll: wait until there is downstream data or the hold expires.
    #    Loop so a spurious wakeup with nothing ready keeps holding.
    deadline = time.monotonic() + hold

    def _has_output():
        for cs in sess.conns.values():
            if cs.ready and (cs.pending_data or (cs.remote_eof and not cs.closed_sent)):
                return True
        return False

    while True:
        async with sess.lock:
            ready = _has_output() or bool(sess.error_queue)
            # Clear UNCONDITIONALLY (clear-before-wait). With two concurrent polls
            # on one session the consumer that clears need not be the one that
            # waits, so a conditional clear can leave the event stuck set and spin
            # this loop at 100% CPU. Readers set() under sess.lock alongside real
            # output, so a set that lands after this clear is sticky and makes the
            # wait below return immediately → re-check sees the output → break.
            sess.data_event.clear()
        if ready:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            await asyncio.wait_for(sess.data_event.wait(), timeout=remaining)
        except asyncio.TimeoutError:
            break

    # late-arriving connect errors
    async with sess.lock:
        if sess.error_queue:
            late = sess.error_queue
            sess.error_queue = []
        else:
            late = []
    if late:
        await response.write(("\n".join(json.dumps(f) for f in late) + "\n").encode())

    # 4. Max-min fair extraction of downstream data (lock held, sync only).
    extracts = []
    budget = GLOBAL_BUDGET
    async with sess.lock:
        active = [(cid, cs) for cid, cs in sess.conns.items()
                  if cs.ready and (len(cs.pending_data) > 0 or (cs.remote_eof and not cs.closed_sent))]
        active.sort(key=lambda x: len(x[1].pending_data))
        for i, (cid, cs) in enumerate(active):
            fair = budget // (len(active) - i)
            n = min(len(cs.pending_data), fair)
            data = None
            if n > 0:
                data = bytes(cs.pending_data[:n])
                cs.pending_data = cs.pending_data[n:]
                budget -= n
            eof_close = (cs.remote_eof and len(cs.pending_data) == 0 and not cs.closed_sent)
            if data:
                extracts.append((cid, data, False, cs.tx_seq))
                cs.tx_seq += 1
            if eof_close:
                cs.closed_sent = True
                extracts.append((cid, None, True, cs.tx_seq))
                cs.tx_seq += 1
                if cs.writer:
                    try:
                        cs.writer.close()
                    except Exception:
                        pass
                sess.conns.pop(cid, None)

    # 5. Encode off the lock, single batched write.
    out_lines = []
    for cid, data, eof_close, seq in extracts:
        if data:
            if len(data) > BIG:
                payload, z = await loop.run_in_executor(None, _compress, data)
                b64 = await loop.run_in_executor(None, lambda p: base64.b64encode(p).decode(), payload)
            else:
                payload, z = _compress(data)
                b64 = base64.b64encode(payload).decode()
            frame = {"t": "data", "id": cid, "seq": seq, "d": b64}
            if z:
                frame["z"] = 1
            out_lines.append(json.dumps(frame))
        elif eof_close:
            out_lines.append(json.dumps({"t": "close", "id": cid, "seq": seq}))
    if out_lines:
        await response.write(("\n".join(out_lines) + "\n").encode())

    await response.write_eof()
    log.info(f"POST {time.monotonic()-start:.3f}s | new TCP: {len(new_connects)} | "
             f"out: {len(extracts)} | hold: {hold:.0f}s")
    return response


async def _gc_loop():
    while True:
        try:
            await asyncio.sleep(GC_INTERVAL)
            now = time.monotonic()
            to_del = []
            async with _sess_lock:
                for sid, sess in sessions.items():
                    if now - sess.last_active > SESSION_TTL:
                        to_del.append(sid)
            for sid in to_del:
                async with _sess_lock:
                    sess = sessions.pop(sid, None)
                if sess:
                    async with sess.lock:
                        for cs in sess.conns.values():
                            if cs.read_task:
                                cs.read_task.cancel()
                            if cs.writer:
                                try:
                                    cs.writer.close()
                                except Exception:
                                    pass
        except Exception as e:
            log.info(f"gc loop error (continuing): {e}")
            await asyncio.sleep(GC_INTERVAL)


async def create_app() -> web.Application:
    app = web.Application(client_max_size=512 * 1024 * 1024)
    app.router.add_post("/tunnel", handle_tunnel)

    async def _startup(a):
        _spawn(_gc_loop())

    app.on_startup.append(_startup)
    return app


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else BIND_PORT
    if not AUTH_TOKEN:
        log.warning("=" * 64)
        log.warning("AUTH_TOKEN is empty: anyone who reaches this /tunnel can use it.")
        log.warning("Set AUTH_TOKEN here, in client.py, and in google-script.gs.")
        log.warning("=" * 64)
    web.run_app(create_app(), host=BIND_HOST, port=port, access_log=None)
