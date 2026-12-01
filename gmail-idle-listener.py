#!/usr/bin/env python3
"""Gmail inbound-mail listener (inbound only, read-only).

Watches a Gmail inbox in near real time with IMAP IDLE and appends one
JSON event per new message to an append-only log, where another process
can pick it up (a watcher, a notifier, a hook).

Authentication is a Gmail app password (16 characters, requires 2-Step
Verification), read from a 0600 file beside this script. The password is
never printed, logged, or stored anywhere else. It is scoped to mail
only (IMAP/SMTP) and revocable at myaccount.google.com/apppasswords.

Inbound-only enforcement:
  - The IMAP mailbox is opened read-only. The listener only ever issues
    SELECT, SEARCH, FETCH, IDLE and DONE. No STORE, EXPUNGE, APPEND,
    COPY or MOVE. It cannot mark, move, delete or send anything.
  - There is no send path anywhere in this program.

Why select() and not a socket timeout (the bug this file exists to avoid):
  CPython's imaplib reads responses through a buffered reader built on
  sock.makefile(). If the socket times out while readline() is waiting,
  the buffered reader is poisoned: the next readline() raises
  "cannot read from timed out object", a plain OSError that looks like a
  dead connection. A listener that sets a socket timeout for its IDLE
  tick therefore dies ~60 seconds after every login, forever. This
  listener never sets a socket timeout; it waits with select() and only
  calls readline() when data is available (or when bytes are already
  buffered inside the SSL object, which select() cannot see — see
  _idle_line_ready). The socket stays in blocking mode throughout.

State (all under STATE_DIR, default ~/.gmail-idle-listener/state):
  gmail-imap-events.jsonl    append-only new-mail events
  gmail-imap-baseline.json   {uidvalidity, last_uid} for at-least-once delivery
  gmail-imap-listener.heartbeat  {ts, mode, status, last_uid, events}
  gmail-imap-listener.status    last auth/connectivity failure, if any

Configuration (environment):
  GMAIL_IMAP_USER             Gmail address to log in as (required)
  GMAIL_APP_PASSWORD_FILE     path to the 0600 app-password file
                              (default: .gmail-app-password beside this script)
  GMAIL_LISTENER_STATE_DIR    state directory (default above)

Run as a systemd service (see gmail-imap-listener.service) or in the
foreground:  python3 gmail-idle-listener.py --baseline   # first run only
                 python3 gmail-idle-listener.py
"""

from __future__ import annotations

import argparse
import base64
import email as email_lib
import imaplib
import json
import os
import re
import select
import socket
import sys
import time
import traceback
from datetime import datetime, timezone
from urllib.parse import urlparse

IMAP_HOST = "imap.gmail.com"
IMAP_PORT = 993
IMAP_USER = os.environ.get("GMAIL_IMAP_USER", "").strip()
PASSWORD_FILE = os.environ.get(
    "GMAIL_APP_PASSWORD_FILE",
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 ".gmail-app-password"))
MAILBOX = "INBOX"

HOME = os.path.expanduser("~")
STATE_DIR = os.environ.get(
    "GMAIL_LISTENER_STATE_DIR",
    os.path.join(HOME, ".gmail-idle-listener", "state"))
EVENTS_FILE = os.path.join(STATE_DIR, "gmail-imap-events.jsonl")
BASELINE_FILE = os.path.join(STATE_DIR, "gmail-imap-baseline.json")
HEARTBEAT_FILE = os.path.join(STATE_DIR, "gmail-imap-listener.heartbeat")
STATUS_FILE = os.path.join(STATE_DIR, "gmail-imap-listener.status")
IDLE_RENEW_SECONDS = 25 * 60  # re-IDLE before Gmail's ~29 min timeout
IDLE_TICK_SECONDS = 60        # select() wait per IDLE tick; heartbeat tick
MAX_BACKOFF_SECONDS = 300

def log(msg: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(f"[{ts}] {msg}", flush=True)

def utcnow_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def atomic_write(path: str, data: str) -> None:
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(data)
    os.replace(tmp, path)

def write_heartbeat(mode: str, status: str, last_uid: int, events: int) -> None:
    payload = {
        "ts": utcnow_iso(),
        "mode": mode,
        "status": status,
        "last_uid": last_uid,
        "events": events,
    }
    try:
        atomic_write(HEARTBEAT_FILE, json.dumps(payload) + "\n")
    except OSError as exc:
        log(f"heartbeat write failed: {exc}")

def write_status(status: str, detail: str) -> None:
    payload = {"ts": utcnow_iso(), "status": status, "detail": detail}
    try:
        atomic_write(STATUS_FILE, json.dumps(payload) + "\n")
    except OSError as exc:
        log(f"status write failed: {exc}")

def clear_status() -> None:
    try:
        if os.path.exists(STATUS_FILE):
            os.remove(STATUS_FILE)
    except OSError:
        pass

def append_event(event: dict) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(EVENTS_FILE, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(event, ensure_ascii=False) + "\n")

def load_baseline() -> dict:
    try:
        with open(BASELINE_FILE, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and "last_uid" in data:
            return data
    except (OSError, ValueError):
        pass
    return {"uidvalidity": None, "last_uid": 0}

def save_baseline(uidvalidity, last_uid: int) -> None:
    atomic_write(
        BASELINE_FILE,
        json.dumps({"uidvalidity": uidvalidity, "last_uid": last_uid}) + "\n",
    )

def header_value(headers: bytes, name: str) -> str:
    """One header's decoded value, or "" when absent. Folded headers are
    collapsed to a single line so watch substring matching works across
    folds."""
    try:
        msg = email_lib.message_from_bytes(headers)
        return " ".join(str(msg.get(name, "") or "").split())
    except Exception:
        return ""

def make_event(*, uid=None, gm_msgid=None, gm_thrid=None,
               from_=None, subject=None, date=None, message_id=None,
               source: str) -> dict:
    event = {
        "ts": utcnow_iso(),
        "source": source,
        "from": from_ or "",
        "subject": subject or "",
        "date": date or "",
        "message_id": message_id or "",
    }
    if uid is not None:
        event["uid"] = int(uid)
    if gm_msgid is not None:
        event["gm_msgid"] = str(gm_msgid)
        try:
            event["gmail_id"] = format(int(gm_msgid), "x")
        except ValueError:
            pass
    if gm_thrid is not None:
        event["gm_thrid"] = str(gm_thrid)
        try:
            event["gmail_thread_id"] = format(int(gm_thrid), "x")
        except ValueError:
            # Gmail API threadIds are already hex strings; int() fails on
            # them, which used to drop gmail_thread_id entirely and break
            # thread-scoped watch matching in cli mode.
            event["gmail_thread_id"] = str(gm_thrid)
    return event

# ---------------------------------------------------------------- IMAP mode

def read_app_password() -> str | None:
    """App password for IMAP LOGIN, from the 0600 file beside this script.

    Returns None when the file is absent (imap_connect raises). The file
    holds only the 16-character password; spaces are stripped because
    Google displays it in groups of four. Nothing in this program ever
    prints or logs the password.
    """
    try:
        with open(PASSWORD_FILE, encoding="utf-8") as fh:
            password = "".join(fh.read().split())
        return password or None
    except OSError:
        return None

def _proxy_connect(host: str, port: int, timeout: int = 30) -> socket.socket:
    """Open a TCP socket to host:port, tunnelling through the egress HTTP
    proxy (CONNECT) when the proxy env vars are set; direct otherwise.

    The proxy URL (with its auth) is read from the environment at call
    time and never logged or stored. A failed CONNECT raises; the caller's
    backoff/reconnect loop handles transients (the proxy occasionally
    hangs a first CONNECT — verified Nov 18, 2026: a 993 CONNECT timed
    out once, then succeeded on retry).
    """
    proxy_url = (os.environ.get("HTTPS_PROXY")
                 or os.environ.get("https_proxy")
                 or os.environ.get("ALL_PROXY")
                 or os.environ.get("all_proxy"))
    if not proxy_url:
        return socket.create_connection((host, port), timeout=timeout)
    u = urlparse(proxy_url)
    proxy_host, proxy_port = u.hostname, u.port or 3128
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        headers = [f"CONNECT {host}:{port} HTTP/1.1",
                   f"Host: {host}:{port}"]
        if u.username:
            creds = f"{u.username}:{u.password or ''}"
            auth = base64.b64encode(creds.encode()).decode()
            headers.append(f"Proxy-Authorization: Basic {auth}")
        headers.append("Proxy-Connection: keep-alive")
        sock.sendall(("\r\n".join(headers) + "\r\n\r\n").encode())
        resp = b""
        sock.settimeout(timeout)
        while b"\r\n\r\n" not in resp:
            chunk = sock.recv(4096)
            if not chunk:
                raise RuntimeError(
                    f"proxy closed CONNECT to {host}:{port}")
            resp += chunk
            if len(resp) > 65536:
                raise RuntimeError("proxy CONNECT response too large")
        status = resp.split(b"\r\n", 1)[0].decode(errors="replace")
        if " 200 " not in status:
            raise RuntimeError(
                f"proxy CONNECT to {host}:{port} failed: {status}")
    except Exception:
        sock.close()
        raise
    return sock

class _ProxiedIMAP4_SSL(imaplib.IMAP4_SSL):
    """IMAP4_SSL whose TCP socket goes through the egress proxy (CONNECT)
    when configured; direct otherwise. The tunnel socket is wrapped in
    TLS exactly as IMAP4_SSL._create_socket does — overriding without the
    wrap leaves a plaintext socket on port 993 and Gmail closes it (EOF)."""

    def _create_socket(self, timeout):
        sock = _proxy_connect(self.host, self.port,
                              timeout if timeout else 30)
        return self.ssl_context.wrap_socket(sock, server_hostname=self.host)

def imap_connect() -> imaplib.IMAP4_SSL:
    conn = _ProxiedIMAP4_SSL(IMAP_HOST, IMAP_PORT)
    try:
        password = read_app_password()
        if password:
            # Gmail app password (16 chars; requires 2-Step Verification).
            # Scoped to mail only (IMAP/SMTP); cannot log into the Google
            # account or change settings. Revocable at
            # myaccount.google.com/apppasswords.
            conn.login(IMAP_USER, password)
            log("imap login: app password")
        else:
            raise RuntimeError(
                "no app password found: create a Gmail app password "
                "(16 characters, requires 2-Step Verification) and save "
                "it in the 0600 file beside this script, or set "
                "GMAIL_APP_PASSWORD_FILE")
    except Exception:
        try:
            conn.logout()
        except Exception:
            pass
        raise
    return conn

def baseline_idle() -> None:
    """Record the current max UID as the baseline; emit no events.

    Run once before the first live start (and after any UIDVALIDITY reset):
    without it, the first session would treat the whole inbox as new mail.
    """
    conn = imap_connect()
    try:
        typ, data = conn.select(MAILBOX, readonly=True)
        if typ != "OK":
            raise RuntimeError(f"SELECT failed: {typ} {data!r}")
        uidvalidity = None
        try:
            uidvalidity = conn.response("UIDVALIDITY")[1][0].decode()
        except Exception:
            pass
        typ, data = conn.uid("SEARCH", None, "ALL")
        max_uid = 0
        if typ == "OK" and data and data[0]:
            max_uid = max(int(u) for u in data[0].split())
        save_baseline(uidvalidity, max_uid)
        log(f"idle baseline: uidvalidity={uidvalidity} last_uid={max_uid} "
            f"(no events emitted)")
        print(json.dumps({"uidvalidity": uidvalidity, "last_uid": max_uid}))
    finally:
        try:
            conn.logout()
        except Exception:
            pass

def imap_fetch_new(conn: imaplib.IMAP4_SSL, last_uid: int):
    """Fetch headers for UIDs above last_uid. Returns (events, new_last_uid)."""
    typ, data = conn.uid("SEARCH", None, f"UID {last_uid + 1}:*")
    if typ != "OK" or not data or not data[0]:
        return [], last_uid
    uid_list = [int(u) for u in data[0].split() if int(u) > last_uid]
    if not uid_list:
        return [], last_uid
    uid_set = ",".join(str(u) for u in uid_list)
    typ, data = conn.uid(
        "FETCH", uid_set,
        "(UID BODY[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID)] "
        "X-GM-THRID X-GM-MSGID)",
    )
    if typ != "OK":
        raise RuntimeError(f"FETCH failed: {typ} {data!r}")
    events = []
    for item in data:
        if not isinstance(item, tuple) or len(item) < 2:
            continue
        head, payload = item[0], item[1]
        if isinstance(payload, bytes) and b"UID " not in head and b"UID " not in payload:
            # payload may be the header bytes; head carries the FETCH line
            pass
        text = head if isinstance(head, bytes) else b""
        blob = payload if isinstance(payload, bytes) else b""
        # The FETCH response line (head) carries UID / X-GM-THRID / X-GM-MSGID;
        # the header block may be in payload or appended to head.
        combined = text + b" " + blob
        uid_m = re.search(rb"UID (\d+)", combined)
        thrid_m = re.search(rb"X-GM-THRID (\d+)", combined)
        msgid_m = re.search(rb"X-GM-MSGID (\d+)", combined)
        # Header block: the part that looks like RFC822 headers.
        header_block = blob
        if b"FROM:" not in blob.upper() and b"FROM:" in text.upper():
            header_block = text
        # Strip any FETCH framing from the header block: keep from first header.
        # (When the first header is at offset 0 there is nothing to strip;
        # the old code kept scanning and sliced it away — that dropped From
        # whenever it was the first header, which broke watch matching.)
        upper = header_block.upper()
        for marker in (b"FROM:", b"SUBJECT:", b"DATE:", b"MESSAGE-ID:"):
            idx = upper.find(marker)
            if idx >= 0:
                if idx > 0:
                    header_block = header_block[idx:]
                break
        event = make_event(
            uid=int(uid_m.group(1)) if uid_m else None,
            gm_msgid=msgid_m.group(1).decode() if msgid_m else None,
            gm_thrid=thrid_m.group(1).decode() if thrid_m else None,
            from_=header_value(header_block, "From"),
            subject=header_value(header_block, "Subject"),
            date=header_value(header_block, "Date"),
            message_id=header_value(header_block, "Message-ID"),
            source="imap-idle",
        )
        events.append(event)
    events.sort(key=lambda e: e.get("uid", 0))
    return events, max(uid_list)

def _idle_line_ready(conn: imaplib.IMAP4_SSL, timeout: float) -> bool:
    """True if an IDLE response line can be read without blocking.

    Waits with select() instead of a socket timeout. A timeout on the
    socket poisons CPython's buffered reader: the first readline() after
    a timeout raises "cannot read from timed out object", which killed
    every IDLE session ~60s after login (Dec 1, 2026). The socket stays
    in blocking mode; readline() is only called when select() reports
    data, or when bytes are already buffered inside the SSL object
    (select() cannot see those — check pending() first).
    """
    sock = conn.sock
    try:
        if hasattr(sock, "pending") and sock.pending():
            return True
    except Exception:
        pass
    try:
        r, _, _ = select.select([sock], [], [], timeout)
    except (OSError, ValueError):
        return False
    return bool(r)

def imap_idle_session(event_count: int) -> int:
    """One connected IDLE session. Returns updated event count."""
    baseline = load_baseline()
    last_uid = int(baseline.get("last_uid", 0))
    conn = imap_connect()
    try:
        typ, data = conn.select(MAILBOX, readonly=True)
        if typ != "OK":
            raise RuntimeError(f"SELECT failed: {typ} {data!r}")
        uidvalidity = None
        try:
            uidvalidity = conn.response("UIDVALIDITY")[1][0].decode()
        except Exception:
            pass
        if baseline.get("uidvalidity") is not None and uidvalidity is not None \
                and str(baseline["uidvalidity"]) != str(uidvalidity):
            # UIDs from the old validity are meaningless; baseline to the
            # current max UID without emitting events for existing mail.
            # (The old code reset last_uid to 0 here, which would have
            # backfilled the whole inbox as "new".)
            log("UIDVALIDITY changed; re-baselining (no backfill)")
            typ, data = conn.uid("SEARCH", None, "ALL")
            if typ == "OK" and data and data[0]:
                last_uid = max(int(u) for u in data[0].split())
            else:
                last_uid = 0
            save_baseline(uidvalidity, last_uid)
        # Catch up on anything that arrived while we were away (bounded).
        events, last_uid = imap_fetch_new(conn, last_uid)
        for event in events:
            append_event(event)
            event_count += 1
            log(f"new mail (catch-up): {event['from']} | {event['subject']}")
        save_baseline(uidvalidity, last_uid)
        write_heartbeat("idle", "ok", last_uid, event_count)
        clear_status()

        # No socket timeout here: the socket inherits a 30s timeout from
        # _proxy_connect, and any timeout poisons the buffered reader
        # (see _idle_line_ready). Clear it; every read below is guarded
        # by select() instead, so no readline() can block forever.
        conn.sock.settimeout(None)
        idle_since = time.monotonic()
        while True:
            tag = conn._new_tag()
            conn.send(tag + b" IDLE\r\n")
            if not _idle_line_ready(conn, IDLE_TICK_SECONDS):
                raise RuntimeError("IDLE not accepted: no continuation")
            line = conn.readline()
            if not line or not line.startswith(b"+"):
                raise RuntimeError(f"IDLE not accepted: {line!r}")
            exists = False
            while True:
                if time.monotonic() - idle_since >= IDLE_RENEW_SECONDS:
                    break
                if not _idle_line_ready(conn, IDLE_TICK_SECONDS):
                    # Tick with no server traffic: heartbeat, stay in IDLE.
                    write_heartbeat("idle", "ok", last_uid, event_count)
                    continue
                line = conn.readline()
                if not line:
                    raise RuntimeError("connection closed during IDLE")
                if b"EXISTS" in line:
                    exists = True
                if b"BYE" in line:
                    raise RuntimeError(f"server BYE: {line!r}")
            conn.send(b"DONE\r\n")
            while True:
                if not _idle_line_ready(conn, IDLE_TICK_SECONDS):
                    raise RuntimeError("DONE response timeout")
                line = conn.readline()
                if not line:
                    raise RuntimeError("connection closed after DONE")
                if line.startswith(tag):
                    break
            idle_since = time.monotonic()
            if exists:
                events, last_uid = imap_fetch_new(conn, last_uid)
                for event in events:
                    append_event(event)
                    event_count += 1
                    log(f"new mail: {event['from']} | {event['subject']}")
                save_baseline(uidvalidity, last_uid)
            write_heartbeat("idle", "ok", last_uid, event_count)
    finally:
        try:
            conn.logout()
        except Exception:
            pass
    return event_count

def run_idle() -> None:
    event_count = 0
    backoff = 5
    while True:
        try:
            event_count = imap_idle_session(event_count)
            backoff = 5
        except imaplib.IMAP4.error as exc:
            detail = f"IMAP error: {exc}"
            log(detail)
            write_status("imap_error", detail[:500])
            write_heartbeat("idle", "imap_error", 0, event_count)
        except (OSError, socket.error) as exc:
            detail = f"connection error: {exc}"
            log(detail)
            write_status("connection_error", detail[:500])
            write_heartbeat("idle", "connection_error", 0, event_count)
        except Exception:
            detail = "unexpected error:\n" + traceback.format_exc()
            log(detail)
            write_status("error", detail[:500])
            write_heartbeat("idle", "error", 0, event_count)
        log(f"reconnecting in {backoff}s")
        time.sleep(backoff)
        backoff = min(backoff * 2, MAX_BACKOFF_SECONDS)

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", action="store_true",
                        help="record the current max UID as the baseline "
                             "and exit without emitting events")
    args = parser.parse_args()
    if not IMAP_USER:
        parser.error(
            "set GMAIL_IMAP_USER to the Gmail address to watch, e.g. "
            "GMAIL_IMAP_USER=you@gmail.com")
    os.makedirs(STATE_DIR, exist_ok=True)
    if args.baseline:
        baseline_idle()
        return 0
    log(f"gmail-idle-listener starting (state dir: {STATE_DIR})")
    run_idle()
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
