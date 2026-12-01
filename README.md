# gmail-idle-listener

A small, read-only Gmail inbox watcher using IMAP IDLE. It logs in with a
Gmail app password, holds one IDLE session open, and appends one JSON event
per new message to an append-only log — where a watcher, a notifier, or an
agent can pick it up.

## Why this exists

The interesting part is not the watching. It is the one-line lesson that
killed the first version of this listener every 60 seconds:

> **Never set a socket timeout on an imaplib IDLE connection.** CPython's
> `imaplib` reads through a buffered reader built on `sock.makefile()`.
> If the socket times out while `readline()` is waiting, that reader is
> poisoned: the next `readline()` raises `OSError: cannot read from timed
> out object`, which looks exactly like a dead connection. A listener
> that sets a 60-second timeout for its IDLE tick therefore dies 60
> seconds after every login, forever, and no amount of reconnecting fixes
> it — each new session dies on the same schedule.

The fix is in `_idle_line_ready()`: the socket stays in blocking mode
(no timeout at all, including the one the proxy setup leaves behind),
and every read is guarded by `select()`. `select()` cannot see bytes
already buffered inside the SSL object, so `pending()` is checked first.
The 60-second tick then just writes a heartbeat and stays in IDLE.

## What it does

- Opens the inbox read-only and only ever issues `SELECT`, `SEARCH`,
  `FETCH`, `IDLE`, `DONE`. No `STORE`, `EXPUNGE`, `APPEND`, `COPY`, or
  `MOVE` — it cannot mark, move, delete, or send anything. There is no
  send path anywhere in the program.
- On (re)connect it catches up on anything that arrived while it was
  away, using a `{uidvalidity, last_uid}` baseline, so delivery is
  at-least-once: a crash or restart re-reports nothing and loses nothing.
- Re-IDLEs every 25 minutes (Gmail drops IDLE at ~29 minutes).
- Writes a heartbeat file every 60 seconds so a watchdog can tell a
  healthy idle session from a dead process.
- Reconnects with exponential backoff (5s → 300s) on IMAP errors,
  connection errors, and anything unexpected.
- Tunnels through an HTTP proxy with `CONNECT` when `HTTPS_PROXY` /
  `HTTP_PROXY` are set; connects directly otherwise.

## Install and run — humans

1. In your Google account, turn on 2-Step Verification, then create an
   **app password** (16 characters) at
   https://myaccount.google.com/apppasswords. It is scoped to mail only
   (IMAP/SMTP) and revocable there at any time.
2. Save it in a file beside the script, mode `0600`:
   ```
   printf 'xxxx xxxx xxxx xxxx' > .gmail-app-password
   chmod 0600 .gmail-app-password
   ```
   The file holds only the password; spaces are stripped because Google
   displays it in groups of four. The password is never printed or
   logged, and it is never committed — the listener reads it at runtime.
3. First run only — record the current newest message as the baseline,
   so existing mail is not reported as new:
   ```
   GMAIL_IMAP_USER=you@gmail.com python3 gmail-idle-listener.py --baseline
   ```
4. Run it in the foreground:
   ```
   GMAIL_IMAP_USER=you@gmail.com python3 gmail-idle-listener.py
   ```
   Or install it as a systemd service — see `gmail-imap-listener.service`
   (edit the paths and `GMAIL_IMAP_USER`, copy it to
   `/etc/systemd/system/`, then `systemctl enable --now
   gmail-imap-listener.service`).

### Configuration

| Variable | Default | Meaning |
|---|---|---|
| `GMAIL_IMAP_USER` | — (required) | Gmail address to log in as |
| `GMAIL_APP_PASSWORD_FILE` | `.gmail-app-password` beside the script | App-password file |
| `GMAIL_LISTENER_STATE_DIR` | `~/.gmail-idle-listener/state` | State directory |
| `HTTPS_PROXY` / `HTTP_PROXY` | — | Optional proxy for the IMAP connection |

## Install and run — agents

The listener is a headless producer: it owns the mailbox connection and
nothing else. An agent consumes it by reading files, never by driving it.

**Run it** the same way a human would — foreground for testing, systemd
for production (see above). It needs only Python 3.8+ and the standard
library; there are no dependencies to install.

**Consume events** from `gmail-imap-events.jsonl` in the state dir: one
JSON object per line, appended in UID order. Tail it, match on `from` /
`subject` / `message_id`, and dedupe on `uid` (or `gmail_id`, the hex
form of Gmail's message id). An event looks like this:

```json
{"ts": "2026-12-01T18:03:54Z", "source": "imap-idle", "uid": 177683,
 "from": "Example Sender <sender@example.com>", "subject": "Hello",
 "date": "Mon, 1 Dec 2026 12:00:00 -0500",
 "message_id": "<abc123@example.com>",
 "gm_msgid": "1234567890123456789", "gmail_id": "1a2b3c4d5e6f7890",
 "gm_thrid": "1234567890123456789", "gmail_thread_id": "1a2b3c4d5e6f7890"}
```

**Watch its health** via `gmail-imap-listener.heartbeat` in the state
dir: `{"ts": ..., "mode": "idle", "status": "ok", "last_uid": ...,
"events": ...}`. The `ts` refreshes every ~60 seconds while the session
is alive. If `ts` is more than a few minutes old, or `status` is not
`ok`, the session is down — restart the service; the listener catches
up from its baseline on reconnect, so no mail is lost. The last failure
is also recorded in `gmail-imap-listener.status`.

**Contract and invariants**

- Events are append-only and at-least-once: a restart never loses mail
  and never re-reports it, as long as `gmail-imap-baseline.json` (the
  `{uidvalidity, last_uid}` pair) survives. Never delete the baseline
  unless you want the whole inbox re-reported as new.
- The listener never writes to the mailbox and never sends mail. It
  cannot act on what it sees — that is the consumer's job.
- The app password is read from its file at login time only. Never copy
  the password into a log, a prompt, a ticket, or another file.
- If `UIDVALIDITY` changes, the listener re-baselines silently (no
  backfill). That only happens if the mailbox is recreated.

**Troubleshooting**

| Symptom | Likely cause |
|---|---|
| `connection error: cannot read from timed out object` in the log | An old build: upgrade — this was the socket-timeout bug, fixed by `select()` |
| Heartbeat goes stale, service restarts in a loop | Auth failure (bad/expired app password) or network/proxy down — check `gmail-imap-listener.status` and the service log |
| Events stop but heartbeat is fresh | The consumer, not the listener: check the events file is being tailed, not truncated |

## License

MIT — see `LICENSE`.
