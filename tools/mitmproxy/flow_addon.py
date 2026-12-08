"""mitmproxy addon: writes one JSON line per observed connection to a file,
matching internal/verify.FlowEvent (Go) so `mask mode --flow-log <path>` and
the TUI's Traffic tab can read it directly.

Why this exists: W0 (MASK's real-device spike) found mitmdump's own
human-readable stdout log isn't reliably parseable under redirection
(buffering swallowed lines entirely; see internal/verify/source.go's
"shortcut" comment) and its format isn't a stable contract. An addon
writing our own schema, flushed per line, has neither problem.

Usage:
    mitmdump -s tools/mitmproxy/flow_addon.py --set flow_log=/path/to/project/evidence/flows.jsonl

One JSON object per line:
    {"host": "...", "decrypted": true, "pin_error": false, "progress": true,
     "ts": "...", "method": "GET", "path": "/x", "status": 200,
     "req_bytes": 0, "resp_bytes": 0, "tls": "TLSv1.3"}

- "decrypted" / method/path/status/*_bytes/tls come from `request`+`response`
  (CONTRACTS §7 s1_decrypt: the proxy actually saw a decrypted request).
- "pin_error" comes from `tls_failed_client` (the app rejected our cert) -
  this is host-scoped evidence the *client* refused us, independent of s1.
- "progress" (s3_app_progress) isn't something mitmproxy can see at all
  (it's an on-device signal - did the app keep running) and is always
  false here; a caller with a real signal for it should post-process the
  file or extend this addon with another source.
"""

import json
import time

from mitmproxy import ctx, http, tls


class FlowAddon:
    def load(self, loader):
        loader.add_option(
            name="flow_log",
            typespec=str,
            default="",
            help="Path to append one JSON line per observed connection to.",
        )

    def _append(self, event: dict) -> None:
        path = ctx.options.flow_log
        if not path:
            return
        event.setdefault("ts", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")
            f.flush()

    def request(self, flow: http.HTTPFlow) -> None:
        # Reaching here at all means mitmproxy completed a TLS handshake with
        # the client and parsed an HTTP request through it - CONTRACTS §7's
        # s1_decrypt, host-scoped.
        self._append({
            "host": flow.request.pretty_host,
            "decrypted": True,
            "method": flow.request.method,
            "path": flow.request.path,
            "req_bytes": len(flow.request.raw_content or b""),
        })

    def response(self, flow: http.HTTPFlow) -> None:
        if flow.response is None:
            return
        self._append({
            "host": flow.request.pretty_host,
            "decrypted": True,
            "status": flow.response.status_code,
            "resp_bytes": len(flow.response.raw_content or b""),
            "tls": flow.client_conn.tls_version or "",
        })

    def tls_failed_client(self, data: tls.TlsData) -> None:
        # The client (app) rejected our certificate - CONTRACTS §7's
        # "pin_error", independent of whether s1 ever happened for this host.
        host = getattr(data.context.client, "sni", None) or ""
        self._append({"host": host, "decrypted": False, "pin_error": True})


addons = [FlowAddon()]
