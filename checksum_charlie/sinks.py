"""Optional off-box alert destinations. Each sink takes the event dict and may raise; the reporter contains failures."""
from __future__ import annotations

import json
import logging
import logging.handlers
from typing import Callable, Dict
from urllib.parse import urlparse
from urllib.request import Request, urlopen

Sink = Callable[[Dict], None]


def webhook_sink(url: str, timeout: float = 5.0) -> Sink:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("webhook URL must be http:// or https://")

    def send(entry: Dict) -> None:
        body = json.dumps(entry, sort_keys=True).encode("utf-8")
        req = Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
        with urlopen(req, timeout=timeout) as resp:  # noqa: S310 (scheme validated above)
            resp.read()

    return send


def syslog_sink(address: str) -> Sink:
    """address is host[:port] (UDP, default 514) or an absolute path to a unix socket such as /dev/log."""
    if address.startswith("/"):
        target = address
    else:
        host, _, port = address.partition(":")
        if not host:
            raise ValueError("syslog address must be host[:port] or a socket path")
        target = (host, int(port) if port else 514)
    logger = logging.getLogger(f"checksum_charlie.syslog.{address}")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    for h in list(logger.handlers):
        logger.removeHandler(h)
    logger.addHandler(logging.handlers.SysLogHandler(address=target))
    level_for = {"high": logging.ERROR, "medium": logging.WARNING}

    def send(entry: Dict) -> None:
        logger.log(
            level_for.get(entry.get("severity", "info"), logging.INFO),
            "checksum-charlie: " + json.dumps(entry, sort_keys=True),
        )

    return send
