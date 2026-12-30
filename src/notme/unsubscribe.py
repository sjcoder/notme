"""One-click unsubscribe (RFC 8058), only ever at the owner's explicit request.

It sends the single fixed request the standard defines to an address the sender signed. It
never opens the links in a message, which could do anything.

Unsubscribing tells a spammer that somebody is reading, so a sender must also look honest. A
valid signature only proves who sent a message, not that they mean well.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable, Iterable
from urllib.parse import urlsplit

import httpx

from .config import Mailbox, Question
from .gmail import Gmail
from .http import ApiError
from .jev import Jev
from .message import Message, for_classifier, one_click_unsubscribe, parse
from .pipeline import parallel
from .store import Store

SAMPLES = 3  # how many of a sender's newest messages must all look honest
SURE = 0.80
QUESTIONS = {
    "genuine": Question(
        "Is `email` genuine mail from a real, identifiable organization?",
        yes="A real business, charity, publication or public body writes about its own services.",
        no="The sender is unclear, or pretends to be somebody else, or hides what it is.",
    ),
    "scam": Question(
        "Is `email` spam from a dishonest sender, a phishing attempt or a scam?",
        yes="It uses deception, false urgency, a false pretext, disguised words or an offer that"
        " is not real to get money, a click, a login or personal details.",
        no="It is ordinary mail from an honest sender, including advertising and newsletters.",
    ),
}


def looks_honest(answers: dict[str, float]) -> bool:
    return answers["genuine"] >= SURE and answers["scam"] <= 1 - SURE


def is_public(url: str) -> bool:
    """Whether the URL leads to the internet, not to this machine or its network."""
    try:
        parts = urlsplit(url)
        if parts.scheme.lower() != "https" or parts.username or parts.port not in (None, 443):
            return False
        found = socket.getaddrinfo(parts.hostname, 443, type=socket.SOCK_STREAM)
        return bool(found) and all(ipaddress.ip_address(f[4][0]).is_global for f in found)
    except (OSError, ValueError):
        return False


def run(
    gmail: Gmail,
    jev: Jev,
    store: Store,
    mailbox: Mailbox,
    senders: Iterable[str],
    send: bool,
    transport: httpx.BaseTransport | None = None,
    public: Callable[[str], bool] = is_public,
) -> dict[str, str]:
    """Return what happened for each sender. Nothing is sent unless `send` is true."""
    wanted = dict.fromkeys(s.lower() for s in senders)
    newest: dict[str, list[Message]] = {}
    for msg in sorted(store.messages(mailbox.address).values(), key=lambda m: -m.date_ms):
        found = newest.setdefault(msg.from_addr, [])
        # Login codes are never shown to the classifier.
        if msg.from_addr in wanted and not msg.has_code and len(found) < SAMPLES:
            found.append(msg)
    already = store.unsubscribed(mailbox.address)
    written_to = store.written_to(mailbox.address)

    with httpx.Client(timeout=20, follow_redirects=False, transport=transport) as web:

        def one(sender: str) -> str:
            if sender in already:
                return "already unsubscribed"
            if sender in written_to or mailbox.protects(sender):
                return "refused: you know this sender"
            samples = [gmail.get(msg.id) for msg in newest.get(sender, [])]
            if not samples:
                return "refused: no mail from this sender to check"
            url = one_click_unsubscribe(samples[0])
            if url is None or not public(url):
                return "refused: no safe one-click unsubscribe"
            for raw in samples:
                msg, text = parse(raw)
                email = for_classifier(msg, text)
                answers, _ = jev.ask(mailbox.profile, email, QUESTIONS)
                if not msg.verified or "SPAM" in msg.labels or not looks_honest(answers):
                    return "refused: does not look honest"
            if not send:
                return "can unsubscribe"
            try:
                status = web.post(url, data={"List-Unsubscribe": "One-Click"}).status_code
            except httpx.HTTPError as exc:
                return f"failed: {type(exc).__name__}"
            return "unsubscribed" if 200 <= status < 300 else f"failed: HTTP {status}"

        results = {}
        for sender, result in parallel(one, wanted):
            results[sender] = f"failed: {result}" if isinstance(result, ApiError) else result
            if result == "unsubscribed":
                store.save_unsubscribed(mailbox.address, sender)
    return results
