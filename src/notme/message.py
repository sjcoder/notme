"""Turns a Gmail API message into the facts the pipeline needs. Everything here is local."""

from __future__ import annotations

import base64
import binascii
import html
import re
import time
import unicodedata
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from email.header import decode_header, make_header
from email.utils import getaddresses
from html.parser import HTMLParser
from typing import Any

EXCERPT_CHARS = 1500


@dataclass(frozen=True)
class Message:
    id: str
    thread_id: str
    from_addr: str
    from_name: str
    to: str
    subject: str
    date_ms: int
    snippet: str
    verified: bool  # the From address passed DMARC or aligned DKIM at Gmail
    has_code: bool
    labels: tuple[str, ...]

    def age_days(self) -> float:
        return (time.time() * 1000 - self.date_ms) / 86_400_000


def same_mailbox(one: str, other: str) -> bool:
    """Gmail ignores dots and anything after a plus sign in the local part."""

    def canonical(address: str) -> str:
        local, _, domain = address.strip().lower().partition("@")
        if domain in ("gmail.com", "googlemail.com"):
            return local.partition("+")[0].replace(".", "") + "@gmail.com"
        return f"{local}@{domain}"

    return canonical(one) == canonical(other)


def is_bounce(message: Message) -> bool:
    """A delivery failure lands in the owner's own conversation, but nobody wrote it."""
    return message.from_addr.partition("@")[0] in ("mailer-daemon", "postmaster")


def recipients(message: Message) -> list[str]:
    return [address.lower() for _, address in getaddresses([message.to]) if "@" in address]


def clean(text: str) -> str:
    """One line, with no control, bidi or zero-width characters that could fool a terminal."""
    kept = (" " if c.isspace() else c for c in text)
    visible = "".join(c for c in kept if unicodedata.category(c) not in ("Cc", "Cf", "Co", "Cs"))
    return " ".join(visible.replace("\u034f", "").split())


def _headers(raw: Mapping[str, Any], name: str) -> list[str]:
    headers = raw.get("payload", {}).get("headers", [])
    return [h["value"] for h in headers if h["name"].lower() == name.lower()]


def _decoded(value: str) -> str:
    try:
        return clean(str(make_header(decode_header(value))))
    except (LookupError, UnicodeError, ValueError):
        return clean(value)


def _aligned(domain: str, other: str) -> bool:
    return domain == other or domain.endswith("." + other) or other.endswith("." + domain)


def _gmail_results(raw_results: list[str]) -> list[str]:
    """What Gmail itself concluded, as lower-case parts such as "dkim=pass header.d=...".

    Only the topmost header counts: Gmail adds its own above anything the sender wrote.
    """
    if not raw_results:
        return []
    # Quoted strings and comments can hold sender-chosen text that looks like a result.
    text = re.sub(r'"(?:[^"\\]|\\.)*"', "", raw_results[0])
    while (stripped := re.sub(r"\([^()]*\)", "", text)) != text:
        text = stripped
    server, *parts = (part.strip().lower() for part in text.split(";"))
    return parts if server == "mx.google.com" else []


def _dkim_domains(parts: list[str]) -> set[str]:
    found = (
        re.search(r"\bheader\.[di]=(?:[^\s@]*@)?([\w.-]+)", part)
        for part in parts
        if re.match(r"dkim=pass\b", part)
    )
    return {match[1] for match in found if match}


def sender_verified(from_addr: str, from_headers: int, results: list[str]) -> bool:
    """Whether Gmail vouched for the From domain, by DMARC or aligned DKIM."""
    domain = from_addr.rpartition("@")[2].lower()
    if not domain or from_headers != 1:
        return False
    parts = _gmail_results(results)
    if any(_aligned(domain, signer) for signer in _dkim_domains(parts)):
        return True
    for part in parts:
        found = re.search(r"\bheader\.from=([\w.-]+)", part)
        if re.match(r"dmarc=pass\b", part) and found and _aligned(domain, found[1]):
            return True
    return False


def one_click_unsubscribe(raw: Mapping[str, Any]) -> str | None:
    """The RFC 8058 one-click URL, if a signature Gmail accepted covers it."""
    post = _headers(raw, "List-Unsubscribe-Post")
    links = _headers(raw, "List-Unsubscribe")
    if len(links) != 1 or [p.strip().lower() for p in post] != ["list-unsubscribe=one-click"]:
        return None
    passed = _dkim_domains(_gmail_results(_headers(raw, "Authentication-Results")))
    for signature in _headers(raw, "DKIM-Signature"):
        pairs = (tag.partition("=") for tag in re.sub(r"\s+", "", signature).lower().split(";"))
        tags = {name: value for name, _, value in pairs}
        covered = set(tags.get("h", "").split(":"))
        if tags.get("d") in passed and {"list-unsubscribe", "list-unsubscribe-post"} <= covered:
            found = re.search(r"<\s*(https://[^<>\s]+)\s*>", links[0], re.IGNORECASE)
            return found[1] if found else None
    return None


_KIND = (
    r"(?:verification|security|log-?\s?in|sign-?\s?in|access|confirmation|authentication"
    r"|one[- ]time|single[- ]use|two[- ]factor|2fa)"
)
_CODE_WORDS = re.compile(
    rf"\b{_KIND}\W+(?:\w+\W+){{0,2}}(?:code|pin|password|passcode)\b"
    r"|\bpasscode\b|\botp\b|\b2fa\b|\bmagic link\b"
    r"|\bc[óo]digo\W+(?:\w+\W+){0,3}(?:verifica|seguran?[çi]|seguridad|acceso|acesso|inicio|confirma)"
    r"|\bcode de (?:v[ée]rification|s[ée]curit[ée]|connexion)"
    r"|\b(?:best[äa]tigungs|sicherheits|verifizierungs)code\b"
    r"|\bcodice di (?:verifica|sicurezza|accesso)",
    re.IGNORECASE,
)
_CODE_SUBJECT = re.compile(
    r"\b(?:reset|recover|restablec\w*|recuper\w*|redefin\w*)\b.{0,25}(?:password|contrase[ñn]a|senha)"
    r"|\bpassword reset\b"
    r"|\b\d{4,10}\b.{0,40}\b(?:log ?in(?:to)?|sign ?in|code|c[óo]digo)\b"
    r"|\b(?:code|c[óo]digo)\b.{0,40}\b\d{4,10}\b",
    re.IGNORECASE,
)


def looks_like_code(subject: str, text: str) -> bool:
    """Login codes and password resets. Deliberately broad: a hit only means "leave alone"."""
    if _CODE_WORDS.search(subject) or _CODE_SUBJECT.search(subject):
        return True
    lead = text[:500]
    return any(
        re.search(r"\b\d{3}[- ]?\d{3}\b|\b\d{4,8}\b", lead[match.end() : match.end() + 100])
        for match in _CODE_WORDS.finditer(lead)
    )


class _Text(HTMLParser):
    HIDDEN = ("style", "script", "title", "head")

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.hidden = 0

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        if tag in self.HIDDEN:
            self.hidden += 1
        elif tag == "body":
            self.hidden = 0  # recover from an unclosed <head>
        self.parts.append(" " if tag not in ("a", "b", "i", "em", "span", "strong", "font") else "")

    def handle_endtag(self, tag: str) -> None:
        if tag in self.HIDDEN and self.hidden:
            self.hidden -= 1

    def handle_data(self, data: str) -> None:
        if not self.hidden:
            self.parts.append(data)


def _html_text(source: str) -> str:
    parser = _Text()
    parser.feed(source)
    parser.close()
    return "".join(parser.parts)


def _parts(payload: Mapping[str, Any]) -> Iterator[Mapping[str, Any]]:
    yield payload
    for part in payload.get("parts", []):
        yield from _parts(part)


def _part_text(part: Mapping[str, Any]) -> str:
    data = part.get("body", {}).get("data", "")
    try:
        content = base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
    except (binascii.Error, ValueError):
        return ""
    types = " ".join(
        h["value"] for h in part.get("headers", []) if h["name"].lower() == "content-type"
    )
    charset = re.search(r'charset="?([\w.:-]+)', types, re.IGNORECASE)
    for encoding in ("utf-8", charset[1] if charset else "latin-1"):
        try:
            return content.decode(encoding)
        except (LookupError, UnicodeDecodeError):
            continue
    return content.decode("latin-1")


def body_text(raw: Mapping[str, Any]) -> str:
    """The start of the readable text. Links are dropped because they can carry login tokens."""
    plain, rich = [], []
    for part in _parts(raw.get("payload", {})):
        if part.get("filename"):
            continue
        if part.get("mimeType") == "text/plain":
            plain.append(_part_text(part))
        elif part.get("mimeType") == "text/html":
            rich.append(_part_text(part))
    text = _tidy(" ".join(plain))
    if len(text) < 80 and rich:
        text = max(text, _tidy(_html_text(" ".join(rich))), key=len)
    return text[:EXCERPT_CHARS]


def _tidy(text: str) -> str:
    # Some senders leave HTML entities, often invisible padding, in their plain text.
    text = re.sub(r"(?:https?://|www\.)[^\s<>\"')\]]+", "[link]", html.unescape(text))
    return re.sub(r"\[link\](?:[\s<>|()]*\[link\])+", "[link]", clean(text))


def parse(raw: Mapping[str, Any]) -> tuple[Message, str]:
    """Return the message facts and the text excerpt, which callers must not store."""
    from_headers = _headers(raw, "From")
    name, address = "", ""
    if from_headers:
        pairs = getaddresses([from_headers[0]])
        if len(pairs) == 1:
            name, address = pairs[0]
    subject = _decoded(" ".join(_headers(raw, "Subject")[:1]))
    text = body_text(raw)
    message = Message(
        id=raw["id"],
        thread_id=raw["threadId"],
        from_addr=clean(address).lower(),
        from_name=_decoded(name),
        to=_decoded(", ".join(_headers(raw, "To")))[:500],
        subject=subject,
        date_ms=int(raw.get("internalDate", 0)),
        snippet=text[:200],
        verified=sender_verified(
            address, len(from_headers), _headers(raw, "Authentication-Results")
        ),
        has_code=looks_like_code(subject, text),
        labels=tuple(raw.get("labelIds", [])),
    )
    return message, text


def _age_in_words(days: float) -> str:
    """Broad on purpose: the classifier is poor with dates, and its answers are kept."""
    for limit, words in ((90, "recently"), (365, "some months ago"), (3 * 365, "1 to 3 years ago")):
        if days < limit:
            return words
    return "3 to 6 years ago" if days < 6 * 365 else "many years ago"


def for_classifier(message: Message, text: str) -> dict[str, str]:
    return {
        "from": f"{message.from_name} <{message.from_addr}>",
        "to": message.to,
        "subject": message.subject,
        "received": _age_in_words(message.age_days()),
        "body": text,
    }
