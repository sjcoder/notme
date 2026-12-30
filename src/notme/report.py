"""A private HTML report of one run. Self-contained: no scripts and nothing remote."""

from __future__ import annotations

from base64 import b64encode
from datetime import datetime
from html import escape
from importlib.resources import files

from .message import Message
from .store import Verdict

TITLES = {
    "act": "Would label and archive",
    "review": "Unsure: left in the inbox for you to decide",
    "noted": "Noted by a trial rule: left alone",
    "error": "Errors: left alone",
    "protected": "Protected: never sent to Jev",
    "keep": "Looks like yours: left alone",
}
MAX_PER_SENDER = 25
STYLE = """
:root { color-scheme: light dark; font: 14px/1.45 system-ui, sans-serif; }
body { max-width: 1200px; margin: 2rem auto; padding: 0 1rem; }
table { border-collapse: collapse; width: 100%; table-layout: fixed; }
td, th { text-align: left; vertical-align: top; padding: .4rem .5rem;
  border-top: 1px solid #8884; overflow-wrap: anywhere; }
.n { width: 3rem; } .d { width: 6.5rem; } .w { width: 22%; }
small { opacity: .7; } summary { font-size: 1.15rem; font-weight: 600; margin: 1.5rem 0 .5rem; }
.s { margin-left: .5rem; } .s summary { font-size: 1rem; font-weight: 400; margin: .3rem 0; }
.s summary b { display: inline-block; min-width: 3rem; } .s summary span + span { opacity: .75; }
"""


def render(
    mailbox: str,
    run_id: int,
    verdicts: list[Verdict],
    messages: dict[str, Message],
    corrections: dict[str, bool],
) -> str:
    icon = b64encode((files("notme") / "favicon.svg").read_bytes()).decode()
    sections = []
    for outcome, title in TITLES.items():
        chosen = [v for v in verdicts if v.outcome == outcome]
        if not chosen:
            continue
        sections.append(
            f"<details{' open' if outcome in ('act', 'review', 'error') else ''}>"
            f"<summary>{title} ({len(chosen)})</summary>"
            + _by_sender(chosen, messages, corrections)
            + "</details>"
        )
    return (
        "<!doctype html><html lang=en><meta charset=utf-8>"
        "<meta http-equiv=Content-Security-Policy"
        " content=\"default-src 'none'; img-src data:; style-src 'unsafe-inline'\">"
        f'<link rel=icon type=image/svg+xml href="data:image/svg+xml;base64,{icon}">'
        f"<title>notme run {run_id}</title><style>{STYLE}</style>"
        f"<h1>notme run {run_id}</h1><p>{escape(mailbox)}, {len(verdicts)} messages</p>"
        + "".join(sections)
    )


def _by_sender(
    verdicts: list[Verdict], messages: dict[str, Message], corrections: dict[str, bool]
) -> str:
    """One line per sender, busiest first, opening to its messages."""
    groups: dict[str, list[Verdict]] = {}
    for verdict in verdicts:
        msg = messages.get(verdict.message_id)
        groups.setdefault(msg.from_addr if msg else "", []).append(verdict)
    parts = []
    for sender, group in sorted(groups.items(), key=lambda item: -len(item[1])):
        msg = messages.get(group[0].message_id)
        name = f"{escape(msg.from_name)} <small>{escape(sender)}</small>" if msg else "(not read)"
        example = escape(msg.subject) if msg else escape(group[0].reason)
        rows = "".join(
            _row(v, messages.get(v.message_id), corrections) for v in group[:MAX_PER_SENDER]
        )
        more = len(group) - MAX_PER_SENDER
        parts.append(
            f"<details class=s><summary><b>{len(group)}</b> <span>{name}</span>"
            f" <span>{example}</span></summary><table>{rows}</table>"
            + (f"<p>and {more} more like these</p>" if more > 0 else "")
            + "</details>"
        )
    return "".join(parts)


def _row(verdict: Verdict, msg: Message | None, corrections: dict[str, bool]) -> str:
    if msg is None:
        return (
            f"<tr><td class=n>{verdict.n}<td class=d><td><td class=w>{escape(verdict.reason)}</tr>"
        )
    note = {True: "<br><b>You: mine</b>", False: "<br><b>You: not mine</b>"}.get(
        corrections.get(msg.id), ""
    )
    why = f"{verdict.rule}: {verdict.reason}" if verdict.outcome == "noted" else verdict.reason
    date = datetime.fromtimestamp(msg.date_ms / 1000).strftime("%b %d, %Y")
    return (
        f"<tr><td class=n>{verdict.n}<td class=d>{date}"
        f"<td>{escape(msg.subject)}<br><small>{escape(msg.snippet)}</small>"
        f"<td class=w>{escape(why)}{note}</tr>"
    )
