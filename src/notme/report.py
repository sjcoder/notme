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
STYLE = """
:root { color-scheme: light dark; font: 14px/1.45 system-ui, sans-serif; }
body { max-width: 1200px; margin: 2rem auto; padding: 0 1rem; }
table { border-collapse: collapse; width: 100%; table-layout: fixed; }
td, th { text-align: left; vertical-align: top; padding: .4rem .5rem;
  border-top: 1px solid #8884; overflow-wrap: anywhere; }
.n { width: 3rem; } .d { width: 4.5rem; } .f { width: 24%; } .w { width: 22%; }
small { opacity: .7; } summary { font-size: 1.15rem; font-weight: 600; margin: 1.5rem 0 .5rem; }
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
        rows = "".join(_row(v, messages.get(v.message_id), corrections) for v in chosen)
        sections.append(
            f"<details{' open' if outcome in ('act', 'review', 'error') else ''}>"
            f"<summary>{title} ({len(chosen)})</summary><table><tr><th class=n>#<th class=d>Date"
            f"<th class=f>From<th>Subject<th class=w>Why</tr>{rows}</table></details>"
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


def _row(verdict: Verdict, msg: Message | None, corrections: dict[str, bool]) -> str:
    if msg is None:
        return f"<tr><td>{verdict.n}<td><td><td><td>{escape(verdict.reason)}</tr>"
    note = {True: "<br><b>You: mine</b>", False: "<br><b>You: not mine</b>"}.get(
        corrections.get(msg.id), ""
    )
    why = f"{verdict.rule}: {verdict.reason}" if verdict.outcome == "noted" else verdict.reason
    date = datetime.fromtimestamp(msg.date_ms / 1000).strftime("%b %d")
    return (
        f"<tr><td>{verdict.n}<td>{date}"
        f"<td>{escape(msg.from_name)}<br><small>{escape(msg.from_addr)}</small>"
        f"<td>{escape(msg.subject)}<br><small>{escape(msg.snippet)}</small>"
        f"<td>{escape(why)}{note}</tr>"
    )
