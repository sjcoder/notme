"""Local history: message facts, answers, verdicts, corrections and mailbox changes.

Message bodies are never stored, only a short snippet for the owner's own report.
"""

from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Iterable
from dataclasses import asdict, dataclass, fields
from pathlib import Path

from . import NotmeError
from .message import Message

SCHEMA = """
CREATE TABLE IF NOT EXISTS message (
  mailbox TEXT, id TEXT, facts TEXT NOT NULL, PRIMARY KEY (mailbox, id));
CREATE TABLE IF NOT EXISTS answer (
  mailbox TEXT, message_id TEXT, fingerprint TEXT, answers TEXT NOT NULL,
  PRIMARY KEY (mailbox, message_id, fingerprint));
CREATE TABLE IF NOT EXISTS written_to (
  mailbox TEXT, address TEXT, PRIMARY KEY (mailbox, address));
CREATE TABLE IF NOT EXISTS sent_read (
  mailbox TEXT, id TEXT, PRIMARY KEY (mailbox, id));
CREATE TABLE IF NOT EXISTS correction (
  mailbox TEXT, message_id TEXT, mine INTEGER NOT NULL, PRIMARY KEY (mailbox, message_id));
CREATE TABLE IF NOT EXISTS unsubscribed (
  mailbox TEXT, sender TEXT, at REAL NOT NULL, PRIMARY KEY (mailbox, sender));
CREATE TABLE IF NOT EXISTS run (
  id INTEGER PRIMARY KEY AUTOINCREMENT, mailbox TEXT NOT NULL, started REAL NOT NULL,
  applied REAL, undone REAL);
CREATE TABLE IF NOT EXISTS verdict (
  run_id INTEGER, n INTEGER, message_id TEXT NOT NULL, outcome TEXT NOT NULL,
  rule TEXT NOT NULL, action TEXT NOT NULL, label TEXT NOT NULL, score REAL,
  reason TEXT NOT NULL, answers TEXT NOT NULL, PRIMARY KEY (run_id, n));
CREATE TABLE IF NOT EXISTS change (
  run_id INTEGER, mailbox TEXT NOT NULL, message_id TEXT, added TEXT NOT NULL,
  removed TEXT NOT NULL, state TEXT NOT NULL, at REAL NOT NULL,
  PRIMARY KEY (run_id, message_id));
"""


@dataclass
class Verdict:
    message_id: str
    outcome: str  # act, review, noted, error, protected or keep
    reason: str
    rule: str = ""
    action: str = ""
    label: str = ""
    score: float | None = None
    answers: dict[str, float] | None = None
    n: int = 0


class Store:
    def __init__(self, path: Path | str) -> None:
        if path != ":memory:":
            Path(path).touch(mode=0o600)
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode = WAL")
        self.db.execute("PRAGMA synchronous = NORMAL")
        self.db.executescript(SCHEMA)

    def _write(self, sql: str, *values: object) -> sqlite3.Cursor:
        with self.db:
            return self.db.execute(sql, values)

    def messages(self, mailbox: str) -> dict[str, Message]:
        rows = self.db.execute("SELECT facts FROM message WHERE mailbox = ?", (mailbox,))
        found = (json.loads(row["facts"]) for row in rows)
        return {f["id"]: Message(**{**f, "labels": tuple(f["labels"])}) for f in found}

    def save_message(self, mailbox: str, message: Message) -> None:
        facts = json.dumps(asdict(message))
        self._write("INSERT OR REPLACE INTO message VALUES (?, ?, ?)", mailbox, message.id, facts)

    def answers(self, mailbox: str, fingerprint: str) -> dict[str, dict[str, float]]:
        rows = self.db.execute(
            "SELECT message_id, answers FROM answer WHERE mailbox = ? AND fingerprint = ?",
            (mailbox, fingerprint),
        )
        return {row["message_id"]: json.loads(row["answers"]) for row in rows}

    def save_answers(
        self, mailbox: str, message_id: str, fingerprint: str, answers: dict[str, float]
    ) -> None:
        self._write(
            "INSERT OR REPLACE INTO answer VALUES (?, ?, ?, ?)",
            mailbox, message_id, fingerprint, json.dumps(answers),
        )  # fmt: skip

    def written_to(self, mailbox: str) -> set[str]:
        rows = self.db.execute("SELECT address FROM written_to WHERE mailbox = ?", (mailbox,))
        return {row["address"] for row in rows}

    def sent_read(self, mailbox: str) -> set[str]:
        rows = self.db.execute("SELECT id FROM sent_read WHERE mailbox = ?", (mailbox,))
        return {row["id"] for row in rows}

    def save_sent(self, mailbox: str, message_id: str, recipients: set[str]) -> None:
        with self.db:
            self.db.executemany(
                "INSERT OR IGNORE INTO written_to VALUES (?, ?)",
                [(mailbox, address) for address in recipients],
            )
            self.db.execute("INSERT OR IGNORE INTO sent_read VALUES (?, ?)", (mailbox, message_id))

    def corrections(self, mailbox: str) -> dict[str, bool]:
        rows = self.db.execute("SELECT * FROM correction WHERE mailbox = ?", (mailbox,))
        return {row["message_id"]: bool(row["mine"]) for row in rows}

    def correct(self, mailbox: str, message_id: str, mine: bool) -> None:
        self._write("INSERT OR REPLACE INTO correction VALUES (?, ?, ?)", mailbox, message_id, mine)

    def forget_not_mine(self, mailbox: str, message_ids: Iterable[str]) -> None:
        with self.db:
            self.db.executemany(
                "DELETE FROM correction WHERE mailbox = ? AND message_id = ? AND mine = 0",
                [(mailbox, message_id) for message_id in message_ids],
            )

    def undone(self, mailbox: str) -> set[str]:
        rows = self.db.execute(
            "SELECT message_id FROM change WHERE mailbox = ? AND state = 'undone'", (mailbox,)
        )
        return {row["message_id"] for row in rows}

    def unsubscribed(self, mailbox: str) -> set[str]:
        rows = self.db.execute("SELECT sender FROM unsubscribed WHERE mailbox = ?", (mailbox,))
        return {row["sender"] for row in rows}

    def save_unsubscribed(self, mailbox: str, sender: str) -> None:
        self._write(
            "INSERT OR REPLACE INTO unsubscribed VALUES (?, ?, ?)", mailbox, sender, time.time()
        )

    def save_run(self, mailbox: str, verdicts: list[Verdict]) -> int:
        with self.db:
            run_id = self.db.execute(
                "INSERT INTO run (mailbox, started) VALUES (?, ?)", (mailbox, time.time())
            ).lastrowid
            for n, verdict in enumerate(verdicts, 1):
                verdict.n = n
                values = asdict(verdict) | {
                    "run_id": run_id, "answers": json.dumps(verdict.answers or {})
                }  # fmt: skip
                self.db.execute(
                    "INSERT INTO verdict (run_id, n, message_id, outcome, rule, action, label,"
                    " score, reason, answers) VALUES (:run_id, :n, :message_id, :outcome, :rule,"
                    " :action, :label, :score, :reason, :answers)",
                    values,
                )
        assert run_id is not None  # noqa: S101
        return run_id

    def run(self, run_id: int | None = None) -> sqlite3.Row:
        """One run, or the latest."""
        row = self.db.execute(
            "SELECT * FROM run WHERE id = ? OR ? IS NULL ORDER BY id DESC LIMIT 1", (run_id, run_id)
        ).fetchone()
        if row is None:
            raise NotmeError("no such run")
        return row

    def archived(self, mailbox: str, only_run: int | None = None) -> dict[str, str]:
        """Every message a run took out of the inbox and did not put back, with its rule."""
        rows = self.db.execute(
            "SELECT c.message_id, v.rule FROM change c JOIN verdict v"
            " ON v.run_id = c.run_id AND v.message_id = c.message_id"
            " WHERE c.mailbox = ? AND c.state = 'done' AND c.removed LIKE '%INBOX%'"
            " AND (? IS NULL OR c.run_id = ?) ORDER BY c.run_id",
            (mailbox, only_run, only_run),
        )
        return {row["message_id"]: row["rule"] for row in rows}

    def runs(self) -> list[sqlite3.Row]:
        return self.db.execute(
            "SELECT run.*, (SELECT count(*) FROM verdict WHERE run_id = run.id) AS messages,"
            " (SELECT count(*) FROM change WHERE run_id = run.id AND state = 'done') AS changed"
            " FROM run ORDER BY id DESC"
        ).fetchall()

    def verdicts(self, run_id: int) -> list[Verdict]:
        names = [f.name for f in fields(Verdict)]
        rows = self.db.execute("SELECT * FROM verdict WHERE run_id = ? ORDER BY n", (run_id,))
        return [
            Verdict(**{name: row[name] for name in names} | {"answers": json.loads(row["answers"])})
            for row in rows
        ]

    def changes(self, run_id: int) -> list[sqlite3.Row]:
        return self.db.execute("SELECT * FROM change WHERE run_id = ?", (run_id,)).fetchall()

    def save_changes(
        self,
        run_id: int,
        mailbox: str,
        message_ids: Iterable[str],
        added: list[str],
        removed: list[str],
    ) -> None:
        plan = json.dumps(added), json.dumps(removed), "pending", time.time()
        with self.db:
            self.db.executemany(
                "INSERT OR REPLACE INTO change VALUES (?, ?, ?, ?, ?, ?, ?)",
                [(run_id, mailbox, message_id, *plan) for message_id in message_ids],
            )

    def set_changes(self, run_id: int, message_ids: Iterable[str], state: str) -> None:
        with self.db:
            self.db.executemany(
                "UPDATE change SET state = ?, at = ? WHERE run_id = ? AND message_id = ?",
                [(state, time.time(), run_id, message_id) for message_id in message_ids],
            )

    def mark_applied(self, run_id: int) -> None:
        self._write("UPDATE run SET applied = ? WHERE id = ?", time.time(), run_id)

    def mark_undone(self, run_id: int) -> None:
        self._write("UPDATE run SET undone = ? WHERE id = ?", time.time(), run_id)
