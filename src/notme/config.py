"""Configuration, secrets and private file locations.

Unknown keys are errors: a typo in `protect` must not silently unprotect somebody.
"""

from __future__ import annotations

import os
import subprocess
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import NotmeError

# report: a trial rule that never changes mail. trash: only for senders the owner lists.
ACTIONS = ("archive", "label", "report", "trash")
DEFAULT_MODEL = "jev-1.16.0"


def _xdg(variable: str, fallback: str) -> Path:
    base = os.environ.get(variable)
    return (Path(base) if base else Path.home() / fallback) / "notme"


def config_path() -> Path:
    override = os.environ.get("NOTME_CONFIG")
    return Path(override) if override else _xdg("XDG_CONFIG_HOME", ".config") / "config.toml"


def state_dir() -> Path:
    path = _xdg("XDG_STATE_HOME", ".local/state")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.chmod(0o700)
    return path


def write_private(path: Path, text: str) -> None:
    """Write a file only its owner can read, replacing any old one atomically."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_name(path.name + ".tmp")
    temporary.unlink(missing_ok=True)
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)
    temporary.replace(path)


@dataclass(frozen=True)
class Secret:
    """Where a secret comes from: an environment variable, a file, or a command's output."""

    kind: str
    source: Any
    name: str

    @classmethod
    def parse(cls, raw: Any, name: str) -> Secret:
        if not isinstance(raw, Mapping) or len(raw) != 1 or next(iter(raw)) not in _SECRET_KINDS:
            raise NotmeError(
                f'{name} must be one of {{env="..."}}, {{file="..."}}, {{command=[...]}}'
            )
        kind, source = next(iter(raw.items()))
        if kind == "command":
            valid = isinstance(source, list) and source and all(isinstance(s, str) for s in source)
        else:
            valid = isinstance(source, str) and bool(source)
        if not valid:
            raise NotmeError(f"{name}.{kind} has the wrong type")
        return cls(kind, source, name)

    def read(self) -> str:
        if self.kind == "env":
            value = os.environ.get(self.source, "")
        elif self.kind == "file":
            try:
                value = Path(self.source).expanduser().read_text(encoding="utf-8")
            except OSError as exc:
                raise NotmeError(f"{self.name}: cannot read the file: {exc.strerror}") from exc
        else:
            try:
                # The command comes from the owner's own config and runs without a shell.
                done = subprocess.run(  # noqa: S603
                    self.source, capture_output=True, text=True, timeout=120, check=False
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise NotmeError(f"{self.name}: {self.source[0]} did not run") from exc
            if done.returncode:
                raise NotmeError(
                    f"{self.name}: {self.source[0]} failed: {done.stderr.strip()[:200]}"
                )
            value = done.stdout
        if not value.strip():
            raise NotmeError(f"{self.name}: the {self.kind} source is empty")
        return value.strip()


_SECRET_KINDS = ("env", "file", "command")


@dataclass(frozen=True)
class Question:
    """A yes/no question, optionally spelling out what counts as yes and as no."""

    ask: str
    yes: str = ""
    no: str = ""
    # Only enough to act on when the message was sent straight to the owner. In a group
    # conversation, for example, greeting somebody else is normal.
    direct_only: bool = False

    @classmethod
    def parse(cls, raw: Any, where: str) -> Question:
        if isinstance(raw, str):
            raw = {"ask": raw}
        raw = _check_keys(raw, {"ask", "yes", "no", "direct_only"}, where)
        if ("yes" in raw) != ("no" in raw):
            raise NotmeError(f"{where} needs both yes and no, or neither")
        if "ask" not in raw:
            raise NotmeError(f"{where} needs an ask")
        direct_only = raw.get("direct_only", False)
        if not isinstance(direct_only, bool):
            raise NotmeError(f"{where}: direct_only must be true or false")
        texts = {key: _text(raw, key, where) for key in raw if key != "direct_only"}
        return cls(**texts, direct_only=direct_only)


@dataclass(frozen=True)
class Rule:
    """Plain-English yes/no questions and how to combine their probabilities.

    score = min(highest `any`, lowest `all`, 1 - highest `unless`)
    """

    name: str
    any: Mapping[str, Question] = field(default_factory=dict)
    all: Mapping[str, Question] = field(default_factory=dict)
    unless: Mapping[str, Question] = field(default_factory=dict)
    senders: frozenset[str] = frozenset()  # always match, without asking the classifier
    older_than_days: int = 0  # leave newer mail alone
    whole_thread: bool = False  # a match also settles the rest of its conversation
    act_above: float = 0.90
    review_above: float = 0.60
    action: str = "archive"
    label: str = ""

    def lists(self, address: str) -> bool:
        return _listed(address, self.senders)

    def questions(self) -> dict[str, Question]:
        return {**self.any, **self.all, **self.unless}

    def score_for_acting(self, answers: Mapping[str, float], direct: bool) -> float:
        questions = self.questions()
        return self.score(
            {k: 0.0 if questions[k].direct_only and not direct else v for k, v in answers.items()}
        )

    def score(self, answers: Mapping[str, float]) -> float:
        parts = []
        if self.any:
            parts.append(max(answers[key] for key in self.any))
        if self.all:
            parts.append(min(answers[key] for key in self.all))
        if self.unless:
            parts.append(1 - max(answers[key] for key in self.unless))
        return min(parts)


def _listed(address: str, entries: frozenset[str]) -> bool:
    address = address.lower()
    return address in entries or "@" + address.rpartition("@")[2] in entries


@dataclass(frozen=True)
class Mailbox:
    address: str
    profile: str
    protect: frozenset[str]
    rules: tuple[Rule, ...]
    query: str = "in:inbox"
    old_codes_days: int = 0  # archive login codes this old; 0 keeps them all

    def protects(self, address: str) -> bool:
        return _listed(address, self.protect)


@dataclass(frozen=True)
class Config:
    mailboxes: tuple[Mailbox, ...]
    google_client: Secret | None
    jev_key: Secret | None
    jev_model: str = DEFAULT_MODEL

    def mailbox(self, address: str | None) -> Mailbox:
        if address is None:
            if len(self.mailboxes) == 1:
                return self.mailboxes[0]
            raise NotmeError("several mailboxes are configured; choose one with --mailbox")
        for mailbox in self.mailboxes:
            if mailbox.address == address.lower():
                return mailbox
        raise NotmeError(f"{address} is not in the config")


def _check_keys(raw: Any, allowed: set[str], where: str) -> Mapping[str, Any]:
    if not isinstance(raw, Mapping):
        raise NotmeError(f"{where} must be a table")
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise NotmeError(f"{where} has unknown keys: {', '.join(unknown)}")
    return raw


def _text(raw: Mapping[str, Any], key: str, where: str, default: str | None = None) -> str:
    value = raw.get(key, default)
    if not isinstance(value, str) or not value.strip():
        raise NotmeError(f"{where} needs a non-empty {key}")
    return value.strip()


def _threshold(raw: Mapping[str, Any], key: str, default: float, where: str) -> float:
    value = raw.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int | float) or not 0 < value <= 1:
        raise NotmeError(f"{where}: {key} must be above 0 and at most 1")
    return float(value)


def _days(raw: Mapping[str, Any], key: str, where: str) -> int:
    value = raw.get(key, 0)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise NotmeError(f"{where}: {key} must be a whole number of days")
    return value


def _addresses(raw: Mapping[str, Any], key: str, where: str) -> frozenset[str]:
    value = raw.get(key, [])
    if not isinstance(value, list) or not all(isinstance(a, str) and "@" in a for a in value):
        raise NotmeError(f"{where}: {key} must list addresses or @domains")
    return frozenset(a.strip().lower() for a in value)


def _rule(raw: Any, where: str) -> Rule:
    allowed = {"name", "ask", "any", "all", "unless", "act_above", "review_above"}
    raw = _check_keys(
        raw, allowed | {"action", "label", "senders", "older_than_days", "whole_thread"}, where
    )
    name = _text(raw, "name", where)
    where = f"rule {name!r}"
    groups: dict[str, dict[str, Question]] = {}
    for group in ("any", "all", "unless"):
        questions = raw.get(group, {})
        if not isinstance(questions, Mapping):
            raise NotmeError(f"{where}: {group} must map short names to questions")
        groups[group] = {
            key: Question.parse(q, f"{where}: {group}.{key}") for key, q in questions.items()
        }
    if "ask" in raw:
        groups["any"]["ask"] = Question.parse(raw["ask"], f"{where}: ask")
    names = [key for group in groups.values() for key in group]
    if len(names) != len(set(names)):
        raise NotmeError(f"{where}: question names must be unique")
    senders = _addresses(raw, "senders", where)
    if not names and not senders:
        raise NotmeError(f"{where} needs senders or a question")
    act = _threshold(raw, "act_above", 0.90, where)
    review = _threshold(raw, "review_above", 0.60, where)
    if review > act:
        raise NotmeError(f"{where}: review_above must not be higher than act_above")
    whole_thread = raw.get("whole_thread", False)
    if not isinstance(whole_thread, bool):
        raise NotmeError(f"{where}: whole_thread must be true or false")
    action = raw.get("action", "archive")
    if action not in ACTIONS:
        raise NotmeError(f"{where}: action must be one of {', '.join(ACTIONS)}")
    if action == "trash" and names:
        raise NotmeError(f"{where}: only a rule without questions may use the trash action")
    label = _text(raw, "label", where, f"notme/{name}")
    return Rule(
        name,
        **groups,
        senders=senders,
        older_than_days=_days(raw, "older_than_days", where),
        whole_thread=whole_thread,
        act_above=act,
        review_above=review,
        action=action,
        label=label,
    )


def _mailbox(raw: Any) -> Mailbox:
    raw = _check_keys(
        raw, {"address", "profile", "protect", "query", "rule", "old_codes_days"}, "mailbox"
    )
    address = _text(raw, "address", "mailbox").lower()
    rules = tuple(_rule(rule, f"{address} rule") for rule in raw.get("rule", []))
    if not rules:
        raise NotmeError(f"{address} has no rules")
    if len({rule.name for rule in rules}) != len(rules):
        raise NotmeError(f"{address}: rule names must be unique")
    return Mailbox(
        address=address,
        profile=_text(raw, "profile", address),
        protect=_addresses(raw, "protect", address),
        rules=rules,
        query=_text(raw, "query", address, "in:inbox"),
        old_codes_days=_days(raw, "old_codes_days", address),
    )


def parse(raw: Mapping[str, Any]) -> Config:
    raw = _check_keys(raw, {"jev", "google", "mailbox"}, "config")
    jev = _check_keys(raw.get("jev", {}), {"key", "model"}, "jev")
    google = _check_keys(raw.get("google", {}), {"client"}, "google")
    model = _text(jev, "model", "jev", DEFAULT_MODEL)
    if model.endswith(("-latest", "-preview")):
        raise NotmeError("jev.model must be an exact version, because thresholds depend on it")
    mailboxes = tuple(_mailbox(m) for m in raw.get("mailbox", []))
    if not mailboxes:
        raise NotmeError("the config has no mailbox")
    if len({m.address for m in mailboxes}) != len(mailboxes):
        raise NotmeError("a mailbox is listed twice")
    return Config(
        mailboxes=mailboxes,
        google_client=Secret.parse(google["client"], "google.client") if google else None,
        jev_key=Secret.parse(jev["key"], "jev.key") if "key" in jev else None,
        jev_model=model,
    )


def load() -> Config:
    path = config_path()
    try:
        return parse(tomllib.loads(path.read_text(encoding="utf-8")))
    except FileNotFoundError as exc:
        raise NotmeError(f"no config at {path}; start from config.example.toml") from exc
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise NotmeError(f"{path}: {exc}") from exc
