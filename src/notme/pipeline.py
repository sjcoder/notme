"""Fetch, protect, judge, decide; then, only when asked, apply or undo."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from . import NotmeError, message
from .config import Mailbox, Question, Rule
from .gmail import Gmail
from .http import ApiError
from .jev import Jev, fingerprint
from .message import Message
from .store import Store, Verdict

WORKERS = 8
ORDER = ("act", "review", "noted", "error", "protected", "keep")


def _parallel(work: Callable[[Any], Any], items: Iterable[Any]) -> Iterable[tuple[Any, Any]]:
    """Yield (item, result or ApiError) as each finishes. Any other error stops everything."""
    pool = ThreadPoolExecutor(WORKERS)
    try:
        futures = {pool.submit(work, item): item for item in items}
        for future in as_completed(futures):
            try:
                yield futures[future], future.result()
            except ApiError as exc:
                yield futures[future], exc
    finally:
        pool.shutdown(cancel_futures=True)


def all_questions(rules: Iterable[Rule]) -> dict[str, Question]:
    return {f"{rule.name}.{key}": q for rule in rules for key, q in rule.questions().items()}


def protection(
    mailbox: Mailbox, msg: Message, sent_threads: set[str], written_to: set[str]
) -> Verdict | None:
    """Why this message must be left alone, decided without any outside service."""
    if msg.has_code:
        return Verdict(msg.id, "protected", "login or security code")
    if "STARRED" in msg.labels:
        return Verdict(msg.id, "protected", "starred")
    if msg.thread_id in sent_threads:
        return Verdict(msg.id, "protected", "you wrote in this conversation")
    if mailbox.protects(msg.from_addr):
        why = "on your protect list"
    elif msg.from_addr == mailbox.address:
        why = "sent from your own address"
    elif msg.from_addr in written_to:
        why = "you have written to this sender"
    else:
        return None
    if msg.verified:
        return Verdict(msg.id, "protected", why)
    # Possibly forged, possibly a real friend with a badly set up domain: a person decides.
    return Verdict(msg.id, "review", f"{why}, but the sender could not be verified")


def listed(mailbox: Mailbox, msg: Message) -> Verdict | None:
    """The owner already said whose mail this sender's is."""
    for rule in mailbox.rules:
        if rule.action != "report" and rule.lists(msg.from_addr):
            why = "you listed this sender"
            return Verdict(msg.id, "act", why, rule.name, rule.action, rule.label, 1.0)
    return None


def decide(rules: Iterable[Rule], message_id: str, answers: dict[str, float]) -> Verdict:
    """The first rule sure enough to act wins, then a review, then a trial rule's note."""
    scored = []
    for rule in rules:
        own = {key: answers[f"{rule.name}.{key}"] for key in rule.questions()}
        scored.append((rule, rule.score(own), own))
    for outcome in ("act", "review", "noted"):
        for rule, score, own in scored:
            trial = rule.action == "report"
            needed = rule.review_above if outcome == "review" else rule.act_above
            if trial == (outcome == "noted") and score >= needed:
                return Verdict(
                    message_id, outcome, _explain(own), rule.name, rule.action, rule.label,
                    score, answers,
                )  # fmt: skip
    # Trial rules explain a kept message only when there is nothing else.
    real = [item for item in scored if item[0].action != "report"] or scored
    rule, score, own = max(real, key=lambda item: item[1])
    return Verdict(message_id, "keep", _explain(own), rule.name, score=score, answers=answers)


def _explain(answers: dict[str, float]) -> str:
    return ", ".join(f"{key} {value:.2f}" for key, value in answers.items())


def scan(
    mailbox: Mailbox,
    gmail: Gmail,
    jev: Jev,
    store: Store,
    limit: int,
    progress: Callable[[str], None] = lambda _: None,
) -> tuple[int, int]:
    """Judge the newest messages and save the run. Never changes the mailbox.

    Returns the run ID and the Jev input tokens used.
    """
    address = mailbox.address
    wanted = [i for i, _ in gmail.list(f"({mailbox.query}) -in:sent -in:drafts", limit)]
    progress(f"{len(wanted)} messages; checking who you have written to")
    sent_threads = {thread for _, thread in gmail.list("in:sent")}

    known = store.messages(address)
    texts: dict[str, str] = {}
    verdicts: dict[str, Verdict] = {}

    def fetch(ids: list[str]) -> None:
        for message_id, result in _parallel(lambda i: message.parse(gmail.get(i)), ids):
            if isinstance(result, ApiError):
                verdicts[message_id] = Verdict(message_id, "error", str(result))
                continue
            known[message_id], texts[message_id] = result
            store.save_message(address, known[message_id])

    fetch([i for i in wanted if i not in known])

    written_to = store.written_to(address)
    senders = {known[i].from_addr for i in wanted if i in known} - written_to - {"", address}
    unchecked: set[str] = set()
    for sender, result in _parallel(lambda s: _wrote_to(gmail, s), senders):
        if isinstance(result, ApiError):
            unchecked.add(sender)
        elif result:
            written_to.add(sender)
            store.save_written_to(address, sender)

    corrections, undone = store.corrections(address), store.undone(address)
    questions = all_questions(mailbox.rules)
    mark = fingerprint(jev.model, mailbox.profile, questions)
    answers = store.answers(address, mark)
    to_judge = []
    for message_id in wanted:
        if message_id in verdicts:
            continue
        msg = known[message_id]
        if corrections.get(message_id) is True:
            verdict = Verdict(message_id, "protected", "you said this is yours")
        elif message_id in undone and message_id not in corrections:
            verdict = Verdict(message_id, "protected", "you undid a change to this before")
        elif msg.from_addr in unchecked:
            verdict = Verdict(message_id, "error", "could not check whether you know the sender")
        else:
            verdict = protection(mailbox, msg, sent_threads, written_to) or listed(mailbox, msg)
        if verdict:
            verdicts[message_id] = verdict
        elif message_id not in answers:
            to_judge.append(message_id)

    progress(f"{len(verdicts)} settled locally; asking Jev about {len(to_judge)}")
    fetch([i for i in to_judge if i not in texts])
    to_judge = [i for i in to_judge if i not in verdicts]
    tokens = 0

    def judge(message_id: str) -> tuple[dict[str, float], int]:
        email = message.for_classifier(known[message_id], texts[message_id])
        return jev.ask(mailbox.profile, email, questions)

    for message_id, result in _parallel(judge, to_judge):
        if isinstance(result, ApiError):
            verdicts[message_id] = Verdict(message_id, "error", str(result))
            continue
        answers[message_id], used = result
        tokens += used
        store.save_answers(address, message_id, mark, answers[message_id])
    for message_id in wanted:
        if message_id not in verdicts:
            verdicts[message_id] = decide(mailbox.rules, message_id, answers[message_id])

    ranked = sorted(
        verdicts.values(),
        key=lambda v: (
            ORDER.index(v.outcome),
            -(v.score or 0),
            -known[v.message_id].date_ms if v.message_id in known else 0,
        ),
    )
    return store.save_run(address, ranked), tokens


def _wrote_to(gmail: Gmail, sender: str) -> bool:
    if not all(c.isalnum() or c in "@.+-_=" for c in sender):
        return False  # not a plain address, so it cannot be put in a search safely
    return bool(gmail.list(f"in:sent {{to:{sender} cc:{sender} bcc:{sender}}}", 1))


def apply(mailbox: Mailbox, gmail: Gmail, store: Store, run_id: int) -> Counter[str]:
    """Carry out exactly what a reviewed run said it would do."""
    run = store.run(run_id)
    if run["mailbox"] != mailbox.address:
        raise NotmeError(f"run {run_id} belongs to another mailbox")
    if run["undone"]:
        raise NotmeError(f"run {run_id} was undone; scan again instead")
    if not gmail.can_modify:
        raise NotmeError(
            f"this login is read-only; run: notme login {mailbox.address} --allow-changes"
        )
    known = store.messages(mailbox.address)
    corrections = store.corrections(mailbox.address)
    finished = {c["message_id"] for c in store.changes(run_id) if c["state"] == "done"}
    sent_threads = {thread for _, thread in gmail.list("in:sent")}
    label_ids: dict[str, str] = {}
    counts: Counter[str] = Counter()
    for verdict in store.verdicts(run_id):
        msg = known.get(verdict.message_id)
        if verdict.outcome != "act" or verdict.message_id in finished or msg is None:
            continue
        # The owner may have done something about it since the scan.
        if (
            corrections.get(msg.id) is True
            or mailbox.protects(msg.from_addr)
            or msg.thread_id in sent_threads
        ):
            counts["skipped"] += 1
            continue
        try:
            current = gmail.labels_of(msg.id)
            if "INBOX" not in current or "STARRED" in current:
                counts["skipped"] += 1
                continue
            if verdict.label not in label_ids:
                label_ids[verdict.label] = gmail.label_id(verdict.label)
            add = [i for i in (label_ids[verdict.label],) if i not in current]
            remove = ["INBOX"] if verdict.action == "archive" else []
            # Saved first, so a crash in the middle can still be undone.
            store.save_change(run_id, mailbox.address, msg.id, add, remove)
            gmail.modify(msg.id, add, remove)
        except ApiError:
            counts["failed"] += 1
            continue
        store.set_change(run_id, msg.id, "done")
        counts["changed"] += 1
    store.mark_applied(run_id)
    return counts


def undo(gmail: Gmail, store: Store, run_id: int) -> Counter[str]:
    """Reverse only the label changes this run made."""
    if not gmail.can_modify:
        raise NotmeError("this login is read-only, so it cannot undo")
    counts: Counter[str] = Counter()
    for change in store.changes(run_id):
        if change["state"] == "undone":
            continue
        added, removed = json.loads(change["added"]), json.loads(change["removed"])
        try:
            if "TRASH" in gmail.labels_of(change["message_id"]):
                counts["skipped (now in Trash)"] += 1
                continue
            gmail.modify(change["message_id"], add=removed, remove=added)
        except ApiError as exc:
            counts["gone" if exc.status == 404 else "failed"] += 1
            continue
        store.set_change(run_id, change["message_id"], "undone")
        # Undoing is the newer opinion, so an older "not mine" must not archive it again.
        store.forget_not_mine(change["mailbox"], change["message_id"])
        counts["restored"] += 1
    if not counts["failed"]:
        store.mark_undone(run_id)
    return counts
