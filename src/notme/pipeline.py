"""Fetch, protect, judge, decide; then, only when asked, apply or undo."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Collection, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from itertools import batched
from typing import Any

from . import NotmeError, message
from .config import Mailbox, Question, Rule
from .gmail import Gmail
from .http import ApiError
from .jev import Jev, fingerprint
from .message import Message
from .store import Store, Verdict

WORKERS = 12
BATCH = 500
ORDER = ("act", "review", "noted", "error", "protected", "keep")


def parallel(work: Callable[[Any], Any], items: Iterable[Any]) -> Iterable[tuple[Any, Any]]:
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


@dataclass(frozen=True)
class _Outcome:
    msg: Message
    verdict: Verdict | None
    answers: dict[str, float] | None = None
    tokens: int = 0


def all_questions(rules: Iterable[Rule]) -> dict[str, Question]:
    return {f"{rule.name}.{key}": q for rule in rules for key, q in rule.questions().items()}


def protection(
    mailbox: Mailbox, msg: Message, sent_threads: set[str], written_to: set[str]
) -> Verdict | None:
    """Why this message must be left alone, decided without any outside service."""
    if "STARRED" in msg.labels:
        return Verdict(msg.id, "protected", "starred")
    if msg.thread_id in sent_threads and not message.is_bounce(msg):
        return Verdict(msg.id, "protected", "you wrote in this conversation")
    others = [a for a in message.recipients(msg) if not message.same_mailbox(a, mailbox.address)]
    if any(a in written_to or mailbox.protects(a) for a in others):
        return Verdict(msg.id, "protected", "also sent to someone you know")
    if mailbox.protects(msg.from_addr):
        why = "on your protect list"
    elif msg.from_addr == mailbox.address:
        why = "sent from your own address"
    elif msg.from_addr in written_to:
        why = "you have written to this sender"
    elif msg.has_code:
        # Never shown to the classifier, but an expired code is no use to anybody.
        if not mailbox.old_codes_days or msg.age_days() < mailbox.old_codes_days:
            return Verdict(msg.id, "protected", "login or security code")
        why = "expired login code"
        return Verdict(msg.id, "act", why, "old-codes", "archive", "notme/old-codes", 1.0)
    else:
        return None
    if msg.verified:
        return Verdict(msg.id, "protected", why)
    if msg.has_code:
        return Verdict(msg.id, "protected", "login or security code")
    # Possibly forged, possibly a real friend with a badly set up domain: a person decides.
    return Verdict(msg.id, "review", f"{why}, but the sender could not be verified")


def corrected(mailbox: Mailbox, msg: Message) -> Verdict | None:
    """The owner said this message is not theirs, which settles it under their first rule."""
    for rule in mailbox.rules:
        if rule.action != "report":
            why = "you said this is not yours"
            return Verdict(msg.id, "act", why, rule.name, rule.action, rule.label, 1.0)
    return None


def listed(mailbox: Mailbox, msg: Message) -> Verdict | None:
    """The owner already said whose mail this sender's is."""
    for rule in mailbox.rules:
        old_enough = msg.age_days() >= rule.older_than_days
        if rule.action != "report" and old_enough and rule.lists(msg.from_addr):
            why = "you listed this sender"
            return Verdict(msg.id, "act", why, rule.name, rule.action, rule.label, 1.0)
    return None


def decide(
    rules: Iterable[Rule],
    message_id: str,
    answers: dict[str, float],
    direct: bool = True,
    age_days: float = float("inf"),
) -> Verdict:
    """The first rule sure enough to act wins, then a review, then a trial rule's note."""
    scored = []
    for rule in rules:
        if not rule.questions() or age_days < rule.older_than_days:
            continue  # matches by sender only, or the message is still too new
        own = {key: answers[f"{rule.name}.{key}"] for key in rule.questions()}
        scored.append((rule, rule.score(own), own))
    for outcome in ("act", "review", "noted"):
        for rule, score, own in scored:
            trial = rule.action == "report"
            sure = rule.score_for_acting(own, direct) >= rule.act_above
            fits = score >= rule.review_above if outcome == "review" else sure
            if trial == (outcome == "noted") and fits:
                return Verdict(
                    message_id, outcome, _explain(own), rule.name, rule.action, rule.label,
                    score, answers,
                )  # fmt: skip
    if not scored:
        return Verdict(message_id, "keep", "no rule matched")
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
    limit: int | None,
    progress: Callable[[str], None] = lambda _: None,
) -> tuple[int, int]:
    """Judge the newest messages and save the run. Never changes the mailbox.

    Returns the run ID and the Jev input tokens used.
    """
    address = mailbox.address
    wanted = [i for i, _ in gmail.list(f"({mailbox.query}) -in:sent -in:drafts", limit)]
    progress(f"{len(wanted)} messages; checking who you have written to")
    sent_threads, written_to = _correspondents(gmail, store, address)
    known = store.messages(address)
    corrections, undone = store.corrections(address), store.undone(address)
    questions = all_questions(mailbox.rules)
    mark = fingerprint(jev.model, mailbox.profile, questions)
    answers = store.answers(address, mark)

    def settle(msg: Message) -> Verdict | None:
        """Decide without Jev, when that is possible."""
        if corrections.get(msg.id) is True:
            return Verdict(msg.id, "protected", "you said this is yours")
        if msg.id in undone and msg.id not in corrections:
            return Verdict(msg.id, "protected", "you undid a change to this before")
        if corrections.get(msg.id) is False:
            return corrected(mailbox, msg)
        return protection(mailbox, msg, sent_threads, written_to) or listed(mailbox, msg)

    def process(message_id: str) -> _Outcome:
        """Runs in a worker thread, so it leaves all storing to the caller."""
        msg, text = known.get(message_id), None
        if msg is None:
            msg, text = message.parse(gmail.get(message_id))
        try:
            verdict = settle(msg)
            if verdict or message_id in answers:
                return _Outcome(msg, verdict)
            if text is None:
                text = message.parse(gmail.get(message_id))[1]
            found, tokens = jev.ask(mailbox.profile, message.for_classifier(msg, text), questions)
        except ApiError as exc:
            return _Outcome(msg, Verdict(message_id, "error", str(exc)))
        return _Outcome(msg, None, found, tokens)

    verdicts: list[Verdict] = []
    total = 0
    for done, (message_id, result) in enumerate(parallel(process, wanted), 1):
        if done % 1000 == 0:
            progress(f"{done} of {len(wanted)} done")
        if isinstance(result, ApiError):
            verdicts.append(Verdict(message_id, "error", str(result)))
            continue
        if message_id not in known:
            known[message_id] = result.msg
            store.save_message(address, result.msg)
        if result.answers is not None:
            total += result.tokens
            answers[message_id] = result.answers
            store.save_answers(address, message_id, mark, result.answers)
        direct = any(message.same_mailbox(a, address) for a in message.recipients(result.msg))
        verdicts.append(
            result.verdict
            or decide(mailbox.rules, message_id, answers[message_id], direct, result.msg.age_days())
        )

    _settle_threads(mailbox, store, verdicts, known)
    ranked = sorted(
        verdicts,
        key=lambda v: (
            ORDER.index(v.outcome),
            -(v.score or 0),
            -known[v.message_id].date_ms if v.message_id in known else 0,
        ),
    )
    return store.save_run(address, ranked), total


def _settle_threads(
    mailbox: Mailbox, store: Store, verdicts: list[Verdict], known: dict[str, Message]
) -> None:
    """Let one match settle its whole conversation, unless part of it is protected."""
    rules = {rule.name: rule for rule in mailbox.rules if rule.whole_thread}
    matched = {i: name for i, name in store.archived(mailbox.address).items() if name in rules}
    matched |= {v.message_id: v.rule for v in verdicts if v.outcome == "act" and v.rule in rules}
    threads = {known[i].thread_id: rules[name] for i, name in matched.items() if i in known}
    for verdict in verdicts:
        if verdict.outcome == "protected" and verdict.message_id in known:
            threads.pop(known[verdict.message_id].thread_id, None)
    for verdict in verdicts:
        msg = known.get(verdict.message_id)
        rule = threads.get(msg.thread_id) if msg else None
        if rule and verdict.outcome in ("keep", "review", "noted") and verdict.answers:
            verdict.outcome, verdict.reason = "act", "the rest of this conversation is not yours"
            verdict.rule, verdict.action, verdict.label = rule.name, rule.action, rule.label


def _correspondents(gmail: Gmail, store: Store, address: str) -> tuple[set[str], set[str]]:
    """The conversations the owner wrote in, and everybody they have written to.

    Fails rather than carrying on with gaps, because this is what protects real people.
    """
    sent = gmail.list("in:sent")
    already = store.sent_read(address)
    unread = [message_id for message_id, _ in sent if message_id not in already]
    for message_id, result in parallel(gmail.recipients_of, unread):
        if isinstance(result, ApiError):
            raise result
        others = {a for a in result if not message.same_mailbox(a, address)}
        store.save_sent(address, message_id, others)
    return {thread for _, thread in sent}, store.written_to(address)


def apply(
    mailbox: Mailbox, gmail: Gmail, store: Store, run_id: int, rules: Collection[str] = ()
) -> Counter[str]:
    """Carry out exactly what a reviewed run said it would do, or only some rules' part of it."""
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
    earlier = {c["message_id"]: c["state"] for c in store.changes(run_id)}
    sent_threads = {thread for _, thread in gmail.list("in:sent")}
    # The owner may have moved, starred, answered or claimed a message since the scan.
    available = gmail.ids("in:inbox -is:starred")
    counts: Counter[str] = Counter()
    todo: dict[tuple[str, str], list[str]] = {}
    for verdict in store.verdicts(run_id):
        msg = known.get(verdict.message_id)
        if verdict.outcome != "act" or msg is None or earlier.get(msg.id) == "done":
            continue
        if rules and verdict.rule not in rules:
            continue
        if msg.id not in available and earlier.get(msg.id) == "pending":
            # An interrupted run had already sent this change.
            store.set_changes(run_id, [msg.id], "done")
            counts["changed"] += 1
        elif (
            msg.id not in available
            or corrections.get(msg.id) is True
            or mailbox.protects(msg.from_addr)
            or (msg.thread_id in sent_threads and not message.is_bounce(msg))
        ):
            counts["skipped"] += 1
        else:
            todo.setdefault((verdict.label, verdict.action), []).append(msg.id)
    for (name, action), wanted in todo.items():
        label = gmail.label_id(name)
        labelled = gmail.ids(label=label)
        remove = [] if action == "label" else ["INBOX"]
        extra = ["TRASH"] if action == "trash" else []
        for new in ([], [label]):
            add = new + extra
            ids = [i for i in wanted if (i in labelled) == (not new)]
            for batch in batched(ids if add or remove else [], BATCH):
                # Saved before the change, so a crash in the middle can still be undone.
                store.save_changes(run_id, mailbox.address, batch, add, remove)
                try:
                    gmail.modify(list(batch), add, remove)
                except ApiError:
                    counts["failed"] += len(batch)
                    continue
                store.set_changes(run_id, batch, "done")
                counts["changed"] += len(batch)
    store.mark_applied(run_id)
    return counts


def undo(gmail: Gmail, store: Store, run_id: int) -> Counter[str]:
    """Reverse only the label changes this run made."""
    if not gmail.can_modify:
        raise NotmeError("this login is read-only, so it cannot undo")
    counts: Counter[str] = Counter()
    trash = gmail.ids("in:trash")
    groups: dict[tuple[str, str, str], list[str]] = {}
    for change in store.changes(run_id):
        if change["state"] == "undone":
            continue
        if change["message_id"] in trash and "TRASH" not in json.loads(change["added"]):
            counts["skipped (now in Trash)"] += 1
            continue
        key = change["mailbox"], change["added"], change["removed"]
        groups.setdefault(key, []).append(change["message_id"])
    for (address, added, removed), ids in groups.items():
        for batch in batched(ids, BATCH):
            try:
                gmail.modify(list(batch), json.loads(removed), json.loads(added))
            except ApiError:
                counts["failed"] += len(batch)
                continue
            store.set_changes(run_id, batch, "undone")
            # Undoing is the newer opinion, so an older "not mine" must not archive it again.
            store.forget_not_mine(address, batch)
            counts["restored"] += len(batch)
    if not counts["failed"]:
        store.mark_undone(run_id)
    return counts


def trash(
    mailbox: Mailbox,
    gmail: Gmail,
    store: Store,
    rules: Collection[str],
    send: bool,
    only_run: int | None = None,
) -> tuple[int | None, Counter[str]]:
    """Move mail these rules (or one run) archived to the Trash, emptied by Gmail in 30 days.

    Returns the run that can undo it, and how many messages each rule accounts for.
    """
    if send and not gmail.can_modify:
        raise NotmeError(
            f"this login is read-only; run: notme login {mailbox.address} --allow-changes"
        )
    known, corrections = store.messages(mailbox.address), store.corrections(mailbox.address)
    sent_threads, written_to = _correspondents(gmail, store, mailbox.address)
    # Only what is still archived: not moved back, starred or thrown away since.
    archived = gmail.ids("-in:inbox -is:starred")
    chosen: list[Verdict] = []
    for message_id, rule in store.archived(mailbox.address, only_run).items():
        msg = known.get(message_id)
        if (
            (rule in rules or not rules)
            and message_id in archived
            and msg is not None
            and corrections.get(message_id) is not True
            and not mailbox.protects(msg.from_addr)
            and msg.from_addr not in written_to
            and (msg.thread_id not in sent_threads or message.is_bounce(msg))
        ):
            chosen.append(Verdict(message_id, "act", "moved to Trash", rule, "trash", "TRASH"))
    counts = Counter(verdict.rule for verdict in chosen)
    if not send or not chosen:
        return None, counts
    run_id = store.save_run(mailbox.address, chosen)
    for batch in batched((v.message_id for v in chosen), BATCH):
        store.save_changes(run_id, mailbox.address, batch, ["TRASH"], [])
        gmail.modify(list(batch), ["TRASH"], [])
        store.set_changes(run_id, batch, "done")
    store.mark_applied(run_id)
    return run_id, counts
