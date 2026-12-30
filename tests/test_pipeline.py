"""The whole pipeline against fake Gmail and Jev servers."""

import base64
import json
import time
from dataclasses import replace

import httpx
import pytest

from notme import NotmeError, config, pipeline
from notme.config import Question
from notme.gmail import MODIFY, READ_ONLY, Gmail
from notme.jev import Jev, JevAccountError
from notme.store import Store

ME = "alex@example.com"
RULE = config.Rule(
    "not-me",
    any={"person": Question("Someone else?"), "language": Question("Foreign?")},
    label="notme/not-me",
)
BOX = config.Mailbox(ME, "Alex Example", frozenset({"friend@example.org"}), (RULE,))


class FakeGmail:
    def __init__(self):
        self.mail, self.sent_to, self.sent_threads, self.writes = {}, set(), [], []
        self.sent_status, self.modify_status = 200, 204

    def add(
        self,
        id,
        sender,
        subject="Hi",
        verified=True,
        labels=("INBOX", "UNREAD"),
        thread=None,
        to=ME,
    ):
        domain = sender.rpartition("@")[2]
        result = f"mx.google.com; dmarc={'pass' if verified else 'fail'} header.from={domain}"
        headers = {"From": sender, "To": to, "Subject": subject, "Authentication-Results": result}
        self.mail[id] = {
            "id": id,
            "threadId": thread or "t-" + id,
            "internalDate": "1700000000000",
            "labelIds": list(labels),
            "payload": {
                "mimeType": "text/plain",
                "headers": [{"name": k, "value": v} for k, v in headers.items()],
                "body": {"data": base64.urlsafe_b64encode(f"body of {id}".encode()).decode()},
            },
        }

    @staticmethod
    def matches(query, label, labels):
        if query.startswith("-in:inbox"):
            return "INBOX" not in labels and "TRASH" not in labels
        return (label or ("TRASH" if query == "in:trash" else "INBOX")) in labels

    def __call__(self, request):
        path = request.url.path.removeprefix("/gmail/v1/users/me/")
        if path == "/token":
            return httpx.Response(200, json={"access_token": "a", "expires_in": 3600})
        if path == "labels":
            if request.method == "POST":
                self.writes.append("label")
                return httpx.Response(200, json={"id": "L1"})
            return httpx.Response(200, json={"labels": []})
        if path == "messages":
            query, label = request.url.params["q"], request.url.params.get("labelIds")
            if query == "in:sent":
                found = [{"id": "sent-" + t, "threadId": t} for t in self.sent_threads]
                found += [{"id": "sent-" + a, "threadId": a} for a in self.sent_to]
            else:
                found = [
                    {"id": m["id"], "threadId": m["threadId"]}
                    for m in self.mail.values()
                    if self.matches(query, label, m["labelIds"])
                    and not ("-is:starred" in query and "STARRED" in m["labelIds"])
                ]
            return httpx.Response(200, json={"messages": found})
        if path == "messages/batchModify":
            body = json.loads(request.content)
            self.writes.append(body)
            for id in body["ids"]:
                labels = set(self.mail[id]["labelIds"]) - set(body["removeLabelIds"])
                self.mail[id]["labelIds"] = sorted(labels | set(body["addLabelIds"]))
            return httpx.Response(self.modify_status)
        id = path.removeprefix("messages/")
        if id.startswith("sent-"):
            if self.sent_status != 200:
                return httpx.Response(self.sent_status)
            header = {"name": "To", "value": f"Somebody <{id.removeprefix('sent-').upper()}>"}
            return httpx.Response(200, json={"payload": {"headers": [header]}})
        return httpx.Response(200, json=self.mail[id])


class FakeJev:
    def __init__(self):
        self.asked, self.person, self.response = [], {}, None

    def __call__(self, request):
        body = json.loads(request.content)
        subject = body["state"]["email"]["subject"]
        self.asked.append(subject)
        if self.response:
            return self.response
        answers = {
            "not-me.person": {"type": "noul", "noul": self.person.get(subject, 0.0)},
            "not-me.language": {"type": "noul", "noul": 0.1},
        }
        return httpx.Response(
            200, json={"model": body["model"], "answers": answers, "usage": {"input_tokens": 10}}
        )


class World:
    def __init__(self):
        self.google, self.typesafe, self.store = FakeGmail(), FakeJev(), Store(":memory:")

    def gmail(self, scope=MODIFY):
        transport = httpx.MockTransport(self.google)
        token = {"refresh_token": "r", "scope": scope}
        return Gmail(("id", "secret"), token, transport, sleep=lambda _: None)

    def scan(self, box=BOX):
        jev = Jev("k", "jev-1.16.0", httpx.MockTransport(self.typesafe), sleep=lambda _: None)
        run_id, _ = pipeline.scan(box, self.gmail(READ_ONLY), jev, self.store, 100)
        return run_id, {v.message_id: v for v in self.store.verdicts(run_id)}


@pytest.fixture
def world():
    return World()


def test_scan_sorts_mail_and_changes_nothing(world):
    world.google.add("junk", "bank@example.net", "junk")
    world.google.add("maybe", "shop@example.net", "maybe")
    world.google.add("fine", "news@example.net", "fine")
    world.typesafe.person = {"junk": 0.95, "maybe": 0.7}
    _, verdicts = world.scan()
    assert {k: v.outcome for k, v in verdicts.items()} == {
        "junk": "act",
        "maybe": "review",
        "fine": "keep",
    }
    assert world.google.writes == []


def test_protected_mail_never_reaches_jev(world):
    google = world.google
    google.add("listed", "friend@example.org")
    google.add("forged", "friend@example.org", verified=False)
    google.add("known", "pal@example.net")
    google.add("thread", "other@example.net", thread="t9")
    google.add("star", "third@example.net", labels=("INBOX", "STARRED"))
    google.add("code", "login@example.net", "Your login code is 123456")
    google.sent_to, google.sent_threads = {"pal@example.net"}, ["t9"]
    _, verdicts = world.scan()
    assert verdicts.pop("forged").outcome == "review"
    assert {v.outcome for v in verdicts.values()} == {"protected"}
    assert world.typesafe.asked == []


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, json={"model": "jev-other", "answers": {}}),
        httpx.Response(200, json={"model": "jev-1.16.0", "answers": {"not-me.person": {}}}),
        httpx.Response(200, text="oops"),
        httpx.Response(422, json={"detail": []}),
        httpx.Response(529),
    ],
)
def test_classifier_problems_leave_mail_alone(world, response):
    world.google.add("m", "a@example.net")
    world.typesafe.response = response
    _, verdicts = world.scan()
    assert verdicts["m"].outcome == "error"


def test_account_problem_stops_the_run(world):
    world.google.add("m", "a@example.net")
    world.typesafe.response = httpx.Response(401)
    with pytest.raises(JevAccountError):
        world.scan()


def test_second_scan_reuses_answers_until_a_question_changes(world):
    world.google.add("m", "a@example.net")
    world.scan()
    world.scan()
    assert len(world.typesafe.asked) == 1
    rule = config.Rule(
        "not-me", any={"person": Question("Reworded?"), "language": Question("Foreign?")}, label="x"
    )
    world.scan(config.Mailbox(ME, "Alex Example", frozenset(), (rule,)))
    assert len(world.typesafe.asked) == 2


def test_apply_then_undo_restores_the_exact_labels(world):
    world.google.add("junk", "a@example.net", "junk")
    world.google.add("fine", "b@example.net", "fine")
    world.typesafe.person = {"junk": 0.99}
    run_id, _ = world.scan()
    assert pipeline.apply(BOX, world.gmail(), world.store, run_id) == {"changed": 1}
    assert set(world.google.mail["junk"]["labelIds"]) == {"L1", "UNREAD"}
    assert set(world.google.mail["fine"]["labelIds"]) == {"INBOX", "UNREAD"}
    assert pipeline.undo(world.gmail(), world.store, run_id) == {"restored": 1}
    assert set(world.google.mail["junk"]["labelIds"]) == {"INBOX", "UNREAD"}
    # A later run must not repeat something the owner reversed.
    assert world.scan()[1]["junk"].outcome == "protected"


def test_undo_keeps_a_label_the_message_already_had(world):
    world.google.add("junk", "a@example.net", "junk", labels=("INBOX", "L1"))
    world.typesafe.person = {"junk": 0.99}
    run_id, _ = world.scan()
    pipeline.apply(BOX, world.gmail(), world.store, run_id)
    pipeline.undo(world.gmail(), world.store, run_id)
    assert set(world.google.mail["junk"]["labelIds"]) == {"INBOX", "L1"}


def test_apply_respects_what_the_owner_did_since_the_scan(world):
    for id in ("corrected", "starred", "archived", "replied"):
        world.google.add(id, f"{id}@example.net", id)
    world.typesafe.person = dict.fromkeys(world.google.mail, 0.99)
    run_id, _ = world.scan()
    world.store.correct(ME, "corrected", True)
    world.google.mail["starred"]["labelIds"].append("STARRED")
    world.google.mail["archived"]["labelIds"].remove("INBOX")
    world.google.sent_threads = ["t-replied"]
    assert pipeline.apply(BOX, world.gmail(), world.store, run_id) == {"skipped": 4}
    assert world.google.writes == []


def test_read_only_login_cannot_apply(world):
    run_id, _ = world.scan()
    with pytest.raises(NotmeError, match="read-only"):
        pipeline.apply(BOX, world.gmail(READ_ONLY), world.store, run_id)


def test_trial_rule_only_takes_notes():
    trial = config.Rule("scam", any={"ask": Question("Scam?")}, action="report")
    answers = {"not-me.person": 0.1, "not-me.language": 0.1, "scam.ask": 0.99}
    assert pipeline.decide((RULE, trial), "m", answers).outcome == "noted"
    answers["not-me.person"] = 0.95
    assert pipeline.decide((trial, RULE), "m", answers).outcome == "act"


def test_undo_outranks_an_earlier_not_mine_correction(world):
    world.google.add("junk", "a@example.net", "junk")
    world.typesafe.person = {"junk": 0.99}
    run_id, _ = world.scan()
    world.store.correct(ME, "junk", False)
    pipeline.apply(BOX, world.gmail(), world.store, run_id)
    pipeline.undo(world.gmail(), world.store, run_id)
    assert world.scan()[1]["junk"].outcome == "protected"
    world.store.correct(ME, "junk", False)
    assert world.scan()[1]["junk"].outcome == "act"


def test_listed_sender_matches_without_jev_but_protection_still_wins(world):
    world.google.add("ad", "shop@example.net", "ad")
    world.google.add("code", "shop@example.net", "Your login code is 123456")
    rule = replace(RULE, senders=frozenset({"shop@example.net"}))
    _, verdicts = world.scan(replace(BOX, rules=(rule,)))
    assert {k: v.outcome for k, v in verdicts.items()} == {"ad": "act", "code": "protected"}
    assert world.typesafe.asked == []


def test_group_mail_is_not_judged_by_who_it_greets(world):
    group = "Pat <pat@example.net>"
    world.google.add("copied", "boss@example.net", "copied", to=group)
    world.google.add("direct", "boss@example.net", "direct", to=f"{group}, Al <{ME}>")
    world.google.add("known", "boss@example.net", "known", to=f"friend@example.org, {ME}")
    world.typesafe.person = dict.fromkeys(world.google.mail, 0.99)
    questions = {**RULE.any, "person": Question("Someone else?", direct_only=True)}
    _, verdicts = world.scan(replace(BOX, rules=(replace(RULE, any=questions),)))
    outcomes = {k: v.outcome for k, v in verdicts.items()}
    assert outcomes == {"copied": "review", "direct": "act", "known": "protected"}


def test_scan_stops_if_it_cannot_tell_who_the_owner_knows(world):
    world.google.add("m", "pal@example.net")
    world.google.sent_to, world.google.sent_status = {"pal@example.net"}, 500
    with pytest.raises(NotmeError):
        world.scan()
    assert world.typesafe.asked == []


def test_interrupted_apply_can_be_finished_or_undone(world):
    world.google.add("junk", "a@example.net", "junk")
    world.typesafe.person = {"junk": 0.99}
    run_id, _ = world.scan()
    world.google.modify_status = 400  # the change happens, but the answer is lost
    assert pipeline.apply(BOX, world.gmail(), world.store, run_id) == {"failed": 1}
    world.google.modify_status = 204
    assert pipeline.apply(BOX, world.gmail(), world.store, run_id) == {"changed": 1}
    assert pipeline.undo(world.gmail(), world.store, run_id) == {"restored": 1}
    assert set(world.google.mail["junk"]["labelIds"]) == {"INBOX", "UNREAD"}


def test_rule_with_only_senders(world):
    world.google.add("ad", "deals@example.net", "ad")
    world.google.add("other", "news@example.net", "other")
    ads = config.Rule("ads", senders=frozenset({"deals@example.net"}), label="notme/ads")
    _, verdicts = world.scan(replace(BOX, rules=(RULE, ads)))
    assert (verdicts["ad"].outcome, verdicts["ad"].label) == ("act", "notme/ads")
    assert verdicts["other"].outcome == "keep"
    assert pipeline.decide((ads,), "m", {}).outcome == "keep"


def test_old_login_codes_are_archived_without_jev(world):
    world.google.add("old", "login@example.net", "Your login code is 123456")
    world.google.add("new", "login@example.net", "Your login code is 654321")
    world.google.mail["new"]["internalDate"] = str(int(time.time() * 1000))
    world.google.add("friend", "friend@example.org", "Your login code is 111111")
    _, verdicts = world.scan(replace(BOX, old_codes_days=7))
    outcomes = {k: v.outcome for k, v in verdicts.items()}
    assert outcomes == {"old": "act", "new": "protected", "friend": "protected"}
    assert world.scan()[1]["old"].outcome == "protected"
    assert world.typesafe.asked == []


def test_not_mine_correction_is_acted_on(world):
    world.google.add("m", "a@example.net")
    run_id, verdicts = world.scan()
    assert verdicts["m"].outcome == "keep"
    world.store.correct(ME, "m", False)
    assert world.scan()[1]["m"].outcome == "act"


def test_apply_can_be_limited_to_some_rules(world):
    world.google.add("junk", "a@example.net", "junk")
    world.google.add("ad", "deals@example.net", "ad")
    world.typesafe.person = {"junk": 0.99}
    ads = config.Rule("ads", senders=frozenset({"deals@example.net"}), label="notme/ads")
    box = replace(BOX, rules=(RULE, ads))
    run_id, _ = world.scan(box)
    assert pipeline.apply(box, world.gmail(), world.store, run_id, ["ads"]) == {"changed": 1}
    assert "INBOX" in world.google.mail["junk"]["labelIds"]
    assert pipeline.apply(box, world.gmail(), world.store, run_id) == {"changed": 1}
    assert "INBOX" not in world.google.mail["junk"]["labelIds"]


def test_rule_can_wait_until_mail_is_old():
    rule = config.Rule("receipts", any={"ask": Question("Receipt?")}, older_than_days=45)
    answers = {"receipts.ask": 0.99}
    assert pipeline.decide((rule,), "m", answers, age_days=44).outcome == "keep"
    assert pipeline.decide((rule,), "m", answers, age_days=46).outcome == "act"


def test_listed_sender_also_waits(world):
    world.google.add("new", "shop@example.net")
    world.google.mail["new"]["internalDate"] = str(int(time.time() * 1000))
    world.google.add("old", "shop@example.net")
    shop = frozenset({"shop@example.net"})
    rule = config.Rule("receipts", senders=shop, label="notme/receipts", older_than_days=45)
    _, verdicts = world.scan(replace(BOX, rules=(rule,)))
    assert {k: v.outcome for k, v in verdicts.items()} == {"new": "keep", "old": "act"}


def test_one_match_settles_the_whole_conversation(world):
    world.google.add("first", "loans@example.net", "first", thread="t")
    world.google.add("second", "loans@example.net", "second", thread="t")
    world.google.add("other", "loans@example.net", "other")
    world.typesafe.person = {"first": 0.99}
    rule = replace(RULE, whole_thread=True)
    box = replace(BOX, rules=(rule,))
    run_id, verdicts = world.scan(box)
    assert {k: v.outcome for k, v in verdicts.items()} == {
        "first": "act",
        "second": "act",
        "other": "keep",
    }
    pipeline.apply(box, world.gmail(), world.store, run_id)
    world.google.add("third", "loans@example.net", "third", thread="t")
    assert world.scan(box)[1]["third"].outcome == "act"


def test_bounces_are_not_protected_by_the_owners_own_conversation(world):
    world.google.add("bounce", "mailer-daemon@example.net", "bounce", thread="t")
    world.google.sent_threads = ["t"]
    assert world.scan()[1]["bounce"].outcome == "keep"


def test_trash_only_takes_archived_junk_and_can_be_undone(world):
    for id in ("junk", "moved-back", "starred", "claimed"):
        world.google.add(id, f"{id}@example.net", id)
    world.typesafe.person = dict.fromkeys(world.google.mail, 0.99)
    run_id, _ = world.scan()
    pipeline.apply(BOX, world.gmail(), world.store, run_id)
    world.google.mail["moved-back"]["labelIds"].append("INBOX")
    world.google.mail["starred"]["labelIds"].append("STARRED")
    world.store.correct(ME, "claimed", True)
    before = {k: set(m["labelIds"]) for k, m in world.google.mail.items()}

    assert pipeline.trash(BOX, world.gmail(), world.store, ["scam"], True) == (None, {})
    assert pipeline.trash(BOX, world.gmail(), world.store, ["not-me"], False) == (
        None,
        {"not-me": 1},
    )
    assert {k: set(m["labelIds"]) for k, m in world.google.mail.items()} == before

    trash_run, counts = pipeline.trash(BOX, world.gmail(), world.store, ["not-me"], True)
    assert counts == {"not-me": 1}
    in_trash = [k for k, m in world.google.mail.items() if "TRASH" in m["labelIds"]]
    assert in_trash == ["junk"]
    assert pipeline.undo(world.gmail(), world.store, trash_run) == {"restored": 1}
    assert {k: set(m["labelIds"]) for k, m in world.google.mail.items()} == before


def test_trash_can_be_limited_to_one_run(world):
    world.google.add("one", "one@example.net", "one")
    world.typesafe.person = {"one": 0.99, "two": 0.99}
    first, _ = world.scan()
    pipeline.apply(BOX, world.gmail(), world.store, first)
    world.google.add("two", "two@example.net", "two")
    second, _ = world.scan()
    pipeline.apply(BOX, world.gmail(), world.store, second)
    pipeline.trash(BOX, world.gmail(), world.store, [], True, second)
    assert "TRASH" in world.google.mail["two"]["labelIds"]
    assert "TRASH" not in world.google.mail["one"]["labelIds"]


def test_listed_senders_can_go_straight_to_the_trash(world):
    world.google.add("receipt", "orders@example.net", "receipt")
    before = set(world.google.mail["receipt"]["labelIds"])
    senders = frozenset({"orders@example.net"})
    rule = config.Rule("orders", senders=senders, action="trash", label="notme/orders")
    box = replace(BOX, rules=(RULE, rule))
    run_id, _ = world.scan(box)
    pipeline.apply(box, world.gmail(), world.store, run_id)
    assert set(world.google.mail["receipt"]["labelIds"]) == {"L1", "TRASH", "UNREAD"}
    pipeline.undo(world.gmail(), world.store, run_id)
    assert set(world.google.mail["receipt"]["labelIds"]) == before
