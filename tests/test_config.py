import copy
import tomllib
from pathlib import Path

import pytest

from notme import NotmeError, config

Q = config.Question("?")
EXAMPLE = tomllib.loads((Path(__file__).parent.parent / "config.example.toml").read_text())


def changed(change):
    raw = copy.deepcopy(EXAMPLE)
    change(raw)
    return raw


def test_example_config_is_valid():
    mailbox = config.parse(EXAMPLE).mailbox(None)
    assert mailbox.protects("Friend@Example.com")
    assert mailbox.protects("anyone@family.example")
    assert not mailbox.protects("other@example.com")


@pytest.mark.parametrize(
    "change",
    [
        lambda c: c["mailbox"][0].update(protects=["a@example.com"]),
        lambda c: c["mailbox"][0].update(protect="a@example.com"),
        lambda c: c["mailbox"][0]["rule"][0].update(action="trash"),
        lambda c: c["mailbox"][0]["rule"][0].update(review_above=0.95),
        lambda c: c["mailbox"][0]["rule"][0].update(act_above=0),
        lambda c: c["mailbox"][0]["rule"][0].pop("any"),
        lambda c: c["mailbox"][0]["rule"][0]["any"].update(x={"ask": "Is it?", "yes": "It is."}),
        lambda c: c["mailbox"][0]["rule"][0].update(older_than_days=-1),
        lambda c: c["mailbox"][0].update(old_codes_days="7"),
        lambda c: c["jev"].update(model="jev-latest"),
        lambda c: c["jev"].update(key="secret-in-the-config"),
    ],
)
def test_bad_config_is_rejected(change):
    with pytest.raises(NotmeError):
        config.parse(changed(change))


def test_score_combines_question_groups():
    rule = config.Rule("r", any={"a": Q, "b": Q}, all={"c": Q}, unless={"d": Q})
    assert rule.score({"a": 0.2, "b": 0.9, "c": 0.8, "d": 0.0}) == 0.8
    assert rule.score({"a": 0.2, "b": 0.9, "c": 0.8, "d": 0.75}) == 0.25


def test_secret_sources(tmp_path, monkeypatch):
    monkeypatch.setenv("NOTME_TEST", "one\n")
    (tmp_path / "s").write_text("two\n")
    assert config.Secret.parse({"env": "NOTME_TEST"}, "k").read() == "one"
    assert config.Secret.parse({"file": str(tmp_path / "s")}, "k").read() == "two"
    assert config.Secret.parse({"command": ["echo", "three"]}, "k").read() == "three"
    with pytest.raises(NotmeError):
        config.Secret.parse({"command": ["false"]}, "k").read()


def test_private_files_are_owner_only(tmp_path):
    path = tmp_path / "deep" / "file"
    config.write_private(path, "x")
    assert path.stat().st_mode & 0o777 == 0o600


def test_a_rule_needs_senders_or_a_question():
    def without_questions(raw, **extra):
        raw["mailbox"][0]["rule"][0].pop("any")
        raw["mailbox"][0]["rule"][0].update(extra)

    senders = ["a@example.net"]
    config.parse(changed(lambda c: without_questions(c, senders=senders)))
    with pytest.raises(NotmeError):
        config.parse(
            changed(lambda c: without_questions(c, senders=senders, unless={"x": "Is it?"}))
        )
