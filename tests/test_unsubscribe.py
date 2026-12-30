from dataclasses import replace

import httpx
import pytest

from notme import config, message, unsubscribe
from notme.jev import Jev
from notme.store import Store

HEADERS = {
    "From": "shop@example.net",
    "Authentication-Results": "mx.google.com; dkim=pass header.i=@example.net",
    "DKIM-Signature": "v=1; d=example.net; h=From:List-Unsubscribe:\r\n List-Unsubscribe-Post; b=x",
    "List-Unsubscribe": "<mailto:x@example.net>, <https://example.net/u?id=1>",
    "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
}


def raw(**changes):
    headers = {**HEADERS, **{k.replace("_", "-"): v for k, v in changes.items()}}
    pairs = [{"name": k, "value": v} for k, v in headers.items() if v is not None]
    return {"id": "m", "threadId": "t", "internalDate": "5", "payload": {"headers": pairs}}


def test_one_click_url_is_found():
    assert message.one_click_unsubscribe(raw()) == "https://example.net/u?id=1"


@pytest.mark.parametrize(
    "changes",
    [
        {"List_Unsubscribe_Post": None},
        {"List_Unsubscribe": "<http://example.net/u>"},
        {"DKIM_Signature": "v=1; d=example.net; h=From:List-Unsubscribe; b=x"},
        {"DKIM_Signature": "v=1; d=evil.test; h=List-Unsubscribe:List-Unsubscribe-Post; b=x"},
        {"Authentication_Results": "mx.google.com; dkim=fail header.i=@example.net"},
    ],
)
def test_anything_less_is_refused(changes):
    assert message.one_click_unsubscribe(raw(**changes)) is None


@pytest.mark.parametrize(
    "url",
    [
        "https://127.0.0.1/u",
        "https://localhost/u",
        "https://192.168.1.1/u",
        "https://[::1]/u",
        "https://8.8.8.8:8443/u",
        "http://8.8.8.8/u",
    ],
)
def test_private_addresses_are_refused(url):
    assert not unsubscribe.is_public(url)
    assert unsubscribe.is_public("https://8.8.8.8/u")


class OneMessage:
    def get(self, message_id):
        return raw()


BOX = config.Mailbox("me@example.com", "Me", frozenset({"pal@example.net"}), ())


@pytest.fixture
def world():
    """Returns a function that unsubscribes, and the list of requests it sent."""
    posted = []
    store = Store(":memory:")
    store.save_message(BOX.address, message.parse(raw())[0])

    def run(send, status=200, genuine=0.95, scam=0.05, box=BOX):
        def website(request):
            posted.append((str(request.url), request.content))
            return httpx.Response(status, headers={"location": "https://example.net/other"})

        def typesafe(request):
            answers = {"genuine": {"noul": genuine}, "scam": {"noul": scam}}
            return httpx.Response(200, json={"model": "jev-1.16.0", "answers": answers})

        jev = Jev("k", "jev-1.16.0", httpx.MockTransport(typesafe), sleep=lambda _: None)
        web = httpx.MockTransport(website)
        senders = ["shop@example.net"]
        found = unsubscribe.run(OneMessage(), jev, store, box, senders, send, web, lambda _: True)
        return found["shop@example.net"]

    return run, posted


@pytest.mark.parametrize(
    ("status", "expected"),
    [(200, "unsubscribed"), (302, "failed: HTTP 302"), (500, "failed: HTTP 500")],
)
def test_sends_once_and_only_when_told(world, status, expected):
    run, posted = world
    assert run(False) == "can unsubscribe"
    assert posted == []
    assert run(True, status) == expected
    assert posted == [("https://example.net/u?id=1", b"List-Unsubscribe=One-Click")]
    if status == 200:
        assert run(True) == "already unsubscribed"
        assert len(posted) == 1


@pytest.mark.parametrize(
    "doubt",
    [
        {"scam": 0.3},
        {"genuine": 0.7},
        {"box": replace(BOX, protect=frozenset({"shop@example.net"}))},
    ],
)
def test_doubtful_or_known_senders_get_no_signal(world, doubt):
    run, posted = world
    assert run(True, **doubt).startswith("refused")
    assert posted == []
