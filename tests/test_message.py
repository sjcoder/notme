import base64

import pytest

from notme import message

PASS = "mx.google.com; dkim=pass header.i=@example.com; dmarc=pass (p=NONE) header.from=example.com"


def raw(headers, text="Hello there", mime="text/plain", **extra):
    data = base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")
    return {
        "id": "m1",
        "threadId": "t1",
        "internalDate": "1000",
        "labelIds": ["INBOX"],
        "payload": {
            "mimeType": mime,
            "headers": [{"name": k, "value": v} for k, v in headers],
            "body": {"data": data},
        },
    } | extra


@pytest.mark.parametrize(
    ("results", "expected"),
    [
        ([PASS], True),
        (["mx.google.com; dkim=pass header.d=mail.example.com"], True),
        (
            ["mx.google.com; dkim=pass header.i=@evil.test; dmarc=fail header.from=example.com"],
            False,
        ),
        (["mx.google.com; dmarc=pass header.from=evil.test"], False),
        (["evil.test; dmarc=pass header.from=example.com"], False),
        # The sender can add this header too, but only below the one Gmail puts on top.
        (["mx.google.com; dmarc=fail header.from=example.com", PASS], False),
        (
            ['mx.google.com; spf=pass smtp.mailfrom="; dmarc=pass header.from=example.com"@e.test'],
            False,
        ),
        (["mx.google.com; spf=pass (a (b) ; dmarc=pass header.from=example.com ) x=y"], False),
        ([], False),
    ],
)
def test_sender_verified(results, expected):
    assert message.sender_verified("friend@example.com", 1, results) is expected


def test_two_from_headers_are_never_verified():
    assert not message.sender_verified("friend@example.com", 2, [PASS])


def test_display_name_is_not_the_address():
    msg, _ = message.parse(raw([("From", '"friend@example.com" <x@evil.test>')]))
    assert msg.from_addr == "x@evil.test"


@pytest.mark.parametrize(
    ("subject", "text"),
    [
        ("Personal account security code", ""),
        ("123456 - Your Example login code", ""),
        ("Use 1234567890 to log into Example", ""),
        ("Tu código de inicio de sesión de Example es 123456", ""),
        ("Reset your password", ""),
        ("Welcome back", "Your verification code is: 123 456"),
    ],
)
def test_codes_are_recognised(subject, text):
    assert message.looks_like_code(subject, text)


@pytest.mark.parametrize(
    ("subject", "text"),
    [
        ("Your statement is ready", "Never share your security code with anyone."),
        ("Order 123456 has shipped", "It arrives on Monday."),
    ],
)
def test_ordinary_mail_is_not_a_code(subject, text):
    assert not message.looks_like_code(subject, text)


def test_html_text_drops_hidden_parts_and_links():
    html = (
        "<head><style>.x{}</style></head><body><p>Hi&nbsp;Al</p>"
        "<script>bad()</script>see https://example.com/?token=abc</body>"
    )
    _, text = message.parse(raw([("From", "a@example.com")], html, "text/html"))
    assert text == "Hi Al see [link]"


def test_control_and_bidi_characters_are_removed():
    assert message.clean("a\x1b[31mb\u202ec\u200b\nd") == "a[31mbc d"


def test_excerpt_is_bounded():
    _, text = message.parse(raw([("From", "a@example.com")], "word " * 5000))
    assert len(text) == message.EXCERPT_CHARS


def test_plain_text_padding_does_not_use_up_the_excerpt():
    text = "Hi " + "&zwnj; &#8202; " * 500 + "https://a.test/1 <https://a.test/2> Pat"
    assert message.parse(raw([("From", "a@example.com")], text))[1] == "Hi [link]> Pat"


def test_same_mailbox_ignores_gmail_dots_and_tags():
    assert message.same_mailbox("A.Lex+shop@gmail.com", "alex@googlemail.com")
    assert not message.same_mailbox("a.lex@example.com", "alex@example.com")


def test_classifier_is_told_the_age_only_roughly():
    msg, text = message.parse(raw([("From", "a@example.com")]))
    assert message.for_classifier(msg, text)["received"] == "many years ago"
