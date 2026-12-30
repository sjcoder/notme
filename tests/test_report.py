from notme import report
from notme.message import Message
from notme.store import Verdict


def test_report_escapes_what_strangers_wrote():
    msg = Message(
        "m",
        "t",
        "a@example.net",
        "<img src=x>",
        "",
        "<script>1</script>",
        0,
        "<b>",
        True,
        False,
        (),
    )
    page = report.render("me@example.com", 1, [Verdict("m", "act", "why")], {"m": msg}, {"m": True})
    assert "<script" not in page and "<img" not in page
    assert "You: mine" in page


def test_big_senders_are_shortened():
    msg = Message("m", "t", "a@example.net", "A", "", "S", 0, "", True, False, ())
    many = [Verdict("m", "act", "why", n=n) for n in range(100)]
    page = report.render("me@example.com", 1, many, {"m": msg}, {})
    assert "and 75 more" in page
