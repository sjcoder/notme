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
