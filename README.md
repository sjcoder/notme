<img src="src/notme/favicon.svg" width="72" alt="">

# notme

Cleans up mail that was meant for somebody else.

## Why this exists

I've had it.

Years ago I got a nice, short Gmail address. I was very pleased with myself.

It turns out that everyone in the world with a similar name believes it's theirs. They give it
to their bank. They give it to their dentist. They give it to the man selling them a boat. They
have never once received a reply, and this has not slowed them down at all.

So I get their invoices, their appointment reminders and their traffic fines. People I've never
met are disappointed that I missed the meeting. Much of it is in languages I can't read, so I
can't even enjoy the gossip.

Here's what makes it maddening: **it isn't spam.** These are real businesses writing to a real
customer who typed the wrong address. Spam filters wave it through. Unsubscribing takes
one sender off a list that never stops growing. Filtering by language buries real mail. Writing
back "wrong person!" is a full-time job, and I already have one of those.

Every filter asks "is this junk?" The question I need answered is **"is this for me?"**

So now a robot asks it, about every message, forever. I'm done being everybody's inbox.

## How it works

1. **Protects your real mail first, on your machine.** People you've written to, conversations
   you're in, starred mail, your allowlist, and login codes are left alone and never sent
   anywhere.
2. **Asks about the rest.** [TypeSafe Jev](https://docs.typesafe.ai) answers plain-English
   yes/no questions that you write, each with a probability. It sees the sender, recipient,
   subject and the first 1,500 characters, with links removed.
3. **Acts only when it's sure.** Confident matches get a label and leave the inbox. Unsure ones
   stay put and are listed for you.
4. **Can take it back.** `notme undo` restores exactly what a run changed.

It never deletes, replies or opens links. Scans are dry runs unless you say otherwise.

## Setup

You need [uv](https://docs.astral.sh/uv/), a TypeSafe API key, and a Google Cloud OAuth client of
type "Desktop app" in a project with the Gmail API enabled.

```sh
uv tool install git+https://github.com/sjcoder/notme
mkdir -p ~/.config/notme
curl -o ~/.config/notme/config.toml \
  https://raw.githubusercontent.com/sjcoder/notme/master/config.example.toml
```

Edit the config, then:

```sh
notme login you@gmail.com                  # read-only: it can't change anything
notme scan --limit 500                     # dry run
notme report                               # writes a private HTML report
notme correct 12 31 --mine                 # tell it what it got wrong
```

When you trust it:

```sh
notme login you@gmail.com --allow-changes
notme apply 1                              # do exactly what run 1 said
notme apply 1 --rule not-me                # or only one rule's part of it
notme undo 1                               # changed your mind
notme scan --apply                         # scan and act in one go
notme scan --all                           # the whole inbox, not just the newest 500
```

Google expires logins after 7 days while an OAuth app's publishing status is "Testing", so
publish the app to production for unattended use.

To stop mail at its source, `notme unsubscribe` lists which of a run's senders offer the standard
one-click unsubscribe, and `notme unsubscribe news@example.net --send` uses it. It
refuses unless the sender is verified and its mail looks honest, because unsubscribing from a
spammer only tells them somebody is home.

Archived junk still turns up in searches. `notme trash --rule scam` counts what a rule has
archived, and adding `--go` moves it to the Trash. Gmail empties that after 30 days; until then
`notme undo` can bring it back.

## Rules

Rules live in [your config](config.example.toml), in plain English:

```toml
[[mailbox.rule]]
name = "recruiters"
ask = "Is `email` an unsolicited message from a recruiter?"
action = "report"     # try it out; then "label" or "archive"
```

## For agents

`scan`, `report`, `apply`, `undo`, `unsubscribe` and `runs` accept `--json`. That output never includes message
text, and fields written by strangers end in `_untrusted`.

## Privacy

Config lives in `~/.config/notme`; logins, history and reports live in `~/.local/state/notme`,
readable only by you. Message bodies aren't stored, apart from a 200-character snippet for the
report. Mail that isn't protected is sent to TypeSafe to be judged, so read
[their terms](https://docs.typesafe.ai/legal) first.

The design and safety rules are in [docs/design.md](docs/design.md).
