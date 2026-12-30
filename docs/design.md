# Design

## Goals

- Clean several mailboxes, each with its own owner profile and rules.
- Rules are plain English in a config file, not code.
- Run by hand, on a timer, or by an AI agent.
- Safe to publish: nothing personal in the repo.

## Pipeline

1. **Fetch** messages not yet judged.
2. **Protect, locally.** Skip people the owner has written to, contacts, allowlisted
   addresses, and login or security codes. Protected mail is never sent to the classifier
   and always beats a rule.
3. **Judge** the rest with Jev: sender, recipient headers, subject, the first ~1,500
   characters of text, and the owner profile.
4. **Act** by confidence. Above the threshold, label and archive. In the uncertain middle,
   leave in the inbox and add to a review queue. Below it, do nothing.
5. **Record** every verdict and action so a run can be explained and undone.

## Safety rules

- Dry run is the default. Changing a mailbox needs an explicit flag.
- Never delete permanently. The first version only labels and archives.
- Moving old, already-labelled mail to Trash after N days comes later, off by default.
- `undo` restores exactly the labels a run changed.
- An allowlisted address counts only if the message passes DMARC or aligned DKIM, because
  the From header can be forged.
- Any classifier error or invalid answer means "leave it alone".
- Never unsubscribe, click links, load remote images or reply.
- Email is untrusted input. Agent-facing output never includes bodies, and marks sender and
  subject as untrusted text.

## Configuration

```toml
[[mailbox]]
address = "alex@example.com"
profile = "Alex Example, in Ohio. Reads English only."
protect = ["friend@example.com"]

[[mailbox.rule]]
name = "not-me"
ask = "Is this message meant for a different person than the owner?"
act_above = 0.90
review_above = 0.60
action = "archive"
```

Real config, tokens and history live under the XDG config and state directories with
owner-only permissions. Secrets can come from an environment variable, a file, or a command
such as `op read`, so an unattended machine does not need an interactive unlock.

## Jev notes

Checked against the vendor docs on 2026-12-30.

- `POST https://api.typesafe.ai/v1/systemone`. A yes/no question is a `noul`, answered with a
  probability from 0 to 1. Many questions can share one request.
- Pin an exact model (`jev-1.16.0`) and recheck thresholds before changing it.
- Jev reads questions literally. Prefer several narrow questions combined in code, such as
  "is it written mainly in a language the owner doesn't read?" and "does it address someone
  by a different name?", over one broad question.
- Dates and numbers are weak spots. Compare them in code.
- $0.042 per million input tokens from 2027-01-01, output free. Around $0.60 per 10,000
  messages at 1,500 tokens each.
- Retry 429, 529 and other 5xx responses with backoff, honouring `retry-after`.

## Gmail notes

- Scope `gmail.modify`: covers labels, archive and Trash, not permanent deletion.
- An OAuth app left in "Testing" issues refresh tokens that expire after 7 days, so it must
  be published to production for unattended use.
- Gmail ignores dots in the local part. The exact address in the `To` or `Delivered-To`
  header can be a cheap hint that a stranger typed it.

## Milestones

1. Read-only dry run over about 500 real messages, with a private local report to review.
2. Tune questions and thresholds from the owner's corrections.
3. Label and archive, with `undo`.
4. Timer and agent-friendly JSON output, then a second machine and more mailboxes.
5. Optional move to Trash after N days.
