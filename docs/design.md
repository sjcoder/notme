# Design

## Goals

- Clean several mailboxes, each with its own owner profile and rules.
- Rules are plain English in a config file, not code.
- Run by hand, on a timer, or by an AI agent.
- Safe to publish: nothing personal in the repo.

## Pipeline

1. **Fetch** messages not yet judged.
2. **Protect, locally.** Skip people the owner has written to, conversations they took part in,
   starred mail, allowlisted addresses, and login or security codes. Protected mail is never sent to the classifier
   and always beats a rule.
3. **Judge** the rest with Jev: sender, recipient headers, subject, the first 1,500
   characters of text with links removed, and the owner profile.
4. **Act** by confidence. Above the threshold, label and archive. In the uncertain middle,
   leave in the inbox and add to a review queue. Below it, do nothing.
5. **Record** every verdict and action so a run can be explained and undone.

## Safety rules

- Dry run is the default. Changing a mailbox needs an explicit flag.
- Never delete permanently. Rules only label and archive, except that a rule which is just a list
  of senders may use the Trash. A classifier answer alone never puts mail there.
- `trash` is a separate, explicit step for chosen rules. It skips mail the owner starred, moved
  back or claimed, and mail from people they know. `undo` works until Gmail empties the Trash.
- `undo` restores exactly the labels a run changed.
- A known address counts only if the message passes DMARC or aligned DKIM, because the From
  header can be forged. If it fails, the message goes to review and is never acted on.
- Login is read-only until `--allow-changes`, so a dry run cannot change mail even with a bug.
- Login codes are never sent to the classifier. `old_codes_days` archives them once they have
  long expired, unless they come from somebody the owner knows.
- Mail that also went to somebody the owner knows is protected. A `direct_only` question is not
  enough to act on unless the message was sent straight to the owner, because greeting another
  person is normal in a group conversation.
- A message whose change was undone is protected from later runs.
- Any classifier error or invalid answer means "leave it alone".
- Never click links, load remote images or reply.
- Unsubscribe only when the owner asks, only by RFC 8058 one-click, only when an accepted DKIM
  signature covers the address, and never to a private network address or through a redirect.
- Unsubscribe only from senders that look honest: Jev must be sure about each of their newest
  messages. Anything else would confirm to a spammer that the address is read.
- Email is untrusted input. Agent-facing output never includes bodies, and marks sender and
  subject as untrusted text.

## Configuration

See [config.example.toml](../config.example.toml). A rule groups questions under `any`, `all`
and `unless`, and its score is `min(highest any, lowest all, 1 - highest unless)`. The first rule
sure enough to act wins. A rule with `action = "report"` only takes notes, which is how to try a
new idea on real mail.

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
- Explicit yes and no criteria are the fix for a question it reads too literally.
- `jev-latest` pointed to 1.14.0 and `jev-preview` to 1.16.0, so an alias is not a safe default.
- Extra questions in one request add only their own few tokens, so trial rules are nearly free.
- Dates and numbers are weak spots. Compare them in code.
- $0.042 per million input tokens from 2027-01-01, output free. Around $0.60 per 10,000
  messages at 1,500 tokens each.
- Retry 429, 529 and other 5xx responses with backoff, honouring `retry-after`.

## Gmail notes

- Scope `gmail.readonly` for dry runs. `gmail.modify`: covers labels, archive and Trash, not permanent deletion.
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
