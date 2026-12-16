# Fastest Log Secret Redactor: Mask PII & Keys

[![make.fun · u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/Arjuna2510/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/Arjuna2510/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Entry for the make.fun bounty
`u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f`.

`main.ts` (Node.js 22, standard library only) reads the single input
file from `MAKEFUN_INPUT_DIR` (fallback `/input`) and writes the
sanitized text to the matching `.out` file in `MAKEFUN_OUTPUT_DIR`
(fallback `/output`). It applies the brief's three replacements in
order — API keys to `[KEY]`, emails to `[EMAIL]`, 16-digit card
sequences to `[CARD]` — each pass seeing the text the previous pass
wrote, and leaves every other byte untouched.

How it is fast:

- The file is read and written as latin1, one character per byte.
  Every character the three patterns name is ASCII, and every byte
  from 128 up is a non-word character outside all three character
  classes, exactly like the non-ASCII UTF-8 characters those bytes
  form. So the output bytes are identical to working on the decoded
  text, with no decode/re-encode cost and no risk of cutting a
  multi-byte character.
- Keys are anchored on `k_` (all of `sk_`, `pk_`, `mfk_` contain it),
  found with `indexOf`; the preceding characters decide the match
  start and a 256-entry flag table classifies the body run.
- Emails are anchored on `@`. As a regex this pattern dominates the
  running time: the local part is tried at every word character and
  backtracks when no `@` follows, quadratic in word length. For each
  `@` there is exactly one candidate match — the maximal local run
  ending at it — and the greedy domain part settles on the last dot
  in the domain run that has a domain character before it and two
  letters after it. Scanning `@` left to right and resuming after
  each match reproduces the regex's leftmost, non-overlapping
  matches in linear time.
- Cards keep a regex with `\d{4}` unrolled to `\d\d\d\d`; a match's
  extent at any start is forced, so it matches the same spans as
  `\b(?:\d{4}[- ]?){3}\d{4}\b`.

Correctness was checked byte-for-byte against the brief's three
`replace` calls on the public examples and on randomized fuzz inputs
built from near-miss fragments (keys inside words and emails, emails
followed by cards, second `@`, five card groups, non-ASCII next to
matches, random bytes).
