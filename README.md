# Fastest Log Secret Redactor: Mask PII & Keys

[![make.fun](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/ponorogo/log-secret-redactor/rank.svg)](https://make.fun/)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/ponorogo/log-secret-redactor/reward.svg)](https://make.fun/)

Entry for the make.fun bounty "Fastest Log Secret Redactor: Mask PII & Keys":
scrub API keys, email addresses and 16-digit card numbers from a raw log
stream in pure Node, byte-for-byte exact, with the least CPU time.

## How it works

`main.mjs` (loaded by the one-line `main.ts` entrypoint make.fun runs)
reads the single `/input/<id>.in` log and writes `/output/<id>.out`,
applying three replacements in the exact order the brief specifies:

1. API tokens `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` → `[KEY]`
2. Email addresses `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` → `[EMAIL]`
3. Card numbers `/\b(?:\d{4}[- ]?){3}\d{4}\b/g` → `[CARD]`

The passes stay separate and in order, because a later pass must see the
placeholders an earlier pass wrote. Two patterns are spelled in a cheaper
equivalent form in the code (`[sp]k|mfk` for `sk|pk|mfk`, and the card
pattern's counted repeat unrolled); both match exactly the same text.

The one real trick is the encoding: the file is read and written as
**latin1**, which maps bytes 0–255 one-to-one onto code points 0–255.
Every pattern matches ASCII characters only, and bytes ≥ 0x80 belong to no
character class and are not word characters for `\b`, so the matches are
exactly the ones the same regexes find in the UTF-8 decoding of the log —
while every non-sensitive byte, including multi-byte UTF-8 sequences,
round-trips unchanged. The string also stays one-byte internally, which
keeps V8's regex engine on its fast path instead of widening the whole
multi-megabyte log to two-byte characters because of a few emoji.

Each pass is guarded by a cheap necessary condition (an `sk_`/`pk_`/`mfk_`
prefix, an `@`, four consecutive digits) checked on the text as the
previous pass left it. A guard can only skip a pass that would have matched
nothing — which is exactly the expensive case, since the email pattern
backtracks over every long token hunting for an `@` that never comes — and
when the condition holds the search stops at its first hit, so the guard
itself costs almost nothing.

No streaming, no line splitting, no hand-written scanner: one synchronous
read, up to three native regex passes over the whole text, one synchronous write.
That is deliberately the leanest shape that is still obviously correct —
the kit's own measurements put the plain three-`replace` reference ahead
of exec-and-rebuild, per-line skipping and a hand-written byte scanner.

## License

MIT — see [LICENSE](LICENSE).
