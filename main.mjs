// Fastest Log Secret Redactor: Mask PII & Keys
//
// Reads the single log file in /input, masks API keys, email addresses and
// 16-digit card numbers (in exactly that order), and writes the result to
// /output with the same base name and a .out extension.
//
// The file is read and written as latin1, which maps bytes 0-255 one-to-one
// onto code points 0-255. Every pattern below matches ASCII characters only,
// and bytes >= 0x80 are neither in any character class nor word characters
// for \b, so the matches are exactly the ones the same regexes would find in
// the UTF-8 decoding of the log, while every non-sensitive byte — including
// multi-byte UTF-8 sequences — round-trips unchanged. As a bonus the string
// stays one-byte internally, which keeps the regex engine on its fast path.
//
// The three passes must stay separate and in this order: a later pass sees
// (and may match inside) the placeholders an earlier pass wrote.

import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

const name = readdirSync('/input').find((entry) => entry.endsWith('.in'));

// Two patterns are spelled in a cheaper but equivalent form: [sp]k|mfk is
// sk|pk|mfk (the alternatives start with distinct letters, so no position
// can match two of them), and the card pattern is the brief's
// \b(?:\d{4}[- ]?){3}\d{4}\b with the counted repeat unrolled.
//
// Each pass is guarded by a cheap necessary condition checked on the
// string as the previous pass left it: a key cannot match without an
// sk_/pk_/mfk_ prefix, so when the prefix search fails the full replace
// (which would scan the whole log, backtracking over every long token)
// is skipped outright. When a prefix is present the search stops at the
// first one, so the guard costs almost nothing. The guard can only skip
// a pass that would have matched nothing, so the output is unchanged.
let redacted = readFileSync(`/input/${name}`, 'latin1');
if (/[sp]k_|mfk_/.test(redacted)) {
  redacted = redacted.replace(/(?:[sp]k|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]');
}
// Same guard for email: no '@' anywhere means no address can match, and
// skipping the pass avoids its worst case — at every position inside a
// long alphanumeric token the local-part class greedily consumes the rest
// of the token and backtracks looking for an '@' that never comes.
if (redacted.includes('@')) {
  redacted = redacted.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[EMAIL]');
}
// And for cards: four consecutive digits are necessary, and the search
// stops at the first run (a log's opening timestamp usually qualifies),
// so this only ever skips a pass that could not have matched.
if (/\d{4}/.test(redacted)) {
  redacted = redacted.replace(/\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g, '[CARD]');
}

writeFileSync(`/output/${name.replace(/\.in$/, '.out')}`, redacted, 'latin1');
