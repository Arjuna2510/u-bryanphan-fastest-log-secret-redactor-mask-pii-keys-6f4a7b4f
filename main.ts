// Fastest Log Secret Redactor: Mask PII & Keys (make.fun entry).
//
// The brief is three sequential whole-text replacements, in this order:
//   1. /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g            -> [KEY]
//   2. /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   3. /\b(?:\d{4}[- ]?){3}\d{4}\b/g                -> [CARD]
// Each pass sees the text the previous pass wrote, so the passes stay
// sequential and separate here; only how each pass finds its matches is
// optimized. The email pattern is the expensive one as a regex: its local
// part is tried at every word character and backtracks when no '@'
// follows, which is quadratic in word length. Anchoring that pass on '@'
// (found with indexOf) makes it linear. Keys are anchored on 'k_' the
// same way. Cards keep a regex, with \d{4} unrolled to \d\d\d\d.
//
// The file is read and written as latin1, so one character is one byte.
// Every character any pattern names is ASCII, and every byte >= 128 is
// a non-word character outside all three classes, exactly like the
// non-ASCII characters those bytes form in UTF-8. So the result is the
// same bytes as working on the decoded text, without paying to decode
// and re-encode, and non-ASCII bytes pass through untouched.
//
// Character-class flags, one byte per latin1 code point:
//   1 = email local part [A-Za-z0-9._%+-]
//   2 = email domain     [A-Za-z0-9.-]
//   4 = letter           [A-Za-z]
//   8 = key body         [A-Za-z0-9_-]
import { readFileSync, writeFileSync, readdirSync } from 'node:fs';

const T = new Uint8Array(256);
for (let i = 48; i < 58; i++) T[i] = 11; // 0-9: local + domain + key
for (let i = 65; i < 91; i++) T[i] = 15; // A-Z: local + domain + letter + key
for (let i = 97; i < 123; i++) T[i] = 15; // a-z
T[46] = 3; // '.' local + domain
T[45] = 11; // '-' local + domain + key
T[95] = 9; // '_' local + key
T[37] = 1; // '%' local
T[43] = 1; // '+' local

// Pass 1: keys. Every match contains 'k_' (sk_, pk_ and mfk_ all do), so
// indexOf('k_') enumerates every candidate. The character before it
// decides the start: 's'/'p' start one back, 'mf' starts two back,
// anything else is no match. A candidate matches iff at least 12 key
// characters follow the underscore, and then it takes all of them
// (the {12,} is greedy). After a match the search resumes right after
// it, as a global regex does. After a failed candidate whose body run
// is shorter than 12, any 'k_' inside that run has an even shorter body
// after it, so the search may jump to the end of the run.
function keys(s) {
  const n = s.length;
  // Parts array + join: repeated string concatenation copies the whole
  // prefix per match, which is quadratic on match-dense logs.
  let parts = null;
  let last = 0;
  let pos = 0;
  let from = 0;
  let at;
  while ((at = s.indexOf('k_', from)) !== -1) {
    let start = -1;
    const p = s.charCodeAt(at - 1);
    if (p === 115 || p === 112) start = at - 1; // sk_ / pk_
    else if (p === 102 && s.charCodeAt(at - 2) === 109) start = at - 2; // mfk_
    if (start < pos) {
      from = at + 2;
      continue;
    }
    let end = at + 2;
    while (end < n && (T[s.charCodeAt(end)] & 8)) end++;
    if (end - at < 14) {
      // Fewer than 12 body characters after the underscore.
      from = end > at + 2 ? end : at + 2;
      continue;
    }
    if (parts === null) parts = [];
    parts.push(s.slice(last, start), '[KEY]');
    last = end;
    pos = end;
    from = end;
  }
  if (parts === null) return s;
  parts.push(s.slice(last));
  return parts.join('');
}

// Pass 2: emails. For a start position, the local part must run exactly
// up to an '@' (a shorter local part would be followed by a local
// character, not '@'), so each '@' has exactly one possible match: the
// maximal local run ending at it, if the domain after it matches. '@'
// positions in increasing order give match starts in increasing order
// (local runs are separated by the '@' itself), so scanning '@' left to
// right and resuming after each match reproduces the regex's leftmost,
// non-overlapping matches. The local run is bounded below by the end of
// the previous match, where the regex search resumes.
//
// Domain: [A-Za-z0-9.-]+\.[A-Za-z]{2,} with a greedy first part. The
// regex tries the longest domain part first, so it settles on the last
// dot in the maximal domain run that has at least one domain character
// before it (the '+' before the dot) and at least two letters after it;
// the letter part then takes every consecutive letter.
function emails(s) {
  const n = s.length;
  let parts = null; // parts + join, as in keys()
  let last = 0;
  let pos = 0;
  let from = 0;
  let at;
  while ((at = s.indexOf('@', from)) !== -1) {
    let start = at;
    while (start > pos && (T[s.charCodeAt(start - 1)] & 1)) start--;
    if (start === at) {
      from = at + 1;
      continue;
    }
    let r = at + 1;
    let dot = -1;
    while (r < n) {
      const c = s.charCodeAt(r);
      if (!(T[c] & 2)) break;
      if (
        c === 46 &&
        r >= at + 2 &&
        (T[s.charCodeAt(r + 1) | 0] & 4) &&
        (T[s.charCodeAt(r + 2) | 0] & 4)
      ) {
        dot = r;
      }
      r++;
    }
    if (dot === -1) {
      // No '@' hides inside the domain run (it is not a domain
      // character), so the next candidate is at or after r.
      from = r;
      continue;
    }
    let end = dot + 3;
    while (end < n && (T[s.charCodeAt(end)] & 4)) end++;
    if (parts === null) parts = [];
    parts.push(s.slice(last, start), '[EMAIL]');
    last = end;
    pos = end;
    from = end;
  }
  if (parts === null) return s;
  parts.push(s.slice(last));
  return parts.join('');
}

// Pass 3: cards. \d\d\d\d is \d{4}; the three gaps are each empty or a
// single '-' or space, exactly as (?:\d{4}[- ]?){3}\d{4} allows. The
// extent of a match at any start is forced (digit groups are fixed
// width and a gap character is not a digit), so this matches the same
// spans as the brief's pattern.
function redact(s) {
  return emails(keys(s)).replace(
    /\b\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d[- ]?\d\d\d\d\b/g,
    '[CARD]',
  );
}

// --- io ---
const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const name = readdirSync(inDir)[0];
const text = readFileSync(inDir + '/' + name, 'latin1');
const outName = name.endsWith('.in') ? name.slice(0, -3) + '.out' : name + '.out';
writeFileSync(outDir + '/' + outName, redact(text), 'latin1');
