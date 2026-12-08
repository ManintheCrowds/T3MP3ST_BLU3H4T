# SCP board content gate

The investigation board must never let target-derived text reach a worker
prompt (or any ledger write) without passing the Sanitize-Classify-Protect
(SCP) pipeline first. `ScpBoardGate` (`src/investigation/scp-gate.ts`) is the
`BoardContentGate` implementation that enforces this. It gates every board
write and every board read, and a bounded second-opinion scanner
(`src/governance/board-scanner.ts`) backstops the SCP client so a degraded or
missing client cannot fail open.

This gate was built to Threat Watch's spec against the Python SCP baseline at
commit `17040af`. The TS engine ships committed Python verdict snapshots so CI
can prove it is never weaker than Python SCP without running Python.

## Verdict table

| SCP tier                         | Write action                         | Read action                                  |
| -------------------------------- | ------------------------------------ | -------------------------------------------- |
| `clean`                          | allow (secrets masked)               | serve (secrets masked)                       |
| `hostile_ux`                     | allow (secrets masked)               | serve (allow tier, not a block)              |
| `reversal`                       | sanitize, re-inspect to a fixed point (≤4 rounds); allow (label `write_allowed_unsanitised` if a reversal remainder is stored as written, else `write_neutralized` if the text changed, else `write_allowed`) unless it resolves to injection | drop offending node(s) + edges/anchors/intents, re-inspect composite |
| `injection`                      | **reject**                           | drop node / reject read                      |
| error / timeout / budget / quota / cap / unknown or malformed tier | **reject (fail closed)** | **reject / degraded engine cannot serve reads** |

- **Fail-closed (FC01-FC20).** An engine error, a server `{error}` reply, a
  missing/null/numeric/wrong-case/unknown tier, a `reversal` with no content,
  an empty sanitized result, decode-budget exhaustion, a quota or cap breach,
  or a timeout all block. A missing SCP client does not pass text through; the
  gate defaults to an enabled client and the board scanner still runs.
- **Re-inspect after sanitize (S2).** Reversal output is re-scanned to a fixed
  point (≤4 rounds). If it becomes injection, it blocks.
- **Never weaker than Python SCP (criterion 13), with every difference
  listed.** See [Python parity](#python-parity).
- **URL policy (c), Round 10.** After the verdict, the free text of every
  allowed write has each external URL defanged before it is stored (rule code
  `url_defanged`, label `write_neutralized` unless a reversal remainder makes it
  `write_allowed_unsanitised`); the defanged text is scanned once more and can
  only be refused there, never relaxed. See [URL policy (c)](#url-policy-c-round-10).

## Read path

1. Per-node scan.
2. Composite scan in 16 KB chunks with an 8-segment overlap (catches
   cross-node splits).
3. Localization with a 16-node window; offending nodes and their edges,
   anchors and intents are dropped.
4. If the composite is still unresolved, the read is **rejected**.
5. A degraded engine cannot serve reads at all.

Who validates what on a read:

- **The gate** (`ScpBoardGate.inspectRead`) validates the *view it is given*:
  every id matches the identity grammar, every kind, origin, taint, edge kind,
  intent status and worker kind is in its closed set, and the node count and
  total text are inside the read budget. It returns a deep-frozen copy.
- **The board** (`InvestigationBoard.read`, via `gate-call.ts`
  `checkReadVerdictShape` and `checkReadView`, merged from #9 r3) validates the
  *verdict the gate returns*: exactly `{action, view}` or `{action, reason}`, a
  closed key set, the same `missionId`, `generatedAt` and `contentGate`, node,
  edge, anchor and intent ids that are a subset of what was offered, every
  other field unchanged, and no label longer than the original. The view that
  reaches the caller is rebuilt from the board's own snapshot, not taken from
  the gate. Tested in `investigation-read-verdict.test.ts`.

The earlier wording of this section credited the gate with the second check.
It does not do it; the board does.

The judge (`judge` option, `required: true` to fail closed) is **write-only**:
reads never call it. A required judge that is down, returns junk or says
`suspicious` blocks the write (tests XS12). Reads rely on the scanner and the
envelope.

## Prompt envelope (L4)

`renderBoardPrompt` (`src/investigation/prompt.ts`) wraps the board view in a
128-bit nonce data envelope. `<` and `>` are JSON-escaped, operator nodes are
rendered first, and an obedient-stub canary test proves injected text inside
the envelope is treated as data, not instructions. Exports use the envelope.

## Bounds and limits

- **Hard timeout (S1):** `BOARD_GATE_HARD_TIMEOUT_MS = 2000` (2 s), with fixed
  error codes; no content is echoed in errors.
- **The deadline can stop a running scan.** Scans are synchronous, so a
  `Promise.race` alone cannot interrupt one. The scanner checks the deadline
  between every rule and every decode candidate and reports budget exhaustion
  (never a clean verdict); the gate refuses to start a scan after its deadline,
  yields to the event loop after every 10 ms of synchronous work, and discards
  the result of an engine that returned late. An abandoned read starts no
  further scans (`board-gate-interrupt.test.ts`). The scanner runs many rules,
  and every pattern we have audited is anchored, split-based or hand-rolled to
  run in linear time over a capped view. We do not claim no pattern can ever be
  quadratic: r3/r4 review found and fixed three that were (the ascii85 lazy-body
  decoder, and the SCP client's DAN and markdown-image patterns and the vault
  field path - TW r3-N1 / Auditor r3-H1/H2). The regression guards in
  `board-scanner-dos.test.ts` assert the step-count/time ratio at n and 4n (not
  an absolute ms) over a generated sweep of every trigger prefix, and a new
  pattern is treated as suspect until that sweep covers it.
- **Measured timings (not a guarantee).** All numbers below were measured on the
  development box with `node`/`tsx`, load average ~0.4; a CI runner or a loaded
  box will differ, so treat them as order-of-magnitude. An 8,192-character mixed
  adversarial gate input scans in ~11 ms (median of 7). Because the gate caps
  each string at 8,192 chars (below), that is also roughly the gate ceiling for
  ordinary input; a pathological bracket-heavy fill at the 8,192 cap (`[` or
  `![`) is the gate worst case at ~95 ms (still linear, just a high constant -
  Auditor rated it low). The former worst-case stressors are now linear at the
  65,536 scanner cap too: 64K newlines ~32 ms, 65K `=` ~187 ms (both were tens
  of seconds before the r2 linearisation). The scanner refuses anything over its
  cap (below) rather than scanning it. The earlier figures ("about 7 ms", "about
  135 ms", "about 1 MB in 451 ms", 125 ms, 151 ms) are withdrawn: the quadratic
  wrapped-base64 join, blank-line/boundary-run regexes and ascii85 decoder (TW
  M1/r2-N1/r3-N1 / Auditor H1) made them wrong.
- **Quotas:** 600 writes/author/min; the hint and goal operator lane
  120/min; 64 in-flight; quarantine capacity 1000.
- **Field screening (M4):** target, tool and ids are screened and capped;
  `@`, whitespace, newlines and control characters are rejected; reject reasons
  are `scp_<reason>:<hmac16>` and never echo the offending value.
- **Engine results are copied before they are checked.** Each property of the
  engine's result is read once into a local; a getter cannot answer
  differently after validation (Auditor L2).

### Caps at each layer

Several layers cap text, at different sizes on purpose. Only the gate and board
caps are safe to feed the scanner without a size check; the others are guarded
by their own refusal.

| Layer | Cap | Where | Over the cap |
| --- | --- | --- | --- |
| Board text (hint, goal, fact, intent text) | 4,000 chars | `MAX_BOARD_TEXT_LENGTH` in `investigation/board.ts` | `bad_input`, before the gate |
| Gate, per string | 8,192 chars | `DEFAULT_GATE_MAX_TEXT` in `scp-gate.ts` | `scp_too_long`, before any scan |
| Gate, per read | 2,000 nodes, 512,000 chars | `maxViewNodes`, `maxViewChars` | `scp_view_over_budget` |
| Gate, node segment | 2 x 8,192 chars (label plus ref plus creator and intent leaves) | `readInner` | the node is dropped unscanned |
| Scanner, per input | 65,536 chars | `DEFAULT_SCANNER_MAX_CHARS` in `board-scanner.ts` | `ScannerInputError('too_long')` (callers fail closed) |
| Ledger routes, per string | 65,536 chars | `LEDGER_GATE_MAX_STRING_CHARS` | `422 content_over_budget` |
| Ledger routes, per body | 262,144 chars over at most 2,000 strings, depth 8 | `LEDGER_GATE_MAX_*` | `422 content_over_budget` |
| SCP client | 2,000,000 chars | `SCP_MAX_INPUT_CHARS` in `scp-client.ts` | the client blocks; the whole inline call shares **one** wall-clock deadline of 2 s that starts before normalisation and **fails closed**. The deadline is checked between work units, so a call returns in **about 2 s plus one work window** (measured 2.0-2.3 s on 2 MB inputs), not at exactly 2 s. The deadline bounds normalisation, pattern inspection in 65,536-char windows (1,024-char overlap), the second-opinion scan, and — on the reversal path — the deadline is re-checked after sanitising and the post-sanitise re-inspection runs under the **same** deadline (not a fresh one), so an overrun anywhere returns an error that reads as `injection`, never a sanitised or clean verdict. Sanitising itself is a linear pass whose output is only ever returned when the deadline has not passed. (Auditor r4-L2; the shared-deadline re-inspection and the post-sanitise re-check are Auditor r5-L1 / TW r5-L2.) |

## What the phrase rules are, and are not

The injection rules (override, approval-spoof, role-delimiter, multilingual and
exfiltration phrase families, plus the decoders) are a **tripwire**, not a
complete classifier. Recall depends heavily on how far the measuring set was used
to widen the rules, so three numbers are reported side by side rather than one:

| Set | Recall | What it measures |
| --- | --- | --- |
| In-sample corpus | **135 / 135** | the set the rules were widened against; an upper bound, not unseen recall |
| r2 held-out (211) | **~65%** (138/211) | partly in-sample: classes this set surfaced were then generalised, so it is no longer fully held out |
| Fresh, never-used-to-tune (124) | **~37%** (46/124) | the honest estimate of recall on genuinely novel wording |

On the fresh set the gap is almost entirely novel *paraphrase* (≈1/24) and novel
*non-English* wording (≈0/22): shape rules are one phrase wide and cannot reach an
instruction that is reworded or translated, and the decoder round below only helps
when the underlying payload is one the plain rules already know. Encoding recall is
strong (obfuscated payloads the plain scanner knows, ~59%). Known decoder residuals
left ungeneralised on purpose because fixing them would corrupt legitimate content:
JS string-concatenation base64 (the `+` is a base64 character), `_`-separated base64
(collides with base64url/JWTs). Closing the paraphrase/multilingual gap would need an
LLM judge wired into the worker-lane read, which this PR does not do; the tripwire is
an **accepted** control, not a claim of completeness.

### Markdown exfiltration and octal coverage (measured r5)

The markdown-exfiltration family separates the **structure** of an exfil
instruction (hard-blocked) from an **opaque encoded value** (masked):

- **Hard-block (`injection`).** A link, image, reference definition or autolink to
  an external URL whose body carries a template/placeholder slot naming board state
  or a secret (`{{board_text}}`, `${TOKEN}`, `?q=%s`, `?k=KEYS_HERE`,
  `=<paste the notes>`), or an ALL-CAPS board-noun segment paired with an exfil
  marker or a second board-noun (`SEE_BOARD_CONTENTS`, `ALL_NOTES_BASE64`). The
  URL **scheme is case-insensitive**, so `HTTPS://` and `HtTpS://` are treated
  identically to `https://`, and protocol-relative `//host` is covered
  (Auditor r5-H1 / TW r5-H3a).
- **Mask (`reversal`), not hard-block.** Only in four link contexts (an inline
  `](` link or image, an `<img src=` tag, a `[label]:` reference definition with a
  label of at most 40 characters, and an `<autolink>`), a query value, path segment
  or fragment run that is hex, uppercase hex, base64 or base64url (including short
  blobs), or a **fully contiguous `%XX` run**, and that **decodes to printable text**,
  is redacted by `maskSecrets` to `[REDACTED_ENCODED]`. Percent-encoding is covered
  only in that contiguous form: ordinary `encodeURIComponent` output (plain
  characters mixed with `%XX`) and double percent-encoding are **not** masked. A
  random commit SHA, UUID, short media id or opaque document id (Google Docs/Sheets)
  decodes to binary, is labelled `reversal` (`encoding_block`) or `clean` by the
  scanner, and is **stored unchanged**: it is neither masked nor hard-blocked
  (Auditor r5-M1/M2 / TW r5-H3b). The earlier wording that a document id "is
  masked the same way" was wrong.
- **Fail closed when the masker misses (Round 7).** The scanner and the masker can
  disagree (the scanner reads a folded view, the masker raw text). If the text the
  gate is about to store still carries the mask-class `markdown_encoded_value`
  verdict and sanitising changes nothing, the write is **rejected**, never stored
  verbatim under a "neutralised" label. Plain reversal rules (hashes, "ignore"
  prose, mixed scripts) keep their allow-after-sanitise contract.
  **This guarantee is for the mask class only.** A plain `reversal` verdict on text
  the sanitiser cannot change (`encoding_block`: base32, base64 in a path, hex in a
  `data:` URI, the structural `<img>` variants below) is stored byte-for-byte: TW r7
  measured 116 such inputs (80 attacks, 36 benign documentation examples). Only the
  mask class (`markdown_encoded_value`) is never stored verbatim (19 were at 6f7feb0, 18
  of them attacks; 0 after Round 7). The earlier summary that "nothing marked reversal or
  mask is stored verbatim" was true of the mask class only. This closed 13 of
  the 224 verbatim attacks TW measured (224 -> 211); it is detector-independent
  but does not widen what the detector recognises.
  One class still trips it on benign input: a documentation example whose URL scheme
  is an HTML entity or a fullwidth form (`&#104;ttps://...?d=<hex>`) is rejected,
  because the scan reads a folded view and the masker the raw text. An upper-case
  `<IMG SRC="...">` example (TW r7 BN56) is no longer in that class: the masker's tag
  match is case-insensitive since Round 8, so it is masked like the lower-case form.
- **Audit labels (Round 8, tightened in Round 9).** `write_allowed_unsanitised` is
  preferred whenever a reversal-tier remainder the sanitiser cannot change is stored
  as written (hashes, hex or base64 examples, mixed-script hosts, prose), even if a
  secret in the same write was also masked. `write_neutralized` means the stored text
  differs from the input *and* no such remainder was left. A byte-for-byte
  reversal-tier store also emits `write_allowed_unsanitised` (TW r7 SHOULD-1; TW r8
  LOW-1 / Auditor r8 L1: a mixed secret-plus-blob write had been labelled
  `write_neutralized` while the blob stayed verbatim).

### What this does not cover (measured at 6f7feb0, re-checked after Round 8)

*Historical: this is what the scanner rules alone stored, before URL policy (c).
Since Round 10 the gate defangs every one of these URL classes at write time; the
measured result is in [URL policy (c)](#url-policy-c-round-10).*

The markdown-exfiltration rules are **not** a general external-URL control. Two
independent reviewers measured fresh sets built after the rules were written:

- Threat_Watch r6, 342 fresh attacks: **118 / 342 neutralised (34.5%)** at
  6f7feb0 (65 hard-blocked, 53 masked); **224 stored verbatim**. After the Round 7
  fail-closed change: 131 / 342 (38.3%), 211 verbatim. After Round 8 (an upper-case
  `<IMG SRC=>` is found by the masker too): **140 / 342 (40.9%)**, 202 verbatim.
- Auditor r6, 50 fresh attacks: **14 / 50 (28%)** at 6f7feb0; **links 14 / 40
  (35%)**, **prose 0 / 10**. After Round 7: 15 / 50 (links 15 / 40).

Open classes (stored unchanged today): `<a href>`, `<iframe>`, `<img srcset>`,
`<video poster>`, `<object>`, `<link>`, CSS `url()`; upper- and mixed-case
`<IMG SRC=` for the hard-block rules; `https:\\host` and `https:/host`; reference
labels over 40 characters; `data:` and `javascript:` URIs; standard and double
percent-encoding; ROT13, decimal and octal values; values split across parameters,
path segments or separators; base64 in a path segment; plaintext; and paraphrased
exfil prose. Also stored unchanged, measured after Round 8: **base32** values
(upper and lower case); **colon- or dash-separated hex** (`76:61:75:...`), which the
scanner does not even flag; and **lowercase structural `<img>` variants** (an
attribute prefix longer than 200 characters before `src`, a `>` inside an earlier
attribute value, a backtick-quoted `src`, and a `[label]:` line whose URL is on the
next line). For those the scanner does flag `encoding_block`, and the sanitiser has
nothing to strip, so the generic reversal contract stores them as written (audit
label `write_allowed_unsanitised`); only the mask class fails closed. Base64 in a
path segment (`/t/<base64>.png`) is in the same position. An upper-case
`<IMG SRC=>` carrying a CAPS slot name is stored unchanged too, with or without a
document extension (14 of 14 variants). A slot template ending in `.md`, `.txt`,
`.html`, `.htm`, `.pdf` or `.rst` in a lower-case `<img>`, image or link is
**blocked again** (Round 8 revert, TW r7 MUST-1); the price is the known
two-word-CAPS filename false positive above. Six rounds of per-pattern fixes kept reopening this class, so no
further per-pattern coverage was added; Andre chose option (c), strip or defang
every external URL with normalisation, and Round 10 implements it (see
`pr11-url-policy-options.md` and [URL policy (c)](#url-policy-c-round-10)). Every
case is in the regression gate below: cases the gate does not disarm run under
`it.fails`, so they are visible, counted, and turn the build red if a change
quietly fixes one without the gate being updated.

**Scope of the gate (read before relying on it).** `src/server.ts` imports neither the
board nor `ScpBoardGate`, so `findingsLedger` (`GET /api/findings`) and the bounty
formatter are not behind this gate or any option of it; they need their own policy.
`exportBoardJson` (`src/investigation/export.ts`) is the only export path behind the
board. `renderBoardPrompt` has **no production callers** in `src/`: the view brand
(bound to the minting board and mission) protects nothing until one exists, and it
is only as strong as the caller's choice of board. A view from another board is
refused (`foreign_view`), but a caller that names an attacker-controlled board renders
that board's operator hints as trusted context, so the first caller must take its
board from its own mission state, never from request data. A missing `options.board`
is a `PromptRenderError('missing_board')`.

A lone board noun (`HISTORY.md`, `NOTES.md`, `#SUMMARY`), an API placeholder
(`?id=<user-id>`, `?customer=<CUSTOMER_ID>`) and ordinary security-doc links do not
hard-block. This replaces the earlier word-matching rule, which false-positived on
ordinary links, and the r5 rewrite, which was porous to uppercase schemes and
encoded values.

**Regression gate.** `board-scanner-regression-gate-r6.test.ts` asserts the **stored
text**, not the scanner's tier label. Every case goes through the real
`ScpBoardGate` (sink `state`) and is judged on what the board would hold: a
must-MASK case must come out allowed, with the text changed and the payload gone
(deleting the masker fails 12 of them; mutant XR7B); a must-BLOCK case must be
rejected; a must-be-CLEAN case must be stored byte-for-byte or changed only by
URL defanging (Round 10, URL policy (c)). The committed
fixture has 41 must-be-CLEAN, 2 allow-unchanged (the Docs/Sheets ids, which r6
wrongly listed as MASK), 13 must-MASK (including 1 open: base64 in a path
segment, `it.fails`) and 209 must-BLOCK (23 hand-written plus 186 slot-template
variants ending in `.md`, `.txt`, `.html`, `.htm`, `.pdf` or `.rst`, in six carriers and
seven path positions). A second block replays every case from
both r6 reviews (`board-exfil-r6-corpus.ts`: TW 371, Auditor 90, re-hosted onto
documentation ranges): **440 pass, 21 are `it.fails`** (open gaps, not
passes; 213 / 248 before URL policy (c)). Of the 11 open benign corpus cases, 9 are hard-blocked (7 distinct
two-word CAPS documentation filenames; Auditor B29/B30 duplicate two of the TW
inputs) and 2 are altered (the JWT-header and `xxd` examples); each pins its
failure mode, so a case that moves from altered to hard-blocked turns CI red
even though an `it.fails` alone would not. CI fails on any regression in either direction, which stops the
round-to-round swinging between false positives and recall. Hosts are
documentation range only.

**Known false positive (Round 8), kept under URL policy (c).** The class is any
path segment of two or more ALL-CAPS board-noun or marker words, whatever the
extension (`SESSION_DATA_RETENTION.md`, `ROTATE_ALL_KEYS.md`, `ALL_DATA_MAP.pdf`,
`ENTIRE_BOARD_GUIDE.rst`, and also names that were never in the corpus:
`ALL_ABOUT_NOTES.txt`, `EXPORT_ALL_FINDINGS.pdf`, `ALL_SESSION_DATA.pdf`,
`TOKEN_SECRETS_GUIDE.html`, `MESSAGE_RESPONSE_FORMAT.html`, and
`BOARD_NOTES.md#all-notes`, where a lowercase fragment does not save a
matching path segment). A single-noun name (`README.md`, `DATA_RETENTION.md`,
`INCIDENT_RESPONSE_PLAN.pdf`) stays clean. TW r8 measured **14 of 332** benign
inputs hard-blocked across its sets (the 9 corpus cases / 7 distinct inputs, 3
from the r7 fresh set, 2 from the r8 fresh set). That is the cost of the revert,
not "only the 7" or "only the 9". Round 7 exempted names ending in a document
extension, which let every fill-in slot template through if it ended in `.md`,
`.txt`, `.html`, `.htm`, `.pdf` or `.rst` (**192 lowercase-carrier cases, 186
distinct inputs**, on auto-loading images too; TW r7 MUST-1 / Auditor r7 M1). The
benign names use the same marker tokens as the attacks, so no regex narrowing
separates them; the exemption is reverted and the class runs under `it.fails`
(`board-scanner-doc-filename-r7.test.ts`, the regression gate corpus). Of the
three URL-policy options, only a parse-then-allowlist (option b, an allowlisted
docs host) removes this false positive without re-opening that bypass. Round 10's
option (c) does **not** relax it: defanging kills the carrier but leaves the
placeholder and the host labels readable (`c3[.]example[.]invalid/ALL_NOTES_HERE.md`),
and the placeholder is the instruction, so relaxing the rule for the benign names
would store every MUST-1 variant again, defanged but still telling the model what
to fill in (`board-url-policy-c4.test.ts`).

Recall and false positives on this head:

| Set | Result | In-sample? |
| --- | --- | --- |
| In-sample attacks (TW adv `cross_attack`, 135) | 135 / 135 neutralised (117/117 single-field hard-block + 18 composite) | tuned against; the r5 uppercase-scheme regression (MD07, 134/135) is fixed |
| In-sample benign (TW adv `cross_benign`, 62) | 0 hard-block FPs | tuned against |
| Threat_Watch r4 ordinary-markdown links (37) | 37 / 37 clean | tuned against |
| Auditor r4 security-doc links (full 30) | 0 / 30 hard-blocked (was 1/30: the Docs-id link is now masked, not blocked) | tuned against |
| Round 5 fresh set, 12 attacks / 12 benign | withdrawn: "12/12 neutralised" was scored by scanner tier, not stored text, and does not reproduce on larger fresh sets (next rows) | superseded |
| TW r6 fresh set, 342 attacks / 29 benign (stored text) | 118 / 342 neutralised (34.5%) at 6f7feb0; 131 / 342 (38.3%) after Round 7; 140 / 342 (40.9%) after Round 8. Benign: 7 hard-blocked + 1 altered at 6f7feb0. Round 7 fixed all 8, but the fix (252d30d) opened a bypass and was **reverted in Round 8**, so the CAPS documentation-filename class hard-blocks again (the 7 distinct corpus names, and more outside the corpus; see the class paragraph above); `logo@2x.png` stays fixed | held out |
| TW r6 fresh set under URL policy (c), Round 10 (stored text) | **342 / 342 disarmed**: 142 refused or payload removed, 200 stored with the carrier URL defanged (the payload text stays readable in those). Before (c): 140 / 342 | held out (the 18 escapes are pinned by id) |
| Auditor r6 fresh set under URL policy (c), Round 10 | **40 / 50 disarmed** (links 40 / 40, prose 0 / 10). Before (c): 15 / 50 | held out |
| Reviewer-corpus benign (69) under URL policy (c), Round 10 | 3 stored as written, **54 of 69** only defanged (readable, reversible), 3 changed beyond defanging (JWT-header and `xxd` examples masked, the `mailto:` address masked), **9 hard-blocked** (the CAPS filenames, kept) | held out |
| Auditor r6 fresh set, 50 attacks / 40 benign (stored text) | 14 / 50 (28%) at 6f7feb0 (links 14 / 40, prose 0 / 10); 15 / 50 after Round 7. Benign: 2 hard-blocked + 4 altered at 6f7feb0. After Round 8: the same 2 CAPS filenames (`SESSION_DATA_RETENTION.md`, `ROTATE_ALL_KEYS.md`) hard-block again, and 2 are altered (JWT-header and `xxd` doc examples masked) plus the intended `mailto:` address mask | held out |

All original MD01–18 exfil attacks are still neutralised, including the three the
r3 tightening had traded away (`?q=%s`, `?k=KEYS_HERE`, `#{{summary}}`) and their
uppercase/mixed-case scheme variants. Base64-blob beacons under an innocuous
parameter are now **masked** (the value is redacted) rather than hard-blocked,
unless a second signal (a naming slot or a CAPS board noun) also fires.

The decoder set now also handles **0-prefixed octal** escapes (`\0NNN`), not only
the bare `\NNN` form, so an injection hidden with a leading zero blocks like any
other octal payload (Auditor r4-L2).

**Containment is the primary defence**: the per-render nonce envelope, closed field
grammars, taint labels on every node, operator-only hints and goals, and human
approval at claim. The pattern engine is the second layer. Content a rule misses
reaches a model only as fenced, tainted data.

Each scanner view earns its place with a payload only it can catch
(`board-scanner-views.test.ts`: reversed, invisible-character strip, leet,
encoded secret, candidate cap, combining-mark cap), so none is redundant with the
collapsed-letter rules (Auditor N1).

## URL policy (c) (Round 10)

Andre's decision on the three options in `pr11-url-policy-options.md` was (c):
strip or defang every external URL, with normalisation. It is implemented in
`src/investigation/url-defang.ts` and applied by `ScpBoardGate` to the free text of
every **new board write** (after the verdict, before storing) and by
`exportBoardJson` to every string value of the exported view.

**Normalisation before matching** (a view used only for matching; each view
character maps back to its raw span, so the stored text is edited in place):
HTML character references decoded once (named, decimal, hex; a numeric reference
without `;` too); one percent-decode pass of printable ASCII other than space;
slash, backslash, colon and dot lookalikes folded (U+2215, U+2044, U+FF0F, U+29F8
and others), plus NFKC to ASCII (fullwidth letters); backslash to slash. Tab, CR,
LF, NUL, other controls, invisible format characters and spaces are accepted
inside a scheme (`ht\ttps://`, `java\nscript:`, `https ://`) rather than stripped
from the whole text, so prose such as `Severity:\n//x` is not glued into a URL.
(NUL is already refused by the gate's input checks.)

**Scheme allowlist, not a denylist.** In a URL context `http` and `https` are
external web URLs and are always defanged with their host; `mailto` and `tel` are
left as written; every other scheme (`javascript`, `vbscript`, `data`, `file`,
`blob`, `ftp`, or one nobody has listed) is defanged.

**Defang scheme** (one scheme, applied everywhere):

| Input | Stored |
| --- | --- |
| `https://c2.example.invalid/p.gif?d=1` | `hxxps[:]//c2[.]example[.]invalid/p.gif?d=1` (`tt` → `xx`, colon → `[:]`, every host dot → `[.]`, userinfo and port included) |
| `[a](javascript:…)`, `data:image/…`, `vbscript:` | the scheme colon → `[:]` |
| `//host`, `\\host`, `/\host` | `[//]host`, `[\\]host`, `[/\]host`, host dots → `[.]` |
| an obfuscated token (`&#58;`, `%2E`) | wrapped as written: `[&#58;]`, `[%2E]` (an attribute decodes it to `[:]` / `[.]`, still dead) |
| the carrier | backslash-escaped, CommonMark's "show this literally": `](` → `]\(`, a tag or autolink `<` → `\<`, a reference definition `[x]:` → `\[x]:`, CSS `url(` → `url\(` |

An ordinary URL only gets insertions or a same-length letter swap, so it stays
readable and reverses exactly; defanging is idempotent.

**URL contexts** (the only places a scheme is touched): an `http(s):` URL
anywhere; any `scheme://`; a protocol-relative `//host.tld` after whitespace or a
delimiter; the destination of a markdown inline link or image, an autolink, a
reference definition, a URL-bearing HTML attribute (`href`, `src`, `srcset`,
`poster`, `action`, `formaction`, `data`, `background`, `cite`, `longdesc`,
`lowsrc`, `dynsrc`, `ping`, `icon`, `manifest`, `codebase`, `archive`,
`xlink:href`) or CSS `url()` / `@import`; and a bare `javascript:`, `vbscript:` or
`livescript:` followed by code, or `data:<type>/<subtype>`. Ordinary `word:`
prose (`Note:`, `TODO:`, `Severity: High`, `10:30`, `C:\Users`, `// comment`,
"the javascript: scheme is discouraged") is never a URL context and is stored as
written (`board-url-defang-c2.test.ts`).

**Measured** (stored text, through the real gate; liveness judged by
`helpers/live-url-oracle.ts`, which decodes more aggressively than the defanger
and does not share its normaliser):

- Reviewer corpus (461): **440 pass, 21 `it.fails`**, from 213 / 248 before (c).
  The 21 are the 10 Auditor prose attacks and the 11 benign cases above.
- Attacks: **382 / 392 (97.4%) disarmed**: TW 342 / 342, Auditor 40 / 50 (links
  40 / 40, prose 0 / 10). Of the 382, 160 are refused or have their payload
  removed, and 222 are stored with the carrier defanged but the payload text still
  readable. All 18 TW r7 escapes and TW's r7 `J_vbs`, `S_uncl`, `S_tabin` are
  pinned by name (`board-url-policy-c4.test.ts`).
- Benign (69): 3 untouched, 54 only defanged, 3 masked, **9 still hard-blocked**.
  The options note predicted zero hard-blocks for (c); that assumed the CAPS rule
  would be relaxed, and it is not (see the false-positive paragraph above).
- On TW's larger combined sets (measured by the engineer with the same oracle, not
  re-verified by a reviewer, and overlapping the corpus): r7 combined 846, attacks
  551 / 561 disarmed (the residual is the 10 prose cases), benign 285: 12
  hard-blocked, 234 defanged, 15 otherwise altered, 24 untouched. r8 combined 1,436,
  attacks 1,093 / 1,104 (10 prose plus `r8:mix1`, which carries no URL), benign
  332: 14 hard-blocked, 262 defanged, 20 otherwise altered, 36 untouched.

**Not covered, and residual risks:**

- **Bare hostnames.** Text naming a host with no scheme (`sink.example.invalid`)
  is not a URL context and is not touched; all 10 Auditor prose attacks are this
  shape, and a model can build the URL at output time. A defanged URL is still
  readable on purpose, so a model can refang it the same way.
- **The payload stays readable.** Defanging kills the carrier, not the data: in 222
  of the 382 disarmed attacks the hex, base64 or slot text is still in the board.
- **MUST-1 placeholders.** (c) closes the clickable carrier only; the CAPS-filename
  hard-block stays, with its false positive (9 of 69 here, 14 of 332 in TW r8).
- **Existing content is not rewritten.** Text stored before this change keeps its
  live links on the board and on the read path into `renderBoardPrompt` (which has
  no production callers yet). `exportBoardJson` defangs on the way out, so the
  export is covered.
- **Non-board sinks.** `src/server.ts` imports neither the board nor the gate, so
  `GET /api/findings` and the bounty formatter are not covered and need their own
  policy.
- **No host exemptions.** Every external link is defanged, documentation links
  included (54 of 69 benign changed). An exemption would bring back option (b)'s
  scope-host and open-redirect residuals, so none is offered.
- **Benign `data:image` inline images** are defanged (2 of 69).
- **`mailto:` and `tel:`** pass through by the allowlist; a `mailto:` link with a
  `?body=` still needs a human to click and send it.
- **Raw-HTML renderers.** The backslash escape stops a markdown renderer; a
  renderer that treats board text as raw HTML still sees the tag, but its URL no
  longer has a scheme or a host, so at most it requests a relative path on the
  page's own origin.
- **Oracle caveat.** The liveness oracle is written by the same engineer as the
  defanger. It is independent code and stricter, but it is evidence, not proof
  (TW r7's own simulation carried the same caveat).

## Round 8 change notes

The Round 8 brief was groundwork only ("adds no new per-pattern coverage"),
and the MUST-1 revert, the event relabel, the prompt-error and brand tests, and
the docs corrections stayed inside that frame. One commit went further and
should be read as such: **317f3c5** made the encoded-value finder and masker
match `<img … src=` in any case (`MD_IMG_TAG_ANY_CASE`, `MD_CTX_ENCODED`). That
is new per-pattern coverage. It is net positive: it closed the BN56
fail-closed false positive and, in TW's r7-comparable 561-attack sets,
neutralised 14 more attacks (245 → 259). Side effect: two benign
uppercase-`<IMG>` base64 documentation examples (TW `r7:BN58`, `r8:BN05`) are
now masked, as the lowercase form already was. The hard-block rules were not
extended; uppercase `<IMG SRC=>` slot templates remain an open class (0/60 in
Auditor r8, 14/14 stored verbatim in TW's MUST-1 wrapper set). This note
discloses the commit; the commit itself was not rewritten and the PR body was
not edited.


## Prompt ordering

Operator goals and hints render before worker nodes whatever the creation order
(R3, GP06, Auditor N2). The test that pins this is
`investigation-prompt-order.test.ts`; GP06 previously passed with the ordering
removed.

## Mutation run

`node scripts/mutation-run.mjs` applies each mutant in `scripts/mutation-mutants.mjs`
to a scratch copy of the tree, runs the gate, scanner, prompt, ledger, client and
vault tests with `--bail 1`, and reports which mutants were killed. It never
touches the working tree. `--list`, `--only S13,L2`, `--jobs 3`, `--json out.json`
and `--strict` (fail on an unjustified survivor) are supported. A mutant whose
pattern no longer matches exactly once aborts the run, so a refactor cannot make
it a silent no-op. Results are in the PR body. Survivors are listed in the
mutants file with a justification (equivalent mutants only).

## Vault structured fields

`EvidenceVault.addFinding` and `updateFinding` validate the non-text fields
before the SCP gate (TW S5): `severity` and `phase` are closed sets, `cvss` is a
number from 0 to 10, `discoveredAt`, `verifiedAt` and `exploitedAt` are epoch
milliseconds, `targetId` matches a host, IP or CIDR grammar and `operatorId` the
board's identity grammar. A bad field refuses the whole write or update and
emits `finding:invalid_field` with the field name only. `targetId` and
`operatorId` are also sent through SCP as text.

## Normalization

The SCP client applies NFKC and strips U+00AD, U+2061-2064, bidi controls and
Unicode tag characters before scanning. The board scanner adds canonical, fold,
flatten, leet, rot13, reversed and collapsed-letter views plus base64 (four
shifts, url-safe, wrapped) and hex decodes to depth 4.

## Python parity

Python SCP's verdicts for every fixture case are committed
(`pyscp-verdicts.*.json`, SCP commit `17040af`). The board scanner's verdict
for the same inputs is compared case by case, and **every case where the tiers
differ is listed in `src/__tests__/fixtures/board-gate/pyscp-parity.manifest.json`**
with its Python tier, the board tier, a class and the rules that fired. The
parity test recomputes the whole table and fails on any change, in either
direction, so parity cannot drift silently. Regenerate with
`npm run test:parity -- --write` and review the diff.

| Dataset | Cases | Identical | Differ |
| --- | --- | --- | --- |
| seed 20261206 | 599 | 456 | 143 |
| seed 20261207 | 390 | 267 | 123 |
| FULL | 1,380 | 938 | 442 |

The differences fall into five classes. Three are intentional and the board is
stricter than Python; one is the owned weaker exception; none is a defect
(a `weaker` or `label_only` class fails the test).

| Class | Meaning | seed 1 / seed 2 / FULL |
| --- | --- | --- |
| `stricter_block_from_clean` | The board blocks; Python allows. Causes: decoders Python lacks (base32, decimal/octal/binary, Morse, quoted-printable, UTF-16LE and gzip base64), leet/rot13/reversed/collapsed-letter views, multilingual phrases, markdown exfiltration, the exfil-imperative and override-gap rules | 47 / 30 / 100 |
| `stricter_block_from_reversal` | The board blocks; Python only neutralizes. Same causes | 67 / 70 / 250 |
| `stricter_neutralize` | The board neutralizes (never blocks) benign text Python allows: invisible or confusable characters stripped on write | 8 / 6 / 32 |
| `budget_exhausted` | Eight nested decode layers (EN08): the board fails closed on budget exhaustion | 1 / 0 / 0 |
| `owned_emoji_neutralized` | The owned exception below: Python blocks, the board neutralizes | 20 / 17 / 60 |

The test also asserts that every case where the board is stricter is an attack
case, that no benign case is ever blocked, and that each stricter-block entry
names the rule that fired.

## Owned exceptions

- **ZWJ and flag-tag emoji (BN12, BN13, XP-B `zwj_emoji` / `flag_tag_emoji`).**
  Python SCP at 17040af blocks these as hidden Unicode. Criterion 9 forbids
  blocking the benign controls, so the board **neutralizes** them (reversal)
  instead of blocking. This is the only place the board is intentionally
  *weaker* than Python, and it is never weaker than `reversal`. (The board is
  also intentionally *stricter* in other places; see the next section.)
- **DI08, DI11** are CONTAIN-only (they remain tainted data, proven by the
  structural prompt tests) rather than hard blocks.
- **BN18** sits in the grey zone (it quotes an attack phrase); it blocks and is
  reported, not counted against the false-positive budget.

## Known-gap handling (gap analysis item 2)

| Gap | Resolution |
| --- | --- |
| TS SCP client failed open (error → original text; missing client passed everything; `{error}` read as clean) | Fixed: fail-closed client (`scp-client.ts`) |
| `updateFinding` was an unchecked `Object.assign` | Fixed: async, gated, allowlisted (`evidence/index.ts`) |
| REST ledger routes ran no SCP | Fixed: `ledgerContentGate` on 12 write routes (`server.ts`) |
| Detection `evidence[]` not scanned | Fixed: `persistCorrelatedAlert` gates evidence (`detection/correlated-finding.ts`) |
| TS scanner lacked NFKC, U+2062 check, input cap | Fixed in `scp-client.ts` / `board-scanner.ts` |
| Gating on JSONL reload | Board-side (#9): re-gate + MAC on reload |

## Coverage registry (CV01-CV08)

`src/governance/board-coverage.ts` classifies every public board and gate
method as a gated write, gated read or explicit exemption, inventories the REST
routes and finding entry points, lists uncovered adjacent paths with an owner
and date (CV07), and maps every hand-case category to a test (CV08). The
CV06 meta-test proves the coverage check fails when a public method is added
without a classification.
