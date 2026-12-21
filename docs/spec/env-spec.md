# golock env-spec — format specification

**Status:** M1 (core) — parser view (`internal/envspec`). This specification describes the
golock-own format and its parser semantics (clean-room per
[ADR 0002](../adr/0002-clean-room-formate.md): no compatibility claim toward varlock;
the functional analysis §4 was behavioral inspiration).
**Not part of the parser** (downstream, E2+): resolution, execution, coercion recursion,
validation options, codegen.

## 1. File structure

An env-spec file is a sequence of exactly five node types
([`ast.go`](../../internal/envspec/ast.go)):

| Node | Meaning |
|---|---|
| `ConfigItem` | `KEY=value` (incl. raw value, pre/post comments, decorators, position) |
| `CommentBlock` | contiguous comment lines |
| `Divider` | comment line whose content is `---…` or `===…` (rest ignored) |
| `BlankLine` | empty / whitespace-only line |
| `Comment` (inside blocks) | single comment line |

- **Line endings:** `\n` and `\r\n` are equivalent; CRLF is normalized before parsing.
  Error positions (`ParseError.Line/Column/Offset`) are mapped back to the
  **original text**. The parser never panics: malformed input yields `*ParseError`.
- **Header:** all nodes before the first `ConfigItem` form the header (`File.Header`).
  Blank lines/dividers do not interrupt header collection; only the first item ends it.
  Decorator lines in header blocks additionally go to `File.RootDecorators`
  (source order). Blocks bound to an item (`PreComments`) are item decorators, not root
  decorators.
- **Attachment:** comment lines **directly** above an item become its `PreComments`;
  **a blank line or a divider breaks the attachment**. Post-value comments
  (`FOO=val # comment`) are stored on the item.
- **Commented-out items:** comment lines matching the pattern `# KEY=value` (strict key
  grammar, then `=`) carry `CommentedItem=true` and do not count as an item description.

## 2. Items and keys

```ebnf
item      := [ indent ] [ "export" 1*space ] key "=" value [ post-comment ]
key       := [A-Za-z_] [A-Za-z0-9_]*
post-comment := "#" *[^\n]            (* only outside quoted regions; §5 *)
value     := …                        (* §4–§7 *)
```

- **Keys are strict:** `[A-Za-z_][A-Za-z0-9_]*`. No `.`/`-` (golock decision; the
  permissive varlock grammar was a discrepancy §4.11.1).
- **The `export` prefix** is tolerated and discarded (foreign `.env` files stay
  readable; round-trip writing accounts for that — position/key contain no `export`).
- **Items may be indented.** Comment lines are tolerated as well (golock decision
  deviating from §4.11.3: indented comment lines are **not** a syntax error; the indent
  before the `#` is trimmed when capturing `Comment.Raw`).
- A key without a following `=` is a parse error (`expected '=' after key …`).

## 3. Comments and decorators

- Comment line: introduced by `#` (indent **before** the `#` allowed); `Comment.Raw` is
  the content behind the `#` — whitespace **after** the `#` is preserved, the indent
  before the `#` is trimmed.
- **Divider:** content starts after trim with `---` or `===` (documented characters;
  golock follows §4.11.2 = doc behavior, not the permissive grammar). Dividers are own
  nodes, end comment runs and break the item attachment.
- **Decorator line:** comment line whose content (after trim) starts with `@`
  (`Comment.Kind = CommentDecorator`). Multiple decorator lines per item are possible
  (source order); multiple decorators **per line** do **not** exist (golock deviation:
  one line = one decorator — the varlock multiple-per-line rule is not adopted).
- **Decorator syntax** ([`decorator.go`](../../internal/envspec/decorator.go)),
  permissive:

| Form | Meaning | Example |
|---|---|---|
| `@name` | bare (≙ `name=true` in the semantics layer) | `# @sensitive` |
| `@name=value` | value up to end of line, **verbatim** (expansion/validation E2) | `# @type=string(minLength=3)` |
| `@name(args)` | arguments up to the **last** `)` of the line | `# @docs(two, three)` |

  Name scan up to `=`, `(`, whitespace or end of line; strict validation
  `[a-zA-Z][a-zA-Z0-9_]*` is a downstream warning (`ValidateDecoratorName`), not a parse
  error. `@name(` without any `)` in the line is a `*ParseError` at the `(`. Decorator
  values do **not** undergo expansion in the parser (E2).

## 4. Values — quotes and raw text

An item value is stored **raw** (`ConfigItem.Value`); typing is `ParseValue` (layer 2),
structural parsing `ParseValueExpr` (layer 3, §7).

- **Trimming:** leading/trailing whitespace of an unquoted value is trimmed
  (`ParseValue`/`ParseValueExpr`); `ITEM=` (empty after trim) is valid and yields the
  zero value (required/optional policy is E2).
- **Single-line quotes** (`'`, `"`, backtick): always string. Escapes (§4.3 inspiration,
  golock rule):
  - `\<quote>` → quote — **all styles**.
  - `\$` → `$` and `\n` → newline — **only** `"` and backtick.
  - Single-quoted: **no** expansion, **no** `\$`-unescape (verbatim).
  - Unknown escapes keep the backslash literally (no silent rewrite).
- **Raw newlines** in single-line quoted values are **not** allowed: an opening quote
  that does not close on the line is a `*ParseError` at the opener
  (`unterminated quoted value`).
- **Triple forms** `"""…"""` and ```` ```…``` ````: multi-line; the parser consumes lines
  until the matching closing triple. Content stays **raw** (no escape processing, no
  trimming; line endings LF-normalized). After the closing triple only whitespace or a
  `#` comment is allowed. Unterminated until EOF = `*ParseError` at the opener.

## 5. `#` comments in values — context table

`#` outside quoted regions is always a comment boundary; what happens afterwards depends
on the context:

| Context | Behavior |
|---|---|
| Single-line item value | `#` to end of line = post-value comment (value has no trailing whitespace) |
| Multi-line literal (§8) | `#` to end of line = comment, **removed** (whitespace before it is separator whitespace, also removed) |
| Triple form | no `#` handling inside the content (everything until the closing triple is content); only after the closing triple like single-line |
| Decorator line | the leading `#` is the marker; further `#` are **content** |
| `ParseValueExpr` directly (e.g. function arguments) | `#` is **content** (function arguments may contain `#`) — item values, however, reach `ParseValueExpr` already comment-clean |

Inside quoted regions `#` is always content. `\#` escapes the `#` (removes the comment
start), but keeps the backslash literally in the value. This applies **both** to the
post-comment splitting of single-line values and to scanning multi-line literals (§8.1) —
comment detection is thus newline-independent; a `\X` outside quotes escapes the following
byte (it opens neither comment nor quote).

## 6. Auto-coercion and types

**Auto-coercion** (`InferType`, never an error; unknown forms → string):

- Quoted (all styles incl. triple) → **always string**.
- Exactly `true`/`false` (case-sensitive) → bool.
- Integer: round-trip safe (`FormatInt(v) == input`), no sign/leading zeros/hex/
  exponent, `|v| ≤ 9007199254740991` (JS `MAX_SAFE_INTEGER`) → int.
- Float: round-trip via `FormatFloat('g', -1, 64)` → float. **Deviation from JS:**
  exponent notations (`1e-7`), `-0`, `.5`, `1.50` stay **strings**.
- `null` is deliberately **not** coerced.

**Explicit types** (`ParseValue(raw, t)`,
[`types.go`](../../internal/envspec/types.go)): `string`, `int`, `float`, `bool`, `url`,
`timestamp`, `path` (+ aliases `integer`, `number`, `boolean`, `datetime`, `text`; exact,
case-sensitive). Pipeline: unquote → **trim** (all types except string) → validate.
**Empty content skips validation** (zero typed fields). Type validation (M1 basics):

| Type | Rule |
|---|---|
| `int` | `strconv.ParseInt` base 10 (no hex) |
| `float` | `strconv.ParseFloat` (also accepts `inf`/`NaN` spellings) |
| `bool` | `t/true/yes/on/1` ↔ `f/false/no/off/0` (case-insensitive) |
| `url` | `net/url` parse; scheme **and** host required (M1 basics; option set later) |
| `timestamp` | RFC 3339 |
| `path` | no NUL byte |

`Value.Text` is always the canonical export form (e.g. int decimal, timestamp RFC 3339,
url/path trimmed without normalization).

## 7. Expansion (`Expand`, E1S4)

Expansion applies to item values, decorator values and function arguments (recursively).
Single-pass semantics (no multi-pass ordering):

| Syntax | Yields |
|---|---|
| `'…'` | literal section: no expansion, no escapes; unterminated = error |
| `$NAME` | ref; `NAME = [A-Za-z_][A-Za-z0-9_]*` (no dots) |
| `${NAME}` | ref; dots allowed (`[A-Za-z_][A-Za-z0-9_.]*`) |
| `${NAME:-default}` / `${NAME-default}` | fallback; **operators are not distinguished**; default runs until the matching `}` (`{`/`}` are counted while tallying, single-quoted sections skipped) |
| `$(cmd)` | exec; parentheses balanced, quote-/backslash-aware; text stays raw; unbalanced = error |
| `\$` | literal `$` — **in all contexts** (golock normalization) |
| other `$` / `\X` | `$` resp. backslash literally |

- **golock deviation 1:** the default is itself a full expression — `${FOO:-$BAR}` yields
  `Fallback{Ref(FOO), Ref(BAR)}` (fixes the varlock multi-pass defect). `${FOO:-}` yields
  an existing, empty default. **Defaults are not trimmed** (leading whitespace/newlines
  are part of the default — also across lines, §8).
- Mixed forms collapse to concat; a single form is returned directly (minimal nesting).
- Cycle detection is **not** the parser's job (loader-side, E2).

## 8. Literals, calls and multi-line (`ParseValueExpr`, E1S6/E1S5)

`ParseValueExpr` parses value expressions beyond `Expand` (parsing only — resolution/
execution is E2). Dispatch after trim:

```ebnf
object   := "{" [ entry { "," entry } [","] ] "}"
entry    := identifier "=" expr
array    := "[" [ expr { "," expr } [","] ] "]"
call     := identifier "(" [ arg { "," arg } [","] ] ")"
arg      := expr | identifier "=" expr        (* named; see limitation below *)
expr     := object | array | call | leaf
leaf     := Expand forms (§7): $VAR, ${…}, $(…), quoted, plain text
```

- **Objects:** keys are identifiers, separator is `=` (not JSON `:`); trailing comma
  allowed; values nest recursively.
- **Arrays:** elements nest; trailing comma allowed.
- **Calls:** positional + named mixed, nestable. Named arguments are represented as
  **single-entry ExprObject** in `Args` (the WP field list gives `ExprCall` only name +
  []Expr). **Known limitation (E2):** `fn({a=1})` (positional) and `fn(a=1)` (named) are
  indistinguishable; multi-entry objects are unambiguous.
- **Unquoted function arguments** may not contain unquoted spaces/tabs/newlines (`\r`) at
  tier 0 — such an argument is an error (`fn(foo bar)`), **never** a string. Commas at
  tier 0 are argument separators, `)` closes the call; spaces inside nested
  bracket/quote expressions are fine.
- **Fallback rules:**
  - Unparseable value starting with `{` or `[` → **verbatim literal string** (never an
    error; the fallback text is **not** expanded — a fallback must never fail).
  - Value that looks like a call (identifier directly before `(`) but does not parse →
    **error**, never string.
  - Other Expand syntax errors in leaf positions propagate (E1S4 contract).

### 8.1 Multi-line literals (E1S5)

A `{`/`[`/call value whose opener does **not** close on the opening line consumes
following lines until the bracket nest closes (parser layer, `scanLiteral`):

- **`#` comments** outside quotes are removed to end of line (§5); whitespace between
  content and removed comment is separator whitespace (also removed). Comment-only lines
  contribute an empty line.
- **Joining:** lines are joined with **LF** (preceding CRLF normalized). The raw
  `ConfigItem.Value` contains opener…closer **including** newlines, comment-free.
- **Quotes** (`'`, `"`, backtick, `\X` escapes) are skipped while scanning; a quote that
  leaves a line end open continues over the next line. `#` inside quotes is content.
- **Closing line:** behind the closing bracket only whitespace or a `#` comment is
  allowed (post-value comment, same rules as single-line); otherwise `*ParseError`
  (`unexpected content after closing bracket`).
- **Unterminated** until EOF:
  - If a `#` comment was stripped on the opening line (but the value never closes), the
    **single-line behavior as before E1S5** applies: raw capture up to the `#`, the rest
    is a post-value comment (`A=fn(a#b)` → value `fn(a` + comment `#b)`) — no document
    killer.
  - Otherwise `*ParseError` at the value start: if the value stays on the opening line
    (`A={"x": "b}`, `A={`), the message is `unterminated value`; if scanning extends over
    multiple lines (`BAD={\nx=1`), `unterminated multi-line value`.
  Since E1S5 this means: an opened `{`/`[`/call value **must** close (beforehand `FOO={`
  stayed a raw string value).
- **Single-line regression:** if the opener closes on the opening line, exactly the old
  behavior applies — raw capture via post-comment split, trailing content stays in the
  value (literal-fallback domain), no line consumption.
- **Expr view:** `ParseValueExpr` itself strips no comments (item values arrive
  comment-clean); bracket scanning and part trimming are newline-agnostic, multi-line raw
  values parse directly.

## 9. Error model

All syntax errors are `*ParseError` with `Message`, `Line`, `Column`, `Offset` (1-based
line/column; offset on the original text incl. CRLF). The parser stops at the first
error. The value level (`ParseValue`/`ParseValueExpr`) returns ordinary errors
(`errors.As`-compatible, `callSyntaxError` internally for call forms); no panic.

## 10. Non-goals (M1)

Resolution/reference resolution, exec execution, `@type` wiring, option validation,
sensitivity/redaction, codegen, `Config.Items` sorting and backslash `\\`-unescape
collapse (see `docs/tasks/E1S5.md` out-of-scope: separate follow-ups).