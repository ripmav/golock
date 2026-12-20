# golock env-spec — Format-Spezifikation

**Status:** M1 (Core) — Parser-Sicht (`internal/envspec`). Diese Spezifikation beschreibt das
golock-eigene Format und seine Parser-Semantik (clean-room gem.
[ADR 0002](../adr/0002-clean-room-formate.md): keine Kompatibilitäts-Anspruch gegenüber
varlock; die Funktionsanalyse §4 war Verhaltens-Inspiration).
**Nicht Teil des Parsers** (downstream, E2+): Resolution, Ausführung, Coercion-Recursion,
Validierungs-Optionen, Codegen.

## 1. Dateistruktur

Eine env-spec-Datei ist eine Sequenz von genau fünf Knotentypen
([`ast.go`](../../internal/envspec/ast.go)):

| Knot | Bedeutung |
|---|---|
| `ConfigItem` | `KEY=value` (inkl. rohem Wert, Vor-/Nachkommentaren, Decorators, Position) |
| `CommentBlock` | zusammenhängende Kommentarzeilen |
| `Divider` | Kommentarzeile mit Inhalt `---…` oder `===…` (Rest ignoriert) |
| `BlankLine` | leere / whitespace-only Zeile |
| `Comment` (innerhalb Blöcke) | einzelne Kommentarzeile |

- **Zeilenenden:** `\n` und `\r\n` gleichwertig; CRLF wird vor dem Parsen normalisiert.
  Fehlerpositionen (`ParseError.Line/Column/Offset`) werden auf den **Originaltext**
  zurückgemappt. Der Parser pannt nie: malformed Input ergibt `*ParseError`.
- **Header:** Alle Knoten vor dem ersten `ConfigItem` bilden den Header (`File.Header`).
  BlankLines/Dividers unterbrechen die Header-Sammlung nicht; nur das erste Item endet sie.
  Decorator-Zeilen in Header-Blöcken werden zusätzlich zu `File.RootDecorators`
  (Quellreihenfolge). Blöcke, die an ein Item gebunden sind (`PreComments`), sind
  Item-Decorators, keine Root-Decorators.
- **Anbindung:** Kommentarzeilen **direkt** über einem Item werden dessen `PreComments`;
  eine **Leerzeile oder ein Divider bricht die Anbindung ab**. Post-Value-Kommentare
  (`FOO=val # comment`) werden am Item gespeichert.
- **Auskommentierte Items:** Kommentarzeilen im Muster `# KEY=value` (strikte Key-Grammatik,
  dann `=`) tragen `CommentedItem=true` und gelten nicht als Item-Beschreibung.

## 2. Items und Keys

```ebnf
item      := [ indent ] [ "export" 1*space ] key "=" value [ post-comment ]
key       := [A-Za-z_] [A-Za-z0-9_]*
post-comment := "#" *[^\n]            (* nur außerhalb quoted regions; §5 *)
value     := …                        (* §4–§7 *)
```

- **Keys sind strikt:** `[A-Za-z_][A-Za-z0-9_]*`. Kein `.`/`-` (golock-Entscheidung; die
  permissive varlock-Grammatik war eine Diskrepanz §4.11.1).
- **`export`-Präfix** wird toleriert und verworfen (fremde `.env`-Files lesbar;
  Round-Trip-Wegschreiben beachtet das — Position/Key enthalten kein `export`).
- **Items dürfen eingerückt sein.** Kommentarzeilen werden ebenfalls toleriert
  (golock-Entscheidung abweichend von §4.11.3: eingerückte Kommentarzeilen sind **kein**
  Syntaxfehler; der Einzug vor dem `#` wird beim Erfassen von `Comment.Raw` getrimmt).
- Ein Key ohne `=` danach ist ein Parse-Fehler (`expected '=' after key …`).

## 3. Kommentare und Decorators

- Kommentarzeile: `#`-eingeleitet (Einzug **vor** dem `#` erlaubt); `Comment.Raw` ist der
  Inhalt hinter dem `#` — Whitespace **nach** dem `#` bleibt erhalten, der Einzug vor dem
  `#` wird getrimmt.
- **Divider:** Inhalt beginnt nach Trim mit `---` oder `===` (dokumentierte Zeichen;
  golock folgt §4.11.2 = Doc-Verhalten, nicht der permissiven Grammatik). Divider sind
  eigene Knoten, enden Comment-Runs und brechen die Item-Anbindung.
- **Decorator-Zeile:** Kommentarzeile deren Inhalt (nach Trim) mit `@` beginnt
  (`Comment.Kind = CommentDecorator`). Mehrere Decorator-Zeilen pro Item sind möglich
  (Quellreihenfolge); mehrere Decorators **pro Zeile** gibt es **nicht** (golock-Deviation:
  eine Zeile = ein Decorator — die varlock-Mehrfach-pro-Zeile-Regel wird nicht übernommen).
- **Decorator-Syntax** ([`decorator.go`](../../internal/envspec/decorator.go)), permissiv:

| Form | Bedeutung | Beispiel |
|---|---|---|
| `@name` | bare (≙ `name=true` in der Semantik-Schicht) | `# @sensitive` |
| `@name=value` | Wert bis Zeilenende, **verbatim** (Expansion/Validierung E2) | `# @type=string(minLength=3)` |
| `@name(args)` | Argumente bis zum **letzten** `)` der Zeile | `# @docs(zwei, drei)` |

  Name-Scan bis `=`, `(`, Whitespace oder Zeilenende; strikte Validierung
  `[a-zA-Z][a-zA-Z0-9_]*` ist eine Downstream-Warnung (`ValidateDecoratorName`), kein
  Parse-Fehler. `@name(` ohne beliebiges `)` in der Zeile ist ein `*ParseError` am `(`.
  Decorator-Werte durchlaufen **keine** Expansion im Parser (E2).

## 4. Werte — Quotes und Rohtext

Ein Item-Wert wird **raw** capturing gespeichert (`ConfigItem.Value`); Typisierung ist
`ParseValue` (Schicht 2), Struktur- Parsing `ParseValueExpr` (Schicht 3, §7).

- **Trimmen:** Leading/Trailing-Whitespace eines unquoted Werts wird getrimmt
  (`ParseValue`/`ParseValueExpr`); `ITEM=` (leer nach Trim) ist gültig und ergibt den
  Zero-Value (required/optional-Policy ist E2).
- **Single-line Quotes** (`'`, `"`, Backtick): immer String. Escapes (§4.3-Inspiration,
  golock-Regel):
  - `\<quote>` → Quote — **alle Stile**.
  - `\$` → `$` und `\n` → Newline — **nur** `"` und Backtick.
  - Single-quoted: **keine** Expansion, **kein** `\$`-Unescape (verbatim).
  - Unbekannte Escapes behalten den Backslash wörtlich (kein stilles Rewrite).
- **Rohe Newlines** in einzeiligen quoted Werten sind **nicht** erlaubt: ein Öffungs-Quote,
  der die Zeile nicht schließt, ist ein `*ParseError` am Öffner (`unterminated quoted value`).
- **Triple-Formen** `"""…"""` und ```` ```…``` ````: mehrzeilig; der Parser konsumiert Zeilen
  bis zum passenden Closing-Triple. Inhalt bleibt **raw** (kein Escape-Processing, kein
  Trimmen; Zeilenenden LF-normalisiert). Nach dem Closing-Triple ist nur Whitespace oder
  `#`-Kommentar erlaubt. Unterminated bis EOF = `*ParseError` am Öffner.

## 5. `#`-Kommentare in Werten — Kontexttabelle

`#` außerhalb quoted regions ist immer eine Kommentar-Grenze; was danach passiert,
hängt vom Kontext ab:

| Kontext | Verhalten |
|---|---|
| Single-line Item-Wert | `#` bis Zeilenende = Post-Value-Kommentar (Wert hat keinen trailing Whitespace) |
| Mehrzeiliges Literal (§8) | `#` bis Zeilenende = Kommentar, **entfernt** (Whitespace davor ist Separators-Whitespace, auch entfernt) |
| Triple-Form | kein `#`-Handling im Inhalt (bis Closing-Triple alles Content); erst hinter dem Closing-Triple wie single-line |
| Decorator-Zeile | das führende `#` ist der Marker; weitere `#` sind **Content** |
| `ParseValueExpr` direkt (z. B. Funktionsargumente) | `#` ist **Content** (Funktionsargumente dürfen `#` enthalten) — Item-Werte erreichen `ParseValueExpr` jedoch schon comment-bereinigt |

In quoted regions ist `#` immer Content. `\#`escaped das `#` (entfernt den Kommentar-Start),
belässt aber den Backslash wörtlich im Wert. Das gilt **sowohl** für das Post-Comment-Splitten
von Single-Line-Werten als auch für das Scannen mehrzeiliger Literale (§8.1) — die
Kommentar-Erkennung ist damit newline-unabhängig; ein `\X` außerhalb Quotes escaped das
folgende Byte (es öffnet weder Kommentar noch Quote).

## 6. Auto-Coercion und Typen

**Auto-Coercion** (`InferType`, nie ein Fehler; unbekannte Formen → string):

- Quoted (alle Stile inkl. Triple) → **immer string**.
- Exakt `true`/`false` (case-sensitiv) → bool.
- Integer: Round-Trip sicher (`FormatInt(v) == input`), kein Vorzeichen/Leading-Zeros/Hex/
  Exponent, `|v| ≤ 9007199254740991` (JS `MAX_SAFE_INTEGER`) → int.
- Float: Round-Trip über `FormatFloat('g', -1, 64)` → float. **Abweichung zu JS:**
  Exponent-Schreibweisen (`1e-7`), `-0`, `.5`, `1.50` bleiben **strings**.
- `null` wird bewusst **nicht** gcoercet.

**Explizite Typen** (`ParseValue(raw, t)`, [`types.go`](../../internal/envspec/types.go)):
`string`, `int`, `float`, `bool`, `url`, `timestamp`, `path` (+ Aliase `integer`, `number`,
`boolean`, `datetime`, `text`; exakt, case-sensitiv). Pipeline: Unquote → **Trimmen**
(alle Typen außer string) → Validieren. **Leerer Inhalt überspringt die Validierung**
(zero typed fields). Typ-Validierung (M1-Basics):

| Typ | Regel |
|---|---|
| `int` | `strconv.ParseInt` base 10 (kein Hex) |
| `float` | `strconv.ParseFloat` (akzeptiert auch `inf`/`NaN`-Spellings) |
| `bool` | `t/true/yes/on/1` ↔ `f/false/no/off/0` (case-insensitive) |
| `url` | `net/url` Parse; scheme **und** host erforderlich (M1-Basics; Options-Set später) |
| `timestamp` | RFC 3339 |
| `path` | kein NUL-Byte |

`Value.Text` ist immer die kanonische Export-Form (z. B. int dezimal, timestamp RFC 3339,
url/path getrimmt ohne Normalisierung).

## 7. Expansion (`Expand`, E1S4)

Expansion gilt für Item-Werte, Dekorator-Werte und Funktionsargumente (rekursiv).
Ein-Durchgang-Semantik (keine Multi-Pass-Ordnung):

| Syntax | Ergibt |
|---|---|
| `'…'` | wörtlicher Literal-Abschnitt: keine Expansion, keine Escapes; unterminated = Fehler |
| `$NAME` | Ref; `NAME = [A-Za-z_][A-Za-z0-9_]*` (keine Dots) |
| `${NAME}` | Ref; Dots erlaubt (`[A-Za-z_][A-Za-z0-9_.]*`) |
| `${NAME:-default}` / `${NAME-default}` | Fallback; **Operatoren werden nicht unterschieden**; Default läuft bis zum passenden `}` (`{`/`}` werden beim Zählen mitgezählt, single-quoted Abschnitte übersprungen) |
| `$(cmd)` | Exec; Klammern balanciert, quote-/backslash-bewusst; Text bleibt raw; unbalanced = Fehler |
| `\$` | wörtliches `$` — **in allen Kontexten** (golock-Normalisierung) |
| sonstiges `$` / `\X` | `$` bzw. Backslash wörtlich |

- **golock-Abweichung 1:** Der Default ist selbst ein vollwertiges Expression —
  `${FOO:-$BAR}` ergibt `Fallback{Ref(FOO), Ref(BAR)}` (behebt den varlock-Multi-Pass-Defekt).
  `${FOO:-}` ergibt einen existierenden, leeren Default. **Defaults werden nicht getrimmt**
  ( Leading-Whitespace/Newlines sind Teil des Defaults — auch über Zeilen, §8).
- Gemischte Formen kollabieren zu Concat; eine einzelne Form wird direkt zurückgegeben
  (minimale Nesting).
- Zirkel-Erkennung ist **nicht** Parser-Aufgabe (loader-seitig, E2).

## 8. Literale, Calls und Mehrzeiligkeit (`ParseValueExpr`, E1S6/E1S5)

`ParseValueExpr` parst Wert-Ausdrücke über `Expand` hinaus (nur Parsen — Resolution/
Ausführung ist E2). Dispatch nach Trim:

```ebnf
object   := "{" [ entry { "," entry } [","] ] "}"
entry    := identifier "=" expr
array    := "[" [ expr { "," expr } [","] ] "]"
call     := identifier "(" [ arg { "," arg } [","] ] ")"
arg      := expr | identifier "=" expr        (* named; s. Limitierung unten *)
expr     := object | array | call | leaf
leaf     := Expand-Formen (§7): $VAR, ${…}, $(…), quoted, plain text
```

- **Objekte:** Keys sind Identifiers, Separator ist `=` (nicht JSON `:`); Trailing-Comma
  erlaubt; Werte nesten rekursiv.
- **Arrays:** Elemente nesten; Trailing-Comma erlaubt.
- **Calls:** positional + named gemischt, nestelbar. Named-Argumente werden als
  **Single-Entry-ExprObject** in `Args` repräsentiert (WP-Feldliste gibt `ExprCall` nur
  Name + []Expr). **Bekannte Limitierung (E2):** `fn({a=1})` (positional) und `fn(a=1)`
  (named) sind nicht unterscheidbar; Multi-Entry-Objekte sind eindeutig.
- **Unquoted Funktionsargumente** dürfen auf Tier-0 keine unquotierten
  Spaces/Tabs/Newlines (`\r`) enthalten — ein solches Argument ist ein Fehler
  (`fn(foo bar)`), **nie** ein String. Kommas auf Tier-0 sind Argument-Trenner,
  `)` schließt den Call; Spaces innerhalb nestseder Bracket/Quote-Ausdrücke sind fein.
- **Fallback-Regeln:**
  - Unparsebarer Wert, der mit `{` oder `[` beginnt → **verbatim Literal-String** (nie
    Fehler; der Fallback-Text wird **nicht** expandiert — ein Fallback darf nie scheitern).
  - Wert, der wie ein Call aussieht (Identifier direkt vor `(`) aber nicht parst →
    **Fehler**, nie String.
  - Andere Expand-Syntaxfehler in Leaf-Positionen propagieren (E1S4-Vertrag).

### 8.1 Mehrzeilige Literale (E1S5)

Ein `{`/`[`/Call-Wert, dessen Öffner **nicht** auf der Öffnungszeile schließt,
konsumiert Folgezeilen bis das Bracket-Nest schließt (Parser-Schicht, `scanLiteral`):

- **`#`-Kommentare** außerhalb Quotes werden bis Zeilenende entfernt (§5);
  Whitespace zwischen Content und entferntem Kommentar ist Separators-Whitespace
  (ebenfalls entfernt). Comment-only-Zeilen tragen eine leere Zeile bei.
- **Zusammenführung:** Zeilen werden mit **LF** verbunden (CRLF vorgeschaltet normalisiert).
  Der rohe `ConfigItem.Value` enthält opener…closer **inklusive** Newlines, comment-frei.
- **Quotes** (`'`, `"`, Backtick, `\X`-Escapes) werden beim Scannen übersprungen; eine
  Quote, die ein Zeilenende offen lässt, läuft über die nächste Zeile weiter.
  `#` innerhalb Quotes ist Content.
- **Schließzeile:** hinter dem schließenden Bracket ist nur Whitespace oder ein
  `#`-Kommentar erlaubt (Post-Value-Kommentar, gleiche Regeln wie single-line);
  sonst `*ParseError` (`unexpected content after closing bracket`).
- **Unterminated** bis EOF:
  - Wurde auf der Öffnungszeile ein `#`-Kommentar gestrippt (der Wert schließt aber nie),
    gilt das **single-line-Verhalten wie vor E1S5**: Raw-Capture bis zum `#`, Rest ist
    Post-Value-Kommentar (`A=fn(a#b)` → Wert `fn(a` + Kommentar `#b)`) — kein
    Document-Killer.
  - Sonst `*ParseError` am Wert-Start: bleibt der Wert auf der Öffnungszeile
    (`A={"x": "b}`, `A={`), lautet die Message `unterminated value`; erstreckt sich das
    Scannen über mehrere Zeilen (`BAD={\nx=1`), `unterminated multi-line value`.
  Damit gilt seit E1S5: ein geöffneter `{`/`[`/Call-Wert **muss** schließen
  (vorher blieb `FOO={` ein roher String-Wert).
- **Single-line-Regression:** Schließt der Öffner auf der Öffnungszeile, gilt exakt die
  alte Verhalten — Raw-Capture via Post-Comment-Split, Trailing-Content bleibt im Wert
  (Literal-Fallback-Domäne), keine Zeilen-Konsumtion.
- **Expr-Sicht:** `ParseValueExpr` selbst stripspt keine Kommentare (Item-Werte kommen
  comment-bereinigt an); Bracket-Scanning und Part-Trimming sind newline-agnostisch,
  mehrzeilige Rohwerte parsen direkt.

## 9. Fehlermodell

Alle Syntaxfehler sind `*ParseError` mit `Message`, `Line`, `Column`, `Offset`
(1-based Line/Column; Offset auf Originaltext inkl. CRLF). Der Parser bricht am ersten
Fehler ab. Werte-Ebene (`ParseValue`/`ParseValueExpr`) liefert gewöhnliche Errors
(`errors.As`-tauglich, `callSyntaxError` intern für Call-Formen); kein Panic.

## 10. Nicht-Ziele (M1)

Resolution/Referenz-Auflösung, Exec-Ausführung, `@type`-Wiring, Options-Validierung,
Sensitivität/Redaction, Codegen, `Config.Items`-Sorting und Backslash-`\\`-Unescape-Kollaps
(s. `docs/tasks/E1S5.md` Out-of-scope: separate Follow-ups).