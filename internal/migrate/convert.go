package migrate

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ripmav/golock/internal/encryption"
	"github.com/ripmav/golock/internal/envspec"
	"github.com/ripmav/golock/internal/resolve"
)

// reasonCLIMissing is the mark reason when the varlock CLI is absent.
const reasonCLIMissing = "varlock CLI not found on PATH (mediation unavailable)"

// SyntaxError is a migration-blocking error in one source file.
type SyntaxError struct {
	// File is the file name relative to the project directory.
	File string
	// Line is the 1-based source line.
	Line int
	// Column is the 1-based source column (0 when unknown).
	Column int
	// Message describes the problem.
	Message string
}

// Error implements the error interface.
func (e *SyntaxError) Error() string {
	if e.Column > 0 {
		return fmt.Sprintf("migrate: %s:%d:%d: %s", e.File, e.Line, e.Column, e.Message)
	}
	return fmt.Sprintf("migrate: %s:%d: %s", e.File, e.Line, e.Message)
}

// parseProjectFile parses one file with the golock grammar first (the
// WP E13S1 parser strategy); the dedicated varlock reader takes over
// only where the golock grammar genuinely fails. envspec is never
// loosened for varlock input.
func parseProjectFile(name string, data []byte) (*envspec.File, error) {
	file, err := envspec.Parse(string(data))
	if err == nil {
		return file, nil
	}
	if _, ok := errors.AsType[*envspec.ParseError](err); !ok {
		return nil, fmt.Errorf("migrate: %s: %w", name, err)
	}
	vfile, verr := parseVarlock(string(data))
	if verr != nil {
		return nil, &SyntaxError{File: name, Line: verr.Line, Column: verr.Column, Message: verr.Message}
	}
	return vfile, nil
}

// items returns the ConfigItem nodes of the file in source order.
func items(f *envspec.File) []*envspec.ConfigItem {
	var out []*envspec.ConfigItem
	for _, n := range f.Nodes {
		if ci, ok := n.(*envspec.ConfigItem); ok {
			out = append(out, ci)
		}
	}
	return out
}

// converter carries the per-run conversion dependencies.
type converter struct {
	decryptor   Decryptor
	keyPair     *encryption.KeyPair
	noKeyReason string
	// encFileCount maps a key to the files carrying an encrypted
	// varlock value; more than one file means the key-based CLI
	// mediation cannot disambiguate (mark instead).
	encFileCount map[string]map[string]bool
}

// fileConversion is the conversion result of one file.
type fileConversion struct {
	name         string
	changed      bool
	converted    []byte
	edits        []edit
	changes      []Change
	marks        []MarkedItem
	placeholders []string
	// convertedItems are the items converted to a re-entry mark or a
	// placeholder — the verification tolerance candidates; whether a
	// key is tolerated depends on the merge winner (see Run).
	convertedItems map[*envspec.ConfigItem]bool
}

// convertFile converts one parsed file: every item value that needs a
// change becomes a line edit (plus the re-entry TODO comment), decorator
// lines get the builtin reference rename, and the edited text is rendered
// over the original (unchanged lines stay byte-identical).
func convertFile(ctx context.Context, sf *sourceFile, cv *converter) (*fileConversion, error) {
	fc := &fileConversion{name: sf.name, convertedItems: map[*envspec.ConfigItem]bool{}}
	lines := splitKeepEnd(string(sf.data))
	ranges := itemRanges(sf.ast, len(lines))

	for _, it := range items(sf.ast) {
		out, err := convertItem(ctx, cv, sf.name, it)
		if err != nil {
			return nil, err
		}
		if !out.changed {
			continue
		}
		r := ranges[it]
		prefix, eol := scanItemPrefix(lines[r.start-1])
		if prefix == "" {
			return nil, fmt.Errorf("migrate: %s:%d: internal: item line does not scan", sf.name, r.start)
		}
		text := prefix + out.newValue
		if it.PostComment != nil {
			text += " #" + it.PostComment.Raw
		}
		text += eol
		if out.mark {
			text = "# TODO(golock-migrate): re-encrypt " + it.Key + eol + text
			fc.marks = append(fc.marks, MarkedItem{
				File:     sf.name,
				Key:      it.Key,
				Line:     it.Position.Line,
				Required: isRequired(it.Decorators),
				Reason:   out.markReason,
			})
		}
		if out.placeholder {
			fc.placeholders = append(fc.placeholders, it.Key)
		}
		if out.mark || out.placeholder {
			fc.convertedItems[it] = true
		}
		fc.edits = append(fc.edits, edit{start: r.start, end: r.end, text: text})
		fc.changes = append(fc.changes, Change{
			File:   sf.name,
			Key:    it.Key,
			Line:   it.Position.Line,
			Action: out.action,
			Detail: out.detail,
		})
		fc.changed = true
	}

	// Decorator lines: rename builtin references in their raw text
	// (e.g. `@currentEnv=$VARLOCK_ENV` → `$GOLOCK_ENV`, which golock's
	// currentEnv step resolves through the GOLOCK_ENV built-in).
	for _, n := range sf.ast.Nodes {
		block, ok := n.(*envspec.CommentBlock)
		if !ok {
			continue
		}
		for _, c := range block.Comments {
			if c.Kind != envspec.CommentDecorator {
				continue
			}
			ln := c.Position.Line
			if ln < 1 || ln > len(lines) {
				return nil, fmt.Errorf("migrate: %s:%d: internal: decorator line out of range", sf.name, ln)
			}
			eol := lineEOL(lines[ln-1])
			body := strings.TrimSuffix(lines[ln-1], eol)
			renamed := renameBuiltinRefs(body)
			if renamed == body {
				continue
			}
			fc.edits = append(fc.edits, edit{start: ln, end: ln, text: renamed + eol})
			fc.changes = append(fc.changes, Change{
				File:   sf.name,
				Line:   ln,
				Action: ActionRenameRefs,
				Detail: "decorator: VARLOCK_*/_VARLOCK_* builtin reference(s) → GOLOCK_*/_GOLOCK_*",
			})
			fc.changed = true
		}
	}

	if !fc.changed {
		return fc, nil
	}
	converted, err := renderFile(string(sf.data), fc.edits)
	if err != nil {
		return nil, fmt.Errorf("migrate: %s: %w", sf.name, err)
	}
	fc.converted = converted
	return fc, nil
}

// itemOutcome is the conversion result of one item value.
type itemOutcome struct {
	newValue    string
	changed     bool
	mark        bool
	markReason  string
	placeholder bool
	action      Action
	detail      string
}

// convertItem converts one item: strict-key check, varlock() call
// conversion (re-encrypt / mark / placeholder) or the plain-value path
// (multi-line quoted conversion + builtin reference renames).
func convertItem(ctx context.Context, cv *converter, name string, it *envspec.ConfigItem) (itemOutcome, error) {
	syntaxErr := func(format string, args ...any) (itemOutcome, error) {
		return itemOutcome{}, &SyntaxError{
			File:    name,
			Line:    it.Position.Line,
			Column:  it.Position.Column,
			Message: fmt.Sprintf(format, args...),
		}
	}
	if !validGolockKey(it.Key) {
		return syntaxErr("key %q: the golock grammar allows only [A-Za-z_][A-Za-z0-9_]* (varlock key not expressible)", it.Key)
	}
	scan, err := scanVarlock(it.Value)
	if err != nil {
		return syntaxErr("value %q does not parse as an env-spec expression: %v", it.Value, err)
	}
	if scan.nested {
		return syntaxErr("varlock() call nested inside an expression — restructure the item value to a plain varlock(...) value")
	}
	if scan.call != nil {
		return convertVarlockCall(ctx, cv, name, it, scan.call)
	}
	return convertPlainValue(name, it)
}

// convertVarlockCall converts a top-level varlock() call: the
// "local:<payload>" form is re-encrypted through mediation (or marked),
// any other literal form is the prompt of a golock() placeholder.
func convertVarlockCall(ctx context.Context, cv *converter, name string, it *envspec.ConfigItem, call *envspec.Expr) (itemOutcome, error) {
	if len(call.Args) != 1 || call.Args[0].Kind != envspec.ExprLiteral {
		return itemOutcome{}, &SyntaxError{
			File:    name,
			Line:    it.Position.Line,
			Column:  it.Position.Column,
			Message: fmt.Sprintf("varlock() call with %d literal-argument slot(s): only varlock(\"local:…\") and varlock(<prompt>) are supported", len(call.Args)),
		}
	}
	text := unquoteOuter(call.Args[0].Text)
	if !strings.HasPrefix(text, "local:") {
		return itemOutcome{
			newValue:    "golock(" + call.Args[0].Text + ")",
			changed:     true,
			placeholder: true,
			action:      ActionPlaceholder,
			detail:      "varlock(…) → golock(…) (prompt preserved)",
		}, nil
	}

	mark := func(reason string) (itemOutcome, error) {
		return itemOutcome{
			newValue:   "",
			changed:    true,
			mark:       true,
			markReason: reason,
			action:     ActionMark,
			detail:     fmt.Sprintf("varlock(\"local:…\") → emptied, marked for re-entry (%s)", reason),
		}, nil
	}
	if len(cv.encFileCount[it.Key]) > 1 {
		return mark("encrypted in multiple files — varlock CLI mediation resolves by key; re-enter per file")
	}
	if cv.keyPair == nil {
		return mark(cv.noKeyReason)
	}
	plaintext, derr := cv.decryptor.Decrypt(ctx, it.Key)
	if derr != nil {
		if errors.Is(derr, ErrCLINotFound) {
			return mark(reasonCLIMissing)
		}
		return mark(fmt.Sprintf("varlock CLI mediation failed: %v", derr))
	}
	envelope, eerr := encryption.Encrypt(cv.keyPair.Public, []byte(plaintext))
	if eerr != nil {
		return itemOutcome{}, &SyntaxError{
			File:    name,
			Line:    it.Position.Line,
			Column:  it.Position.Column,
			Message: fmt.Sprintf("re-encrypt item %q: %v", it.Key, eerr),
		}
	}
	newRaw := resolve.GolockResolverName + `("` + resolve.LocalPrefix +
		base64.StdEncoding.EncodeToString(envelope) + `")`
	return itemOutcome{
		newValue: newRaw,
		changed:  true,
		action:   ActionReEncrypt,
		detail:   fmt.Sprintf("varlock(\"local:…\") → golock(\"local:…\") (re-encrypted for key %q)", encryption.DefaultKeyID),
	}, nil
}

// convertPlainValue handles a value without a varlock() call: a
// multi-line quoted value is converted to the golock triple-quoted form
// when the semantics survive verbatim (hard error otherwise); every
// other value only gets the builtin reference rename.
func convertPlainValue(name string, it *envspec.ConfigItem) (itemOutcome, error) {
	if newRaw, ok, err := convertMultiLineQuoted(name, it, it.Value); err != nil {
		return itemOutcome{}, err
	} else if ok {
		return itemOutcome{
			newValue: newRaw,
			changed:  true,
			action:   ActionTripleQuote,
			detail:   "multi-line quoted value → triple-quoted (content preserved raw)",
		}, nil
	}
	if renamed := renameBuiltinRefs(it.Value); renamed != it.Value {
		return itemOutcome{
			newValue: renamed,
			changed:  true,
			action:   ActionRenameRefs,
			detail:   "VARLOCK_*/_VARLOCK_* builtin reference(s) → GOLOCK_*/_GOLOCK_*",
		}, nil
	}
	return itemOutcome{}, nil
}

// convertMultiLineQuoted rewrites a multi-line single/double/backtick
// quoted value into the golock triple-quoted form. The conversion is
// semantics-preserving only when the content carries nothing the
// triple-quoted form would change: no `$` (expansion), no backslash
// (escapes) and no closing-triple sequence. ok is false when raw is not
// a multi-line quoted value (single-line and already-triple forms).
func convertMultiLineQuoted(name string, it *envspec.ConfigItem, raw string) (newRaw string, ok bool, err error) {
	syntaxErr := func(format string, args ...any) (string, bool, error) {
		return "", false, &SyntaxError{
			File:    name,
			Line:    it.Position.Line,
			Column:  it.Position.Column,
			Message: fmt.Sprintf(format, args...),
		}
	}
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 2 || !strings.Contains(trimmed, "\n") {
		return "", false, nil
	}
	q := trimmed[0]
	if (q != '\'' && q != '"' && q != '`') || trimmed[len(trimmed)-1] != q {
		return "", false, nil
	}
	if strings.HasPrefix(trimmed, `"""`) || strings.HasPrefix(trimmed, "```") {
		return "", false, nil // already a golock triple-quoted value
	}
	content := trimmed[1 : len(trimmed)-1]
	lead := raw[:len(raw)-len(strings.TrimLeft(raw, " \t"))]
	// The golock grammar has no triple-single-quote form: single-quoted
	// content becomes """…""" (raw in both grammars — single quotes
	// never expand, §4.3).
	var triple string
	switch q {
	case '`':
		triple = "```"
	default:
		triple = `"""`
	}
	if q != '\'' && strings.Contains(content, "$") {
		return syntaxErr("multi-line quoted value contains $ (expansion): the golock triple-quoted form is raw — rewrite the value (e.g. single line with \\n escapes)")
	}
	if strings.Contains(content, `\`) {
		return syntaxErr("multi-line quoted value contains escapes: the golock triple-quoted form is raw — rewrite the value (e.g. single line with \\n escapes)")
	}
	if strings.Contains(content, triple) {
		return syntaxErr("multi-line quoted value contains %q: cannot be wrapped in the golock triple-quoted form", triple)
	}
	// A trailing quote would merge with the closing triple: the parser
	// closes early and the remainder fails to parse (E13S1 bug review 3).
	if strings.HasSuffix(content, triple[:1]) {
		return syntaxErr("multi-line quoted value ends in a quote: it would merge with the closing %s — rewrite the value", triple)
	}
	return lead + triple + content + triple, true, nil
}

// isEncryptedVarlockValue reports whether a raw item value is a
// top-level varlock("local:…") call.
func isEncryptedVarlockValue(raw string) bool {
	if !strings.Contains(raw, "varlock(") {
		return false
	}
	ex, err := envspec.ParseValueExpr(raw)
	if err != nil {
		return false
	}
	return ex.Kind == envspec.ExprCall && ex.Name == "varlock" && len(ex.Args) == 1 &&
		ex.Args[0].Kind == envspec.ExprLiteral &&
		strings.HasPrefix(unquoteOuter(ex.Args[0].Text), "local:")
}

// varlockScan is the result of scanning one raw value for varlock() calls.
type varlockScan struct {
	// call is the top-level varlock() call (nil when the value is not one).
	call *envspec.Expr
	// nested reports a varlock() call inside another expression.
	nested bool
}

// scanVarlock parses a raw value and reports its varlock() call shape;
// values without the `varlock(` substring skip the parse entirely.
func scanVarlock(raw string) (varlockScan, error) {
	if !strings.Contains(raw, "varlock(") {
		return varlockScan{}, nil
	}
	ex, err := envspec.ParseValueExpr(raw)
	if err != nil {
		return varlockScan{}, err
	}
	if ex.Kind == envspec.ExprCall && ex.Name == "varlock" {
		return varlockScan{call: &ex}, nil
	}
	return varlockScan{nested: containsVarlockCall(ex)}, nil
}

// containsVarlockCall reports whether an expression tree contains a
// varlock() call anywhere below the top level.
func containsVarlockCall(ex envspec.Expr) bool {
	if ex.Kind == envspec.ExprCall && ex.Name == "varlock" {
		return true
	}
	if slices.ContainsFunc(ex.Args, containsVarlockCall) {
		return true
	}
	if slices.ContainsFunc(ex.Parts, containsVarlockCall) {
		return true
	}
	if ex.Ref != nil && containsVarlockCall(*ex.Ref) {
		return true
	}
	if ex.Default != nil && containsVarlockCall(*ex.Default) {
		return true
	}
	for _, e := range ex.Entries {
		if containsVarlockCall(e.Value) {
			return true
		}
	}
	return slices.ContainsFunc(ex.Elements, containsVarlockCall)
}

// isRequired reports whether an item carries an explicit @required
// decorator (bare, or a value form that is not `false`; dynamic
// conditions count as required — conservative reporting).
func isRequired(decs []*envspec.Decorator) bool {
	for _, d := range decs {
		if d.Name != "required" {
			continue
		}
		if d.Kind == envspec.DecoratorBare || d.Kind == envspec.DecoratorCall {
			return true
		}
		if strings.TrimSpace(d.Raw) != "false" {
			return true
		}
	}
	return false
}

// validGolockKey reports whether key matches the strict golock key
// grammar [A-Za-z_][A-Za-z0-9_]* (the envspec parser rule).
func validGolockKey(key string) bool {
	if key == "" || !isKeyStart(key[0]) {
		return false
	}
	for i := 1; i < len(key); i++ {
		if !isKeyChar(key[i]) {
			return false
		}
	}
	return true
}

func isKeyStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isKeyChar(c byte) bool { return isKeyStart(c) || (c >= '0' && c <= '9') }

// unquoteOuter strips one layer of surrounding matching quotes (double
// quote or backtick) from a call-argument literal — the same
// normalization the golock() resolver applies (resolve.unquoteOuter);
// single-quoted sections arrive unquoted from the expansion parser.
func unquoteOuter(text string) string {
	if len(text) >= 2 {
		if q := text[0]; (q == '"' || q == '`') && text[len(text)-1] == q {
			return text[1 : len(text)-1]
		}
	}
	return text
}
