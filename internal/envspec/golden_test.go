package envspec_test

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ripmav/golock/internal/envspec"
)

// Golden-Test-Suite (WP E1S5): document-driven goldens for the env-spec
// parser. Every file in testdata/spec/*.golden is self-describing:
//
//   - normal files: one or more env-spec input documents separated by
//     lines reading `===DOC===`, then the line `===RENDER===`, then the
//     expected canonical renderings separated by `===DOC===` in the same
//     order (structure + per-item value layers: inferred type, typed
//     parse, expression tree). A document is its lines joined with LF
//     and carries no trailing newline — a trailing blank line in the
//     input is not representable (it is the file's final newline); cover
//     BlankLine nodes mid-document instead.
//   - types.golden: a `===TYPES===` table (`type<TAB>raw` per line), then
//     `===RESULT===`, then the expected ParseValue rendering per case.
//
// Regenerate after intentional behavior changes with:
//
//	go test ./internal/envspec -update
//
// The renderer lives here (test-only); the library itself stays free of
// presentation code. Layout rationale: docs/tasks/E1S5.log.md.
var goldenUpdate = flag.Bool("update", false, "update golden files in testdata/spec")

const (
	goldenDocMarker       = "===RENDER==="
	goldenDocSep          = "===DOC==="
	goldenTypesMarker     = "===TYPES==="
	goldenTypesResultMark = "===RESULT==="
)

func TestSpecGolden(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "spec", "*.golden"))
	if err != nil {
		t.Fatalf("glob goldens: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("no golden files in testdata/spec")
	}
	for _, path := range files {
		t.Run(strings.TrimSuffix(filepath.Base(path), ".golden"), func(t *testing.T) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read golden: %v", err)
			}
			content := string(data)
			if strings.HasPrefix(content, goldenTypesMarker) {
				runGoldenTypes(t, path, content)
				return
			}
			runGoldenDocument(t, path, content)
		})
	}
}

// runGoldenDocument splits the golden at the ===RENDER=== marker line:
// the lines before are the input documents (`===DOC===`-separated), the
// lines after the expected renderings in the same order.
func runGoldenDocument(t *testing.T, path, content string) {
	t.Helper()
	lines := strings.Split(content, "\n")
	markerIdx := -1
	for i, ln := range lines {
		if ln == goldenDocMarker {
			markerIdx = i
			break
		}
	}
	if markerIdx < 0 {
		if !*goldenUpdate {
			t.Fatalf("golden %s: missing %q marker line", path, goldenDocMarker)
		}
		// Fresh input file: generate the whole golden.
		inputs := lines
		renders := make([]string, 0, len(inputs))
		for _, d := range splitDocSection(inputs) {
			renders = append(renders, renderDocument(d))
		}
		writeGoldenDocUpdate(t, path, inputs, renders, content)
		return
	}
	docs := splitDocSection(lines[:markerIdx])
	wants := splitDocSection(lines[markerIdx+1:])
	got := make([]string, len(docs))
	for i, d := range docs {
		got[i] = renderDocument(d)
	}
	if *goldenUpdate {
		writeGoldenDocUpdate(t, path, lines[:markerIdx], got, content)
		return
	}
	if len(docs) != len(wants) {
		t.Fatalf("golden %s: %d input document(s) but %d expected rendering(s)", path, len(docs), len(wants))
	}
	for i := range docs {
		if got[i] != wants[i] {
			t.Errorf("document %d does not match golden %s:\ngot:\n%s\nwant:\n%s", i+1, path, got[i], wants[i])
		}
	}
}

// writeGoldenDocUpdate rewrites a document golden: input lines, marker,
// then the renders separated by ===DOC===.
func writeGoldenDocUpdate(t *testing.T, path string, inputLines, renders []string, old string) {
	t.Helper()
	var out []string
	out = append(out, inputLines...)
	out = append(out, goldenDocMarker)
	for i, g := range renders {
		if i > 0 {
			out = append(out, goldenDocSep)
		}
		out = append(out, strings.Split(g, "\n")...)
	}
	newContent := strings.Join(out, "\n")
	if !strings.HasSuffix(newContent, "\n") {
		newContent += "\n"
	}
	if newContent != old {
		if err := os.WriteFile(path, []byte(newContent), 0o644); err != nil {
			t.Fatalf("update golden: %v", err)
		}
		t.Logf("updated %s", path)
	}
}

// splitDocSection splits lines at `===DOC===` separator lines and joins
// each group with LF (documents carry no trailing newline).
func splitDocSection(lines []string) []string {
	var docs []string
	var cur []string
	flush := func() {
		docs = append(docs, strings.Join(cur, "\n"))
		cur = nil
	}
	for _, ln := range lines {
		if ln == goldenDocSep {
			flush()
			continue
		}
		cur = append(cur, ln)
	}
	flush()
	return docs
}

// runGoldenTypes renders the ===TYPES=== table through ParseType +
// ParseValue (explicit-type matrix; the @type wiring itself is E2).
func runGoldenTypes(t *testing.T, path, content string) {
	t.Helper()
	lines := strings.Split(content, "\n")
	startIdx, endIdx := -1, -1
	for i, ln := range lines {
		if ln == goldenTypesMarker {
			startIdx = i
		}
		if startIdx >= 0 && ln == goldenTypesResultMark {
			endIdx = i
			break
		}
	}
	if startIdx < 0 || endIdx < 0 || endIdx <= startIdx {
		t.Fatalf("golden %s: malformed %s/%s sections", path, goldenTypesMarker, goldenTypesResultMark)
	}
	var b strings.Builder
	for _, ln := range lines[startIdx+1 : endIdx] {
		if ln == "" {
			continue
		}
		name, raw, ok := strings.Cut(ln, "\t")
		if !ok {
			t.Fatalf("golden %s: type case %q lacks a TAB separator", path, ln)
		}
		b.WriteString(renderTypeCase(name, raw))
	}
	got := b.String()
	want := strings.Join(lines[endIdx+1:], "\n")
	if *goldenUpdate {
		newContent := strings.Join(append(lines[:endIdx+1], strings.Split(got, "\n")...), "\n")
		if !strings.HasSuffix(newContent, "\n") {
			newContent += "\n"
		}
		if newContent != content {
			if err := os.WriteFile(path, []byte(newContent), 0o644); err != nil {
				t.Fatalf("update golden: %v", err)
			}
			t.Logf("updated %s", path)
		}
		return
	}
	if got != want {
		t.Errorf("rendering does not match golden %s:\ngot:\n%s\nwant:\n%s", path, got, want)
	}
}

func renderTypeCase(name, raw string) string {
	ty, known := envspec.ParseType(name)
	if !known {
		return fmt.Sprintf("%s %q -> ERROR unknown type\n", name, raw)
	}
	v, err := envspec.ParseValue(raw, ty)
	if err != nil {
		return fmt.Sprintf("%s %q -> ERROR %v\n", name, raw, err)
	}
	return fmt.Sprintf("%s %q -> %s\n", name, raw, valueDesc(v))
}

// renderDocument renders the full parse result of src in a canonical,
// diff-stable form: root decorators, then all nodes in source order with
// positions, comment bindings and decorators, plus the three value layers
// of every ConfigItem (inferred type, typed parse, expression tree).
func renderDocument(src string) string {
	f, err := envspec.Parse(src)
	if err != nil {
		return "parse-error: " + err.Error() + "\n"
	}
	var b strings.Builder
	for _, d := range f.RootDecorators {
		fmt.Fprintf(&b, "root-decorator %s %s raw=%q @%d:%d\n",
			d.Name, decorForm(d.Kind), d.Raw, d.Position.Line, d.Position.Column)
	}
	b.WriteString("nodes:\n")
	for _, n := range f.Nodes {
		switch node := n.(type) {
		case *envspec.ConfigItem:
			fmt.Fprintf(&b, "  item %s=%q @%d:%d\n", node.Key, node.Value,
				node.Position.Line, node.Position.Column)
			if len(node.PreComments) > 0 {
				parts := make([]string, 0, len(node.PreComments))
				for _, c := range node.PreComments {
					parts = append(parts, commentDesc(c))
				}
				fmt.Fprintf(&b, "    pre: %s\n", strings.Join(parts, " | "))
			}
			if node.PostComment != nil {
				fmt.Fprintf(&b, "    post: %s @%d:%d\n", commentDesc(node.PostComment),
					node.PostComment.Position.Line, node.PostComment.Position.Column)
			}
			for _, d := range node.Decorators {
				fmt.Fprintf(&b, "    decor %s %s raw=%q\n", d.Name, decorForm(d.Kind), d.Raw)
			}
			renderValueLayers(&b, node.Value)
		case *envspec.CommentBlock:
			fmt.Fprintf(&b, "  commentblock @%d:%d [%d comment(s)]\n",
				node.Position.Line, node.Position.Column, len(node.Comments))
			for _, c := range node.Comments {
				fmt.Fprintf(&b, "    %s\n", commentDesc(c))
			}
		case *envspec.Divider:
			fmt.Fprintf(&b, "  divider %q @%d:%d\n", node.Raw, node.Position.Line, node.Position.Column)
		case *envspec.BlankLine:
			fmt.Fprintf(&b, "  blank @%d:%d\n", node.Position.Line, node.Position.Column)
		default:
			fmt.Fprintf(&b, "  unknown-node %T\n", n)
		}
	}
	return b.String()
}

// renderValueLayers renders the value interpretation layers of a raw
// value: inferred type, typed parse under the inferred type, and the
// expression tree (ParseValueExpr).
func renderValueLayers(b *strings.Builder, raw string) {
	it := envspec.InferType(raw)
	fmt.Fprintf(b, "    infer: %s\n", it)
	if v, err := envspec.ParseValue(raw, it); err != nil {
		fmt.Fprintf(b, "    typed: ERROR %v\n", err)
	} else {
		fmt.Fprintf(b, "    typed: %s\n", valueDesc(v))
	}
	if e, err := envspec.ParseValueExpr(raw); err != nil {
		fmt.Fprintf(b, "    expr: ERROR %v\n", err)
	} else {
		fmt.Fprintf(b, "    expr: %s\n", exprDesc(e))
	}
}

func decorForm(k envspec.DecoratorKind) string {
	switch k {
	case envspec.DecoratorBare:
		return "bare"
	case envspec.DecoratorValue:
		return "value"
	case envspec.DecoratorCall:
		return "call"
	default:
		return "unknown"
	}
}

func commentDesc(c *envspec.Comment) string {
	kind := "plain"
	if c.Kind == envspec.CommentDecorator {
		kind = "decorator"
	}
	s := fmt.Sprintf("%s %q", kind, c.Raw)
	if c.CommentedItem {
		s += " commented-item"
	}
	return s
}

func valueDesc(v envspec.Value) string {
	var i int64
	var f float64
	var b bool
	var ts time.Time
	switch tv := v.(type) {
	case envspec.IntValue:
		i = tv.Int()
	case envspec.FloatValue:
		f = tv.Float()
	case envspec.BoolValue:
		b = tv.Bool()
	case envspec.TimeValue:
		ts = tv.Time()
	}
	s := fmt.Sprintf("text=%q int=%d float=%g bool=%t", v.Text(), i, f, b)
	if !ts.IsZero() {
		s += " time=" + ts.Format("2006-01-02T15:04:05Z07:00")
	}
	return s
}

// exprDesc renders an Expr tree in a compact single-line form. Literal
// texts are %-quoted so whitespace and newlines stay visible.
func exprDesc(e envspec.Expr) string {
	switch e.Kind {
	case envspec.ExprLiteral:
		return fmt.Sprintf("lit(%q)", e.Text)
	case envspec.ExprRef:
		return fmt.Sprintf("ref(%s)", e.Text)
	case envspec.ExprConcat:
		parts := make([]string, 0, len(e.Parts))
		for _, p := range e.Parts {
			parts = append(parts, exprDesc(p))
		}
		return "concat(" + strings.Join(parts, ", ") + ")"
	case envspec.ExprFallback:
		ref, def := "nil", "nil"
		if e.Ref != nil {
			ref = exprDesc(*e.Ref)
		}
		if e.Default != nil {
			def = exprDesc(*e.Default)
		}
		return fmt.Sprintf("fallback(%s, %s)", ref, def)
	case envspec.ExprExec:
		return fmt.Sprintf("exec(%q)", e.Text)
	case envspec.ExprCall:
		args := make([]string, 0, len(e.Args))
		for _, a := range e.Args {
			args = append(args, exprDesc(a))
		}
		return fmt.Sprintf("%s(%s)", e.Name, strings.Join(args, ", "))
	case envspec.ExprObject:
		entries := make([]string, 0, len(e.Entries))
		for _, en := range e.Entries {
			entries = append(entries, fmt.Sprintf("%s=%s", en.Key, exprDesc(en.Value)))
		}
		return "{" + strings.Join(entries, ", ") + "}"
	case envspec.ExprArray:
		elems := make([]string, 0, len(e.Elements))
		for _, el := range e.Elements {
			elems = append(elems, exprDesc(el))
		}
		return "[" + strings.Join(elems, ", ") + "]"
	default:
		return fmt.Sprintf("unknown-expr(%d)", int(e.Kind))
	}
}
