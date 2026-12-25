package codegen

import (
	"strings"
)

// JavaEnvEmitterName is the decorator name of the Java emitter.
const JavaEnvEmitterName = "generateJavaEnv"

// JavaEnvEmitter generates the Java env record: a record Env (one
// component per schema key, @JsonProperty-mapped for Jackson), a
// SENSITIVE_KEYS set following the E4S1 sensitivity model and a
// load() factory reading the process environment (functional analysis
// §4.7: "@generateJavaEnv() (Java 17+, Jackson)").
//
// Clean-room contract (golock's own design, ADR 0002 / D1): the
// generated record is the type definition — component names are the
// camelCased schema keys, every component is a String, and load() maps
// a missing variable to the empty string (the golock Go-emitter
// contract, mirrored here; E8S2 D-4). The Java 17+ feature used is
// records; the Jackson note maps the components back to the original
// environment variable names for JSON serialization: a component whose
// camelCase name differs from the key carries
// @JsonProperty("KEY"). Schema keys are grammar-safe
// ([A-Za-z_][A-Za-z0-9_]*); Java keywords get a trailing underscore
// (the Java convention for keyword collisions in generated code), and
// so do the names a record component cannot take without breaking the
// compilation — the emitter's static load() and Object's no-arg method
// names (javaReservedComponents, E8S3 bug round 1, bug 2) — so the
// generated record compiles for every grammar-valid key. The Jackson
// import is emitted only when the record has components (the E8S2
// Go-template precedent: import "os" only when the struct has
// fields). No emitter-specific options (the analysis lists only the
// common args); unknown arguments are rejected (requireNoOptions).
type JavaEnvEmitter struct{}

// NewJavaEnvEmitter returns the built-in @generateJavaEnv emitter.
func NewJavaEnvEmitter() *JavaEnvEmitter { return &JavaEnvEmitter{} }

// Name implements Emitter.
func (*JavaEnvEmitter) Name() string { return JavaEnvEmitterName }

// javaMember renders a schema key as a Java component name: camelCase
// (API_KEY → apiKey, DATABASE_URL → databaseUrl); Java keywords and
// the reserved record component names (javaReservedComponents) get a
// trailing underscore; the bare "_" key cannot be rendered.
func javaMember(key string) (string, bool) {
	name, ok := camelCase(key)
	if !ok {
		return "", false
	}
	if javaKeywords[name] || javaReservedComponents[name] {
		name += "_"
	}
	return name, true
}

// javaKeywords are the Java keywords and literals (Java 17; the
// reserved identifier _ is handled by the bare-"_" rejection — it is
// not a valid identifier since Java 9).
var javaKeywords = map[string]bool{
	"abstract": true, "assert": true, "boolean": true, "break": true,
	"byte": true, "case": true, "catch": true, "char": true,
	"class": true, "const": true, "continue": true, "default": true,
	"do": true, "double": true, "else": true, "enum": true,
	"extends": true, "final": true, "finally": true, "float": true,
	"for": true, "goto": true, "if": true, "implements": true,
	"import": true, "instanceof": true, "int": true, "interface": true,
	"long": true, "native": true, "new": true, "package": true,
	"private": true, "protected": true, "public": true, "return": true,
	"short": true, "static": true, "strictfp": true, "super": true,
	"switch": true, "synchronized": true, "this": true, "throw": true,
	"throws": true, "transient": true, "try": true, "void": true,
	"volatile": true, "while": true, "false": true, "true": true,
	"null": true,
}

// javaReservedComponents are the names a record component cannot take
// without breaking the compilation of the generated record (E8S3 bug
// round 1, bug 2); a key rendering to one of them gets a trailing
// underscore (the javaKeywords mechanism):
//
//   - load: the emitter's static load() factory — the record accessor
//     load() of a component named load clashes with it ("invalid
//     accessor method in record Env", verified with javac 21).
//   - hashCode, toString, wait, getClass, clone, finalize, notify,
//     notifyAll: the no-arg method names of java.lang.Object — javac
//     rejects them as record component names outright ("illegal record
//     component name", verified with javac 21). equals is NOT
//     reserved: Object.equals takes a parameter, so the no-arg accessor
//     of an equals component does not clash (javac accepts it).
var javaReservedComponents = map[string]bool{
	"clone": true, "finalize": true, "getClass": true, "hashCode": true,
	"load": true, "notify": true, "notifyAll": true, "toString": true,
	"wait": true,
}

// Generate implements Emitter: it renders the generated Java record.
// The output is deterministic and always ends in a newline, so the
// same Request always produces byte-identical output.
func (*JavaEnvEmitter) Generate(req Request) ([]byte, error) {
	if err := requireNoOptions(JavaEnvEmitterName, req); err != nil {
		return nil, err
	}
	names, err := memberNames(JavaEnvEmitterName, "Java", req.Keys, javaMember)
	if err != nil {
		return nil, err
	}
	var sensitive []string
	for _, key := range req.Keys {
		if key.Sensitive {
			sensitive = append(sensitive, key.Name)
		}
	}
	var sb strings.Builder
	sb.WriteString("// " + doNotEdit + "\n" +
		"\n")
	if len(req.Keys) > 0 {
		// The Jackson import is only referenced by the @JsonProperty
		// annotations of the components — a key-less record would
		// carry it unused (the E8S2 Go-template precedent: import
		// "os" only when the struct has fields).
		sb.WriteString("import com.fasterxml.jackson.annotation.JsonProperty;\n")
	}
	sb.WriteString("import java.util.Set;\n" +
		"\n" +
		"/**\n" +
		" * Env holds the environment variables defined in the golock schema.\n" +
		" *\n" +
		" * <p>Value-free type definitions: no values are embedded (schema definitions\n" +
		" * only). The accessors read the process environment; a missing variable\n" +
		" * yields the empty string. Requires Java 17+ (records) and Jackson\n" +
		" * (jackson-annotations / jackson-databind) for the JSON mapping.\n" +
		" *\n" +
		" * <p>Components are camelCased schema keys; @JsonProperty maps the component\n" +
		" * back to the environment variable name for Jackson.\n")
	for i, key := range req.Keys {
		sb.WriteString(" *\n" +
			" * @param " + names[i] + " " + lowerFirst(memberDoc(key)) + "\n")
	}
	sb.WriteString(" */\n")
	if len(names) == 0 {
		sb.WriteString("public record Env() {\n")
	} else {
		sb.WriteString("public record Env(\n")
		for i, key := range req.Keys {
			separator := ","
			if i == len(req.Keys)-1 {
				separator = ""
			}
			if names[i] != key.Name {
				sb.WriteString("        @JsonProperty(\"" + key.Name + "\") ")
			}
			sb.WriteString("String " + names[i] + separator + "\n")
		}
		sb.WriteString(") {\n")
	}
	sb.WriteString("\n" +
		"    /** SENSITIVE_KEYS lists the sensitive environment variable names (E4S1 sensitivity model). */\n" +
		"    public static final Set<String> SENSITIVE_KEYS = Set.of(")
	sb.WriteString(strings.Join(quoteStrings(sensitive), ", "))
	sb.WriteString(");\n")
	sb.WriteString("\n" +
		"    /**\n" +
		"     * load reads the schema's environment variables from the process\n" +
		"     * environment; a missing variable yields the empty string.\n" +
		"     */\n" +
		"    public static Env load() {\n")
	if len(names) == 0 {
		sb.WriteString("        return new Env();\n")
	} else {
		sb.WriteString("        return new Env(\n")
		for i, key := range req.Keys {
			separator := ","
			if i == len(req.Keys)-1 {
				separator = ""
			}
			sb.WriteString("                System.getenv().getOrDefault(\"" + key.Name + "\", \"\")" + separator + "\n")
		}
		sb.WriteString("        );\n")
	}
	sb.WriteString("    }\n" +
		"}\n")
	return []byte(sb.String()), nil
}
