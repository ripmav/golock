package codegen

import (
	"strings"
)

// PwshEnvEmitterName is the decorator name of the PowerShell emitter.
const PwshEnvEmitterName = "generatePwshEnv"

// PwshEnvEmitter generates the PowerShell env module: a GolockEnv
// class (one [string] property per schema key), a GolockSensitiveKeys
// list following the E4S1 sensitivity model and a Get-GolockEnv
// function reading the process environment (functional analysis §4.7:
// "@generatePwshEnv() (PS 7.4+)").
//
// Clean-room contract (golock's own design, ADR 0002 / D1): the
// generated module is the type definition — property names are the
// PascalCased schema keys, every property is a [string], and
// Get-GolockEnv maps a missing variable ($env:KEY is $null) to the
// empty string via an explicit [string] cast (the golock Go-emitter
// contract, mirrored here; E8S2 D-4). The Golock prefix on the class,
// the function and the variable keeps the session namespace clean
// (the PowerShell convention; a clean-room choice — the analysis lists
// no naming option). Schema keys are grammar-safe
// ([A-Za-z_][A-Za-z0-9_]*); PascalCase uppercases the first rune of
// every key, so a property name can never collide with a (lowercase)
// PowerShell keyword — no keyword handling is needed (the same
// argument as the E8S2 Go emitter). No emitter-specific options (the
// analysis lists only the common args); unknown arguments are rejected
// (requireNoOptions).
type PwshEnvEmitter struct{}

// NewPwshEnvEmitter returns the built-in @generatePwshEnv emitter.
func NewPwshEnvEmitter() *PwshEnvEmitter { return &PwshEnvEmitter{} }

// Name implements Emitter.
func (*PwshEnvEmitter) Name() string { return PwshEnvEmitterName }

// Generate implements Emitter: it renders the generated PowerShell
// module. The output is deterministic and always ends in a newline, so
// the same Request always produces byte-identical output.
func (*PwshEnvEmitter) Generate(req Request) ([]byte, error) {
	if err := requireNoOptions(PwshEnvEmitterName, req); err != nil {
		return nil, err
	}
	names, err := memberNames(PwshEnvEmitterName, "PowerShell", req.Keys, pascalCase)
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
	sb.WriteString("# " + doNotEdit + "\n" +
		"\n" +
		"# GolockEnv is the environment contract defined by the golock schema.\n" +
		"#\n" +
		"# Value-free type definitions: no values are embedded (schema definitions\n" +
		"# only). Get-GolockEnv reads the process environment; a missing variable\n" +
		"# yields the empty string (the [string] cast maps $null to ''). Targets\n" +
		"# PowerShell 7.4+.\n")
	if len(names) == 0 {
		sb.WriteString("class GolockEnv {\n}\n")
	} else {
		sb.WriteString("class GolockEnv {\n")
		for i, key := range req.Keys {
			sb.WriteString("    # " + memberDoc(key) + "\n")
			sb.WriteString("    [string]$" + names[i] + "\n")
		}
		sb.WriteString("}\n")
	}
	sb.WriteString("\n" +
		"# GolockSensitiveKeys lists the sensitive environment variable names (E4S1 sensitivity model).\n" +
		"$GolockSensitiveKeys = [string[]]@(")
	sb.WriteString(strings.Join(quoteStrings(sensitive), ", "))
	sb.WriteString(")\n")
	sb.WriteString("\n" +
		"# Get-GolockEnv reads the schema's environment variables from the process\n" +
		"# environment; a missing variable yields the empty string.\n" +
		"function Get-GolockEnv {\n")
	if len(names) == 0 {
		sb.WriteString("    return [GolockEnv]::new()\n")
	} else {
		sb.WriteString("    $result = [GolockEnv]::new()\n")
		for i, key := range req.Keys {
			sb.WriteString("    $result." + names[i] + " = [string]$env:" + key.Name + "\n")
		}
		sb.WriteString("    return $result\n")
	}
	sb.WriteString("}\n")
	return []byte(sb.String()), nil
}
