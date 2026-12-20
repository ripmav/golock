// Package errs provides the unified golock error model (WP E2S6).
//
// It defines the diagnostic classes Schema, Validation, Coercion and
// Resolution plus Warning, each carrying a message and an optional
// Location (file:line and/or item key). It also provides Scrubbing:
// replacing sensitive values (e.g. secrets from `@sensitive`-decorated
// items) in messages with a redaction placeholder, so secrets never
// leak into error output (§6.2 inspiration, clean-room).
//
// The package is stdlib-only (T1) and additive: existing packages
// (envspec/load/resolve/typeconv) are not rewired by E2S6; callers may
// wrap their errors with these types incrementally.
package errs

import (
	"fmt"
	"strings"
)

// Class identifies the class of a diagnostic.
type Class uint8

const (
	// ClassSchema marks a structural/format problem in the env-spec
	// document (parse-level).
	ClassSchema Class = iota
	// ClassValidation marks a semantic rule violation on an item.
	ClassValidation
	// ClassCoercion marks a value-to-type conversion failure.
	ClassCoercion
	// ClassResolution marks a failure while resolving a value
	// (current env, import, command, prompt).
	ClassResolution
	// ClassWarning marks a non-fatal condition.
	ClassWarning
)

// String returns the canonical class name.
func (c Class) String() string {
	switch c {
	case ClassSchema:
		return "schema"
	case ClassValidation:
		return "validation"
	case ClassCoercion:
		return "coercion"
	case ClassResolution:
		return "resolution"
	case ClassWarning:
		return "warning"
	default:
		return "unknown"
	}
}

// Location locates a diagnostic in a parsed document.
//
// File/Line point at file:line (1-based); Line 0 means unknown. Item
// names the item key (e.g. "DATABASE_URL") when the diagnostic is tied
// to a specific item. Both may be set; the zero Location means
// "no location information".
type Location struct {
	File string
	Line int
	Item string
}

// String renders the location as "file:line", the item key, or
// "file:line (item)" when both are known; empty when unknown.
func (l Location) String() string {
	filePart := ""
	if l.File != "" {
		filePart = l.File
		if l.Line > 0 {
			filePart = fmt.Sprintf("%s:%d", l.File, l.Line)
		}
	}
	switch {
	case filePart != "" && l.Item != "":
		return filePart + " (" + l.Item + ")"
	case filePart != "":
		return filePart
	default:
		return l.Item
	}
}

// diagnostic is the shared payload of all diagnostic types.
type diagnostic struct {
	class Class
	msg   string
	loc   Location
	cause error
}

// Class returns the diagnostic class.
func (d diagnostic) Class() Class { return d.class }

// Message returns the diagnostic message.
func (d diagnostic) Message() string { return d.msg }

// Location returns the diagnostic location.
func (d diagnostic) Location() Location { return d.loc }

// Unwrap returns the wrapped cause, or nil.
func (d diagnostic) Unwrap() error { return d.cause }

// Error renders "class: message" with an optional "location: " segment
// ("class: location: message" when a location is known).
func (d diagnostic) Error() string {
	var b strings.Builder
	b.WriteString(d.class.String())
	b.WriteString(": ")
	if loc := d.loc.String(); loc != "" {
		b.WriteString(loc)
		b.WriteString(": ")
	}
	b.WriteString(d.msg)
	return b.String()
}

// withMessage returns a copy of the diagnostic with a replaced message.
func (d diagnostic) withMessage(msg string) diagnostic {
	d.msg = msg
	return d
}

// SchemaError reports a structural/format problem in the env-spec
// document. Use errors.As to recover the concrete type.
type SchemaError struct{ diagnostic }

// ValidationError reports a semantic rule violation on an item.
type ValidationError struct{ diagnostic }

// CoercionError reports a value-to-type conversion failure.
type CoercionError struct{ diagnostic }

// ResolutionError reports a failure while resolving a value.
type ResolutionError struct{ diagnostic }

// Warning reports a non-fatal condition. It implements error so it can
// be collected alongside failures, but it must not abort processing.
type Warning struct{ diagnostic }

// NewSchemaError creates a *SchemaError.
func NewSchemaError(msg string, loc Location) *SchemaError {
	return &SchemaError{diagnostic{class: ClassSchema, msg: msg, loc: loc}}
}

// NewValidationError creates a *ValidationError.
func NewValidationError(msg string, loc Location) *ValidationError {
	return &ValidationError{diagnostic{class: ClassValidation, msg: msg, loc: loc}}
}

// NewCoercionError creates a *CoercionError.
func NewCoercionError(msg string, loc Location) *CoercionError {
	return &CoercionError{diagnostic{class: ClassCoercion, msg: msg, loc: loc}}
}

// NewResolutionError creates a *ResolutionError.
func NewResolutionError(msg string, loc Location) *ResolutionError {
	return &ResolutionError{diagnostic{class: ClassResolution, msg: msg, loc: loc}}
}

// NewWarning creates a *Warning.
func NewWarning(msg string, loc Location) *Warning {
	return &Warning{diagnostic{class: ClassWarning, msg: msg, loc: loc}}
}

// WrapSchema wraps cause in a *SchemaError with the given message and
// location.
func WrapSchema(cause error, msg string, loc Location) *SchemaError {
	return &SchemaError{diagnostic{class: ClassSchema, msg: msg, loc: loc, cause: cause}}
}

// WrapValidation wraps cause in a *ValidationError.
func WrapValidation(cause error, msg string, loc Location) *ValidationError {
	return &ValidationError{diagnostic{class: ClassValidation, msg: msg, loc: loc, cause: cause}}
}

// WrapCoercion wraps cause in a *CoercionError.
func WrapCoercion(cause error, msg string, loc Location) *CoercionError {
	return &CoercionError{diagnostic{class: ClassCoercion, msg: msg, loc: loc, cause: cause}}
}

// WrapResolution wraps cause in a *ResolutionError.
func WrapResolution(cause error, msg string, loc Location) *ResolutionError {
	return &ResolutionError{diagnostic{class: ClassResolution, msg: msg, loc: loc, cause: cause}}
}

// plainError is the unexported result type of ScrubErr for foreign
// (non-errs) errors: it keeps the original message (scrubbed) without
// a class/location prefix.
type plainError struct{ diagnostic }

// Error renders only the scrubbed message.
func (p plainError) Error() string { return p.msg }
