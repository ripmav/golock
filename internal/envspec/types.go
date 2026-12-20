package envspec

// Type identifies the canonical value type of a parsed value (WP E1S2).
//
// The zero value is TypeString: string is the default type whenever no
// explicit type is given (the @type wiring itself is E1S3).
type Type uint8

const (
	// TypeString is the default type; values are kept as text.
	TypeString Type = iota
	// TypeInt is a base-10 integer.
	TypeInt
	// TypeFloat is a floating-point number.
	TypeFloat
	// TypeBool is a boolean.
	TypeBool
	// TypeURL is a URL; M1 basics only (scheme + host required, no option
	// set yet).
	TypeURL
	// TypeTimestamp is an RFC 3339 timestamp.
	TypeTimestamp
	// TypePath is a filesystem path (no NUL bytes).
	TypePath
)

// String returns the canonical name of the type.
func (t Type) String() string {
	switch t {
	case TypeString:
		return "string"
	case TypeInt:
		return "int"
	case TypeFloat:
		return "float"
	case TypeBool:
		return "bool"
	case TypeURL:
		return "url"
	case TypeTimestamp:
		return "timestamp"
	case TypePath:
		return "path"
	default:
		return "unknown"
	}
}

// typeAliases maps the non-canonical type names onto canonical types
// (WP E1S2 scope item 3).
var typeAliases = map[string]Type{
	"integer":  TypeInt,
	"number":   TypeFloat,
	"boolean":  TypeBool,
	"datetime": TypeTimestamp,
	"text":     TypeString,
}

// ParseType resolves a type name — canonical or alias — to a Type.
// Matching is exact and case-sensitive; the second result reports
// whether the name is known.
func ParseType(name string) (Type, bool) {
	switch name {
	case "string":
		return TypeString, true
	case "int":
		return TypeInt, true
	case "float":
		return TypeFloat, true
	case "bool":
		return TypeBool, true
	case "url":
		return TypeURL, true
	case "timestamp":
		return TypeTimestamp, true
	case "path":
		return TypePath, true
	}
	if t, ok := typeAliases[name]; ok {
		return t, true
	}
	return TypeString, false
}
