package typeconv

import (
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"golang.org/x/net/idna"
)

// builtinFactories are the ten core scalar types of WP E2S5. Factories
// receive positional option arguments; Convert receives already
// non-empty values (the empty-value rule lives in the registry wrapper).
// Per §4.4 all types except string trim leading/trailing whitespace
// before coercion; the string converter passes the value through as-is.
var builtinFactories = map[string]Factory{
	"string":  stringFactory,
	"number":  numberFactory,
	"boolean": booleanFactory,
	"port":    portFactory,
	"enum":    enumFactory,
	"url":     urlFactory,
	"domain":  domainFactory,
	"email":   emailFactory,
	"ip":      ipFactory,
	"uuid":    uuidFactory,
}

// simple is a Converter with a fixed name and a validate function.
// noTrim disables the §4.4 leading/trailing whitespace trim (only the
// string type keeps raw values verbatim).
type simple struct {
	name   string
	noTrim bool
	fn     func(raw string) (string, error)
}

func (s *simple) TypeName() string { return s.name }
func (s *simple) Convert(raw string) (string, error) {
	if !s.noTrim {
		raw = strings.TrimSpace(raw)
	}
	return s.fn(raw)
}

// stringFactory: identity, and the one type that does NOT trim —
// §4.4: "All types except string trim". The value is kept verbatim
// (whitespace included); whitespace-only values are still handled as
// empty by the registry wrapper before reaching here.
func stringFactory(args []string) (Converter, error) {
	if err := noArgs("string", args); err != nil {
		return nil, err
	}
	return &simple{name: "string", noTrim: true, fn: func(raw string) (string, error) { return raw, nil }}, nil
}

// numberFactory: base-10 integer or float via strconv.ParseFloat;
// canonical form round-trips through FormatFloat('g', -1, 64).
// NaN and ±Inf are rejected: ParseFloat accepts the "NaN"/"Inf"
// spellings, but their canonical forms break JSON export (§4.4 expects
// finite numbers). Unlike E1S2's parseTyped TypeFloat (which accepts
// them at the parse level), E2S5 validates strictly here.
func numberFactory(args []string) (Converter, error) {
	if err := noArgs("number", args); err != nil {
		return nil, err
	}
	return &simple{name: "number", fn: func(raw string) (string, error) {
		f, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return "", fmt.Errorf("typeconv: invalid number value %q: %w", raw, err)
		}
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return "", fmt.Errorf("typeconv: invalid number value %q: not a finite number", raw)
		}
		return strconv.FormatFloat(f, 'g', -1, 64), nil
	}}, nil
}

// booleanFactory: §4.4 token set, case-insensitive:
// true: t/true/yes/on/1; false: f/false/no/off/0; canonical "true"/"false".
func booleanFactory(args []string) (Converter, error) {
	if err := noArgs("boolean", args); err != nil {
		return nil, err
	}
	return &simple{name: "boolean", fn: func(raw string) (string, error) {
		switch strings.ToLower(raw) {
		case "t", "true", "yes", "on", "1":
			return "true", nil
		case "f", "false", "no", "off", "0":
			return "false", nil
		default:
			return "", fmt.Errorf("typeconv: invalid boolean value %q", raw)
		}
	}}, nil
}

// portFactory: integer within bounds; options are positional (min, max)
// with defaults 0 and 65535 (§4.4).
func portFactory(args []string) (Converter, error) {
	min, max := 0, 65535
	switch len(args) {
	case 0:
	case 1:
		v, err := strconv.Atoi(args[0])
		if err != nil {
			return nil, fmt.Errorf("typeconv: invalid port option %q: %w", args[0], err)
		}
		min = v
		max = v
	case 2:
		lo, err := strconv.Atoi(args[0])
		if err != nil {
			return nil, fmt.Errorf("typeconv: invalid port option %q: %w", args[0], err)
		}
		hi, err := strconv.Atoi(args[1])
		if err != nil {
			return nil, fmt.Errorf("typeconv: invalid port option %q: %w", args[1], err)
		}
		if lo > hi {
			return nil, fmt.Errorf("typeconv: invalid port bounds: min %d > max %d", lo, hi)
		}
		min, max = lo, hi
	default:
		return nil, fmt.Errorf("typeconv: port takes at most 2 options (min, max), got %d", len(args))
	}
	return &simple{name: "port", fn: func(raw string) (string, error) {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return "", fmt.Errorf("typeconv: invalid port value %q: %w", raw, err)
		}
		if n < int64(min) || n > int64(max) {
			return "", fmt.Errorf("typeconv: port value %d out of range [%d,%d]", n, min, max)
		}
		return strconv.FormatInt(n, 10), nil
	}}, nil
}

// enumFactory: the value must be one of the positional members
// (exact, case-sensitive match). An enum without members is invalid —
// the only builtin type that cannot exist without arguments (§4.4).
func enumFactory(args []string) (Converter, error) {
	if len(args) == 0 {
		return nil, fmt.Errorf("typeconv: enum requires at least one member")
	}
	members := make(map[string]struct{}, len(args))
	for _, a := range args {
		if a == "" {
			return nil, fmt.Errorf("typeconv: enum member must not be empty")
		}
		members[a] = struct{}{}
	}
	list := strings.Join(args, ", ")
	return &simple{name: "enum", fn: func(raw string) (string, error) {
		if _, ok := members[raw]; !ok {
			return "", fmt.Errorf("typeconv: value %q is not one of [%s]", raw, list)
		}
		return raw, nil
	}}, nil
}

// urlFactory: net/url parse plus the §4.4 core checks — no whitespace or
// control characters, scheme and host required. The full option set
// (allowedProtocols, host hygiene checks, …) is a documented follow-up;
// Go's net/url deviates from WHATWG URL semantics (§4.12).
func urlFactory(args []string) (Converter, error) {
	if err := noArgs("url", args); err != nil {
		return nil, err
	}
	return &simple{name: "url", fn: func(raw string) (string, error) {
		if containsSpaceOrControl(raw) {
			return "", fmt.Errorf("typeconv: invalid url value %q: contains whitespace or control characters", raw)
		}
		u, err := url.Parse(raw)
		if err != nil {
			return "", fmt.Errorf("typeconv: invalid url value %q: %w", raw, err)
		}
		if u.Scheme == "" {
			return "", fmt.Errorf("typeconv: invalid url value %q: missing scheme", raw)
		}
		if u.Host == "" {
			return "", fmt.Errorf("typeconv: invalid url value %q: missing host", raw)
		}
		return raw, nil
	}}, nil
}

// domainFactory: bare hostname — no scheme, port or path. Hand-rolled
// label checks (no regexp needed; Go regexp is RE2, §4.12). Single-label
// domains are rejected (varlock default; allowSingleLabel is a follow-up
// option). The one optional argument "idna" opts into IDNA2008 (ADR 0007):
// the value is converted with the x/net/idna lookup profile (idna.Lookup.ToASCII,
// Transitional=false, the package default) and re-validated; the canonical
// value is the converted ASCII/Punycode form. Without the argument the value
// passes through raw, as before E15S1.
func domainFactory(args []string) (Converter, error) {
	toIDNA := false
	switch len(args) {
	case 0:
	case 1:
		if args[0] != "idna" {
			return nil, fmt.Errorf(`typeconv: domain takes no options or "idna", got %q`, args[0])
		}
		toIDNA = true
	default:
		return nil, fmt.Errorf(`typeconv: domain takes at most 1 option ("idna"), got %d`, len(args))
	}
	return &simple{name: "domain", fn: func(raw string) (string, error) {
		value := raw
		if toIDNA {
			ascii, err := idna.Lookup.ToASCII(raw)
			if err != nil {
				return "", fmt.Errorf("typeconv: invalid domain value %q: %w", raw, err)
			}
			value = ascii
		}
		if err := checkHostname(value, false); err != nil {
			return "", fmt.Errorf("typeconv: invalid domain value %q: %w", raw, err)
		}
		return value, nil
	}}, nil
}

// emailFactory: simple local@domain shape — exactly one @, non-empty
// local part without whitespace, valid domain on the right (single-label
// hosts allowed, e.g. for local setups). Full RFC 5322 is out of scope.
func emailFactory(args []string) (Converter, error) {
	if err := noArgs("email", args); err != nil {
		return nil, err
	}
	return &simple{name: "email", fn: func(raw string) (string, error) {
		at := strings.IndexByte(raw, '@')
		if at <= 0 || at != strings.LastIndexByte(raw, '@') {
			return "", fmt.Errorf("typeconv: invalid email value %q: expected exactly one @ with non-empty local part", raw)
		}
		local, host := raw[:at], raw[at+1:]
		if containsSpaceOrControl(local) || containsSpaceOrControl(host) {
			return "", fmt.Errorf("typeconv: invalid email value %q: contains whitespace or control characters", raw)
		}
		if err := checkHostname(host, true); err != nil {
			return "", fmt.Errorf("typeconv: invalid email value %q: bad domain: %w", raw, err)
		}
		return raw, nil
	}}, nil
}

// ipFactory: IPv4 or IPv6 via net/netip (§4.4: v6 accepts IPv4-mapped);
// canonical form is netip's String().
func ipFactory(args []string) (Converter, error) {
	if err := noArgs("ip", args); err != nil {
		return nil, err
	}
	return &simple{name: "ip", fn: func(raw string) (string, error) {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return "", fmt.Errorf("typeconv: invalid ip value %q: %w", raw, err)
		}
		return addr.String(), nil
	}}, nil
}

// uuidFactory: canonical 8-4-4-4-12 hex form (RFC 9562 spelling), validated
// with github.com/google/uuid (ADR 0006) and normalized to lowercase. The
// canonical form is enforced — urn:, brace and 32-hex spellings are rejected;
// version/variant nibbles are NOT enforced (the version option is a follow-up).
func uuidFactory(args []string) (Converter, error) {
	if err := noArgs("uuid", args); err != nil {
		return nil, err
	}
	return &simple{name: "uuid", fn: func(raw string) (string, error) {
		if len(raw) != 36 || raw[8] != '-' || raw[13] != '-' || raw[18] != '-' || raw[23] != '-' {
			return "", fmt.Errorf("typeconv: invalid uuid value %q: not 8-4-4-4-12 hex", raw)
		}
		u, err := uuid.Parse(raw)
		if err != nil {
			return "", fmt.Errorf("typeconv: invalid uuid value %q: %w", raw, err)
		}
		return u.String(), nil
	}}, nil
}

func noArgs(name string, args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("typeconv: type %q takes no options, got %d", name, len(args))
	}
	return nil
}

// containsSpaceOrControl reports whether s holds whitespace or any control
// character (ASCII; §4.4 rejects them for url/email values).
func containsSpaceOrControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// checkHostname validates a hostname per DNS label rules: dot-separated
// labels of 1–63 chars from [A-Za-z0-9-], no leading/trailing hyphen per
// label. allowSingle toggles whether a label-less (single-label) name is
// accepted; multi-label names must have a non-empty TLD side regardless.
func checkHostname(host string, allowSingle bool) error {
	if host == "" || len(host) > 253 {
		return fmt.Errorf("empty or overlong hostname")
	}
	labels := strings.Split(host, ".")
	if len(labels) == 1 && !allowSingle {
		return fmt.Errorf("single-label hostname %q (no dot)", host)
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return fmt.Errorf("invalid label %q", l)
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return fmt.Errorf("label %q starts or ends with hyphen", l)
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !isHostLabelChar(c) {
				return fmt.Errorf("label %q has invalid character %q", l, c)
			}
		}
	}
	return nil
}

// isHostLabelChar reports whether c is allowed inside a DNS label.
func isHostLabelChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-'
}

// compile-time interface check
var _ Converter = (*simple)(nil)
