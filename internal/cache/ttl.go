package cache

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// ttlUnit maps a TTL unit suffix to its duration; the table carries
// the short and the long (plural allowed) forms of §7.3. "m" is the
// minute — there is no month unit (ambiguous, and the analysis' unit
// set ms|s|m|h|d|w does not contain one).
var ttlUnits = map[string]time.Duration{
	"ms": time.Millisecond, "millisecond": time.Millisecond, "milliseconds": time.Millisecond,
	"s": time.Second, "second": time.Second, "seconds": time.Second,
	"m": time.Minute, "minute": time.Minute, "minutes": time.Minute,
	"h": time.Hour, "hour": time.Hour, "hours": time.Hour,
	"d": 24 * time.Hour, "day": 24 * time.Hour, "days": 24 * time.Hour,
	"w": 7 * 24 * time.Hour, "week": 7 * 24 * time.Hour, "weeks": 7 * 24 * time.Hour,
}

// ParseTTL parses a cache TTL spec (functional analysis §7.3,
// clean-room: no existing golock duration parser to reuse — E2S5
// typeconv has none, docs/tasks/E9S1.log.md):
//
//   - a positive integer with an optional unit suffix: ms, s, m, h, d,
//     w plus the long forms millisecond(s), second(s), minute(s),
//     hour(s), day(s), week(s) — units are case-insensitive;
//   - a bare number without a unit means milliseconds;
//   - "forever" (case-insensitive) means ForeverTTL (≈ 100 years);
//   - 0 is rejected (ErrZeroTTL); negative and malformed specs are
//     rejected.
//
// The number must be a plain integer (no sign, no decimal point);
// values that would overflow time.Duration are rejected.
func ParseTTL(spec string) (time.Duration, error) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return 0, fmt.Errorf("cache: empty TTL spec")
	}
	if strings.EqualFold(s, "forever") {
		return ForeverTTL, nil
	}

	// Numeric prefix: plain digits only (a leading sign or decimal
	// point lands in the unit part and fails there).
	cut := 0
	for cut < len(s) && s[cut] >= '0' && s[cut] <= '9' {
		cut++
	}
	if cut == 0 {
		return 0, fmt.Errorf("cache: invalid TTL %q: missing number", spec)
	}
	n, err := strconv.ParseInt(s[:cut], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("cache: invalid TTL %q: %w", spec, err)
	}
	if n <= 0 {
		return 0, fmt.Errorf("%w: got %q", ErrZeroTTL, spec)
	}

	unitRaw := strings.TrimSpace(s[cut:])
	unit := time.Millisecond // bare number = ms (§7.3)
	if unitRaw != "" {
		u, ok := ttlUnits[strings.ToLower(unitRaw)]
		if !ok {
			return 0, fmt.Errorf("cache: invalid TTL %q: unknown unit %q (want ms, s, m, h, d, w or their long forms, or forever)", spec, unitRaw)
		}
		unit = u
	}

	if int64(unit) > 0 && n > math.MaxInt64/int64(unit) {
		return 0, fmt.Errorf("cache: invalid TTL %q: duration overflows", spec)
	}
	return time.Duration(n) * unit, nil
}
