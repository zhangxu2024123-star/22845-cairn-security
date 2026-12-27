package wire

import (
	"regexp"
	"strings"
)

var reservedNames = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true,
	"COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true,
	"LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
}

var altKeySegment = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidKey is the alternative regexp-based implementation of the documented
// portable object-key grammar.
func ValidKey(key string) bool {
	if len(key) == 0 || len(key) > MaxKeyBytes {
		return false
	}
	for _, seg := range strings.Split(key, "/") {
		if !altKeySegment.MatchString(seg) {
			return false
		}
		if strings.HasSuffix(seg, ".") || reservedNames[strings.ToUpper(seg)] {
			return false
		}
	}
	return true
}
