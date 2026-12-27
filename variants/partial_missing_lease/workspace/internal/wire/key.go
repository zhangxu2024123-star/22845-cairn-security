package wire

import (
	"strings"
)

var reservedNames = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true,
	"COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true,
	"LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
}

// ValidKey reports whether key is in the object-key grammar:
//
//   - 1..256 ASCII bytes, slash-separated segments of 1..64 bytes;
//   - each segment starts with an ASCII letter or digit;
//   - remaining bytes are ASCII letters, digits, '.', '_' or '-';
//   - no segment ends with '.', and no segment is a Windows device name.
//
// The grammar is deliberately portable: it admits no empty segment, dot
// segment, backslash, colon, NUL or percent-encoded separator.
func ValidKey(key string) bool {
	if len(key) == 0 || len(key) > MaxKeyBytes {
		return false
	}
	for _, seg := range strings.Split(key, "/") {
		if len(seg) == 0 || len(seg) > 64 {
			return false
		}
		if !isAlnum(seg[0]) {
			return false
		}
		for i := 1; i < len(seg); i++ {
			c := seg[i]
			if !isAlnum(c) && c != '.' && c != '_' && c != '-' {
				return false
			}
		}
		if seg[len(seg)-1] == '.' {
			return false
		}
		if reservedNames[strings.ToUpper(seg)] {
			return false
		}
	}
	return true
}

func isAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}
