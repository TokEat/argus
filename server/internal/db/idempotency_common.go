package db

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"
)

// ValidIdempotencyKey enforces 1..128 visible ASCII characters (0x21..0x7e).
func ValidIdempotencyKey(key string) bool {
	if len(key) < 1 || len(key) > 128 {
		return false
	}
	for _, r := range key {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

// ValidSHA256Hex enforces a canonical 64-char lowercase hex SHA-256 digest.
func ValidSHA256Hex(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

// SHA256Hex computes the lowercase hex SHA-256 digest of value.
func SHA256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// ConstantTimeEqual compares two strings in constant time.
func ConstantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ValidateNonBlankBoundedStrings verifies every string is non-empty, trimmed, and <= maxLen.
func ValidateNonBlankBoundedStrings(maxLen int, err error, values ...string) error {
	for _, v := range values {
		if strings.TrimSpace(v) == "" || strings.TrimSpace(v) != v || len(v) > maxLen {
			return err
		}
	}
	return nil
}

// ValidateUniqueBoundedIDs verifies every ID is non-empty, trimmed, <= maxLen, and unique.
func ValidateUniqueBoundedIDs(maxLen int, invalidErr, dupErr error, ids []string) error {
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if strings.TrimSpace(id) == "" || strings.TrimSpace(id) != id || len(id) > maxLen {
			return invalidErr
		}
		if _, ok := seen[id]; ok {
			return dupErr
		}
		seen[id] = struct{}{}
	}
	return nil
}
