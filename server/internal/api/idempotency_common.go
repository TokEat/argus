package api

import (
	"encoding/json"
	"net/http"

	"github.com/TokEat/argus/server/internal/db"
)

func parseIdempotencyKeyHeader(header http.Header, invalidErr error) (string, bool, error) {
	values := header.Values("Idempotency-Key")
	if len(values) == 0 {
		return "", false, nil
	}
	if len(values) != 1 || !db.ValidIdempotencyKey(values[0]) {
		return "", true, invalidErr
	}
	return values[0], true, nil
}

func hashCanonicalJSON(payload interface{}) (string, error) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return db.SHA256Hex(string(encoded)), nil
}

func decodeJSONStringSlice(raw string) ([]string, error) {
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return out, nil
}
