package protocol

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func WriteError(w http.ResponseWriter, status int, msg string) {
	WriteJSON(w, status, ErrorResp{Error: msg})
}

func DecodeJSON(r io.Reader, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r, 4*1024*1024))
	return dec.Decode(dst)
}

// DecodeJSONStrict decodes a single JSON object rejecting unknown fields and
// trailing tokens so operator typos (e.g. {"pause":true} instead of {"paused":true})
// fail fast with 400 instead of silently succeeding as no-ops.
func DecodeJSONStrict(r io.Reader, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r, 4*1024*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}
