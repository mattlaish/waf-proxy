package main

// E14.2: bounded application message contracts, independent of HTTP Coraza.
// No compression is negotiated; the decompression budget is deliberately zero.
import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

var wsInspectionError = errors.New("websocket message contract refused")

type wsInspectionConfig struct {
	Compression string                 `json:"compression"`
	Endpoints   []wsEndpointInspection `json:"endpoints"`
}
type wsEndpointInspection struct {
	Path            string              `json:"path"`
	Mode            wsPolicyMode        `json:"mode,omitempty"`
	ClientToBackend wsDirectionContract `json:"client_to_backend"`
	BackendToClient wsDirectionContract `json:"backend_to_client"`
}
type wsDirectionContract struct {
	Kind                       string        `json:"kind"`
	MaxBytes                   int           `json:"max_bytes"`
	MessagesPerSecond          int           `json:"messages_per_second"`
	BytesPerSecond             int           `json:"bytes_per_second"`
	TextAllowlist              []string      `json:"text_allowlist,omitempty"`
	BinaryPrefix               string        `json:"binary_prefix_base64,omitempty"`
	JSONFields                 []wsJSONField `json:"json_fields,omitempty"`
	MaxDepth                   int           `json:"max_depth,omitempty"`                     // opt-in nested JSON depth (0=flat only, 1..8)
	AggregateMessagesPerSecond int           `json:"aggregate_messages_per_second,omitempty"` // opt-in cross-connection cap
	AggregateBytesPerSecond    int           `json:"aggregate_bytes_per_second,omitempty"`    // opt-in cross-connection byte cap
}
type wsJSONField struct {
	Name           string        `json:"name"`
	Type           string        `json:"type"`
	Required       bool          `json:"required"`
	MaxStringBytes int           `json:"max_string_bytes,omitempty"`
	MaxArrayItems  int           `json:"max_array_items,omitempty"` // for ARRAY when MaxDepth > 0
	Fields         []wsJSONField `json:"fields,omitempty"`          // optional nested schema for OBJECT
}

func wsFieldName(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}
func (c wsDirectionContract) valid() bool {
	if c.Kind == "DENY" {
		return c.MaxBytes == 0 && c.MessagesPerSecond == 0 && c.BytesPerSecond == 0 && len(c.TextAllowlist) == 0 && c.BinaryPrefix == "" && len(c.JSONFields) == 0
	}
	if c.MaxBytes < 1 || c.MaxBytes > wsMessageLimit || c.MessagesPerSecond < 1 || c.MessagesPerSecond > 64 || c.BytesPerSecond < c.MaxBytes || c.BytesPerSecond > wsWireLimit {
		return false
	}
	switch c.Kind {
	case "TEXT":
		if len(c.TextAllowlist) == 0 || len(c.TextAllowlist) > 16 || c.BinaryPrefix != "" || len(c.JSONFields) != 0 {
			return false
		}
		seen := map[string]bool{}
		for _, v := range c.TextAllowlist {
			if len(v) > 1024 || len(v) > c.MaxBytes || !utf8.ValidString(v) || seen[v] {
				return false
			}
			seen[v] = true
		}
	case "BINARY":
		if len(c.TextAllowlist) != 0 || len(c.JSONFields) != 0 || len(c.BinaryPrefix) > 44 {
			return false
		}
		p, err := base64.StdEncoding.Strict().DecodeString(c.BinaryPrefix)
		if err != nil || len(p) == 0 || len(p) > 32 || len(p) > c.MaxBytes || base64.StdEncoding.EncodeToString(p) != c.BinaryPrefix {
			return false
		}
	case "JSON":
		if len(c.TextAllowlist) != 0 || c.BinaryPrefix != "" || len(c.JSONFields) == 0 || len(c.JSONFields) > 32 || c.MaxDepth < 0 || c.MaxDepth > 8 {
			return false
		}
		if !wsJSONFieldsValid(c.JSONFields, c.MaxBytes, c.MaxDepth, 0) {
			return false
		}
	default:
		return false
	}
	if c.AggregateMessagesPerSecond < 0 || c.AggregateMessagesPerSecond > 65536 {
		return false
	}
	if c.AggregateBytesPerSecond < 0 || (c.AggregateBytesPerSecond > 0 && (c.AggregateBytesPerSecond < c.MaxBytes || c.AggregateBytesPerSecond > 64<<20)) {
		return false
	}
	return true
}
func wsValidateInspection(p *websocketProtocolConfig) bool {
	if p.Inspection == nil {
		return true
	} // E14.1-only, never claim payload inspection.
	i := p.Inspection
	if i.Compression != "REFUSE" || len(i.Endpoints) != len(p.Paths) || len(i.Endpoints) == 0 || len(i.Endpoints) > 16 {
		return false
	}
	paths := map[string]bool{}
	for _, path := range p.Paths {
		paths[path] = true
	}
	for _, e := range i.Endpoints {
		if !paths[e.Path] || !wsModeValid(e.Mode) || !e.ClientToBackend.valid() || !e.BackendToClient.valid() {
			return false
		}
		delete(paths, e.Path)
	}
	return len(paths) == 0
}
func wsInspectionForPath(p *websocketProtocolConfig, path string) (*wsEndpointInspection, bool) {
	if p == nil {
		return nil, false
	}
	if p.Inspection == nil {
		return nil, true
	}
	if !wsValidateInspection(p) {
		return nil, false
	}
	for _, e := range p.Inspection.Endpoints {
		if e.Path == path {
			return &e, true
		}
	}
	return nil, false
}

// Strict flat object subset: reject unknown/duplicate decoded keys, nested values,
// missing required fields and trailing JSON. Standard Go JSON string/number
// semantics only; not general JSON Schema, canonical JSON or business authorization.
func wsJSONFieldsValid(fields []wsJSONField, maxBytes, maxDepth, depth int) bool {
	if len(fields) == 0 || len(fields) > 32 || depth > maxDepth {
		return false
	}
	seen := map[string]bool{}
	for _, f := range fields {
		if !wsFieldName(f.Name) || seen[f.Name] {
			return false
		}
		seen[f.Name] = true
		switch f.Type {
		case "STRING":
			if f.MaxStringBytes < 1 || f.MaxStringBytes > maxBytes || f.MaxArrayItems != 0 || len(f.Fields) != 0 {
				return false
			}
		case "NUMBER", "BOOLEAN", "NULL":
			if f.MaxStringBytes != 0 || f.MaxArrayItems != 0 || len(f.Fields) != 0 {
				return false
			}
		case "OBJECT":
			if maxDepth == 0 || depth >= maxDepth || f.MaxStringBytes != 0 || f.MaxArrayItems != 0 {
				return false
			}
			if len(f.Fields) > 0 && !wsJSONFieldsValid(f.Fields, maxBytes, maxDepth, depth+1) {
				return false
			}
		case "ARRAY":
			if maxDepth == 0 || depth >= maxDepth || f.MaxArrayItems < 1 || f.MaxArrayItems > 256 || f.MaxStringBytes != 0 || len(f.Fields) != 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func wsJSONMatches(payload []byte, fields []wsJSONField) bool {
	return wsJSONMatchesWithDepth(payload, fields, 0)
}

func wsJSONMatchesWithDepth(payload []byte, fields []wsJSONField, maxDepth int) bool {
	d := json.NewDecoder(bytes.NewReader(payload))
	d.UseNumber()
	if !wsJSONMatchObject(d, fields, maxDepth, 0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}

func wsJSONMatchObject(d *json.Decoder, fields []wsJSONField, maxDepth, depth int) bool {
	if depth > maxDepth {
		return false
	}
	tok, err := d.Token()
	if err != nil || tok != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return false
		}
		name, ok := k.(string)
		if !ok || seen[name] {
			return false
		}
		var f *wsJSONField
		for j := range fields {
			if fields[j].Name == name {
				f = &fields[j]
				break
			}
		}
		if f == nil {
			return false
		}
		seen[name] = true
		switch f.Type {
		case "OBJECT":
			if len(f.Fields) > 0 {
				if !wsJSONMatchObject(d, f.Fields, maxDepth, depth+1) {
					return false
				}
			} else if !wsJSONMatchAny(d, maxDepth, depth+1, true) {
				return false
			}
		case "ARRAY":
			if !wsJSONMatchArray(d, f.MaxArrayItems, maxDepth, depth+1) {
				return false
			}
		default:
			v, err := d.Token()
			if err != nil {
				return false
			}
			switch f.Type {
			case "STRING":
				s, ok := v.(string)
				if !ok || len(s) > f.MaxStringBytes || strings.ContainsRune(s, utf8.RuneError) {
					return false
				}
			case "NUMBER":
				n, ok := v.(json.Number)
				if !ok || len(n.String()) > 64 {
					return false
				}
			case "BOOLEAN":
				if _, ok := v.(bool); !ok {
					return false
				}
			case "NULL":
				if v != nil {
					return false
				}
			default:
				return false
			}
		}
	}
	tok, err = d.Token()
	if err != nil || tok != json.Delim('}') {
		return false
	}
	for _, f := range fields {
		if f.Required && !seen[f.Name] {
			return false
		}
	}
	return true
}

func wsJSONMatchArray(d *json.Decoder, maxItems, maxDepth, depth int) bool {
	if depth > maxDepth {
		return false
	}
	tok, err := d.Token()
	if err != nil || tok != json.Delim('[') {
		return false
	}
	n := 0
	for d.More() {
		n++
		if n > maxItems || !wsJSONMatchAny(d, maxDepth, depth+1, false) {
			return false
		}
	}
	tok, err = d.Token()
	return err == nil && tok == json.Delim(']')
}

func wsJSONMatchAny(d *json.Decoder, maxDepth, depth int, requireObject bool) bool {
	if depth > maxDepth {
		return false
	}
	tok, err := d.Token()
	if err != nil {
		return false
	}
	if requireObject && tok != json.Delim('{') {
		return false
	}
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				k, err := d.Token()
				name, ok := k.(string)
				if err != nil || !ok || seen[name] {
					return false
				}
				seen[name] = true
				if !wsJSONMatchAny(d, maxDepth, depth+1, false) {
					return false
				}
			}
			end, err := d.Token()
			return err == nil && end == json.Delim('}')
		case '[':
			for d.More() {
				if !wsJSONMatchAny(d, maxDepth, depth+1, false) {
					return false
				}
			}
			end, err := d.Token()
			return err == nil && end == json.Delim(']')
		default:
			return false
		}
	case string:
		return !strings.ContainsRune(v, utf8.RuneError)
	case json.Number:
		return len(v.String()) <= 64
	case bool, nil:
		return true
	default:
		return false
	}
}

// Per connection, per direction, fixed one-second windows starting at first
// admitted message. Boundary bursts are possible; no global/rolling rate claim.
// No sleeps or queues: over-budget messages fail before any data-frame emission.
// wsAggregateRateLimiter enforces an opt-in cross-connection fixed-window
// message and byte budget for an endpoint direction.
type wsAggregateRateLimiter struct {
	mu                     sync.Mutex
	maxMsgs, maxBytes      int
	window                 time.Time
	messages, payloadBytes int
}

func newWSAggregateRateLimiter(c wsDirectionContract) *wsAggregateRateLimiter {
	if c.AggregateMessagesPerSecond <= 0 && c.AggregateBytesPerSecond <= 0 {
		return nil
	}
	return &wsAggregateRateLimiter{
		maxMsgs:  c.AggregateMessagesPerSecond,
		maxBytes: c.AggregateBytesPerSecond,
	}
}

func (l *wsAggregateRateLimiter) allow(size int, now time.Time) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.window.IsZero() && now.Before(l.window) {
		return false
	}
	if l.window.IsZero() || now.Sub(l.window) >= time.Second {
		l.window = now
		l.messages = 0
		l.payloadBytes = 0
	}
	if l.maxMsgs > 0 && l.messages >= l.maxMsgs {
		return false
	}
	if l.maxBytes > 0 && size > l.maxBytes-l.payloadBytes {
		return false
	}
	l.messages++
	l.payloadBytes += size
	return true
}

type wsMessageInspector struct {
	contract               wsDirectionContract
	validContract          bool
	mode                   wsPolicyMode
	stats                  *wsDirectionStats
	aggregate              *wsAggregateRateLimiter
	prefix                 []byte
	window                 time.Time
	messages, payloadBytes int
}

func newWSMessageInspector(c wsDirectionContract) *wsMessageInspector {
	p, _ := base64.StdEncoding.DecodeString(c.BinaryPrefix)
	return &wsMessageInspector{contract: c, prefix: p, validContract: c.valid()}
}
func (i *wsMessageInspector) admit(op byte, payload []byte, now time.Time) error {
	c := i.contract
	if !i.validContract || len(payload) > c.MaxBytes || c.Kind == "DENY" || (!i.window.IsZero() && now.Before(i.window)) {
		if i.stats != nil {
			i.stats.noteBudget(op)
		}
		return wsInspectionError
	}
	if i.window.IsZero() || now.Sub(i.window) >= time.Second {
		i.window = now
		i.messages = 0
		i.payloadBytes = 0
	}
	if i.messages >= c.MessagesPerSecond || len(payload) > c.BytesPerSecond-i.payloadBytes {
		if i.stats != nil {
			i.stats.noteBudget(op)
		}
		return wsInspectionError
	}
	matched := false
	switch c.Kind {
	case "TEXT":
		if op == 1 {
			for _, s := range c.TextAllowlist {
				if bytes.Equal(payload, []byte(s)) {
					matched = true
					break
				}
			}
		}
	case "BINARY":
		matched = op == 2 && len(i.prefix) > 0 && bytes.HasPrefix(payload, i.prefix)
	case "JSON":
		matched = op == 1 && wsJSONMatchesWithDepth(payload, c.JSONFields, c.MaxDepth)
	default: // Invalid inspector state may never become advisory admission.
		if i.stats != nil {
			i.stats.note(op, false, true)
		}
		return wsInspectionError
	}
	mode := wsMode(i.mode)
	blocked := !wsModeValid(mode) || (!matched && (mode != wsLearn && mode != wsDetect))
	if i.stats != nil {
		i.stats.note(op, matched, blocked)
	}
	if blocked || !wsModeValid(mode) {
		return wsInspectionError
	}
	if i.aggregate != nil && !i.aggregate.allow(len(payload), now) {
		if i.stats != nil {
			i.stats.noteBudget(op)
		}
		return wsInspectionError
	}
	// All admitted messages, including advisory mismatches, consume the budget.
	i.messages++
	i.payloadBytes += len(payload)
	return nil
}
