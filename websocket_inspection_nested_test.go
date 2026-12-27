package main

import (
	"testing"
	"time"
)

func TestWSNestedJSONAndDepthLimits(t *testing.T) {
	c := wsDirectionContract{
		Kind:              "JSON",
		MaxBytes:          1024,
		MessagesPerSecond: 10,
		BytesPerSecond:    4096,
		MaxDepth:          3,
		JSONFields: []wsJSONField{
			{Name: "action", Type: "STRING", Required: true, MaxStringBytes: 32},
			{
				Name:     "meta",
				Type:     "OBJECT",
				Required: true,
				Fields: []wsJSONField{
					{Name: "user", Type: "STRING", Required: true, MaxStringBytes: 64},
				},
			},
			{Name: "tags", Type: "ARRAY", Required: false, MaxArrayItems: 3},
		},
	}
	if !c.valid() {
		t.Fatal("valid nested JSON contract rejected")
	}

	// Flat-only contract (MaxDepth=0) must reject OBJECT/ARRAY fields.
	flat := c
	flat.MaxDepth = 0
	if flat.valid() {
		t.Fatal("flat contract accepted OBJECT/ARRAY fields")
	}

	insp := newWSMessageInspector(c)
	insp.mode = wsEnforce
	now := time.Now()

	okPayload := []byte(`{"action":"send","meta":{"user":"alice"},"tags":["a","b"]}`)
	if err := insp.admit(1, okPayload, now); err != nil {
		t.Fatalf("valid nested JSON rejected: %v", err)
	}

	// Unknown nested key rejected.
	badKey := []byte(`{"action":"send","meta":{"user":"alice","extra":1}}`)
	if err := insp.admit(1, badKey, now); err == nil {
		t.Fatal("unknown nested key accepted")
	}

	// Duplicate nested key rejected.
	dupKey := []byte(`{"action":"send","meta":{"user":"alice","user":"bob"}}`)
	if err := insp.admit(1, dupKey, now); err == nil {
		t.Fatal("duplicate nested key accepted")
	}

	// Array exceeding MaxArrayItems rejected.
	tooMany := []byte(`{"action":"send","meta":{"user":"alice"},"tags":["a","b","c","d"]}`)
	if err := insp.admit(1, tooMany, now); err == nil {
		t.Fatal("oversized array accepted")
	}
}

func TestWSAggregateRateLimiterAcrossConnections(t *testing.T) {
	c := wsDirectionContract{
		Kind:                       "TEXT",
		MaxBytes:                   64,
		MessagesPerSecond:          10,
		BytesPerSecond:             640,
		TextAllowlist:              []string{"ping"},
		AggregateMessagesPerSecond: 3,
		AggregateBytesPerSecond:    128,
	}
	if !c.valid() {
		t.Fatal("valid aggregate contract rejected")
	}
	agg := newWSAggregateRateLimiter(c)
	conn1 := newWSMessageInspector(c)
	conn1.mode = wsEnforce
	conn1.aggregate = agg
	conn2 := newWSMessageInspector(c)
	conn2.mode = wsEnforce
	conn2.aggregate = agg

	now := time.Unix(1700000000, 0)
	if err := conn1.admit(1, []byte("ping"), now); err != nil {
		t.Fatal(err)
	}
	if err := conn2.admit(1, []byte("ping"), now); err != nil {
		t.Fatal(err)
	}
	if err := conn1.admit(1, []byte("ping"), now); err != nil {
		t.Fatal(err)
	}
	// 4th message across conn1+conn2 within the same second must be rejected by aggregate cap.
	if err := conn2.admit(1, []byte("ping"), now); err == nil {
		t.Fatal("aggregate message cap was bypassed across connections")
	}
	// Next second resets window cleanly.
	if err := conn2.admit(1, []byte("ping"), now.Add(time.Second)); err != nil {
		t.Fatalf("next window should allow message: %v", err)
	}
}

func TestWSNestedContainerAtExactMaxDepthRejected(t *testing.T) {
	c := wsDirectionContract{
		Kind: "JSON", MaxBytes: 1024, MessagesPerSecond: 10, BytesPerSecond: 1024, MaxDepth: 1,
		JSONFields: []wsJSONField{
			{Name: "outer", Type: "OBJECT", Fields: []wsJSONField{{Name: "inner", Type: "OBJECT"}}},
		},
	}
	if c.valid() {
		t.Fatal("nested OBJECT at depth == max_depth should be rejected by validation")
	}
}
