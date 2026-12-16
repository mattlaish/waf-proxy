package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestEnterpriseE021JSONCoverage(t *testing.T) {
	cases := []struct {
		name, raw         string
		fold              bool
		depth, array      int
		wantError, budget bool
	}{
		{"valid-envelope", `{"query":"{ viewer { id } }","variables":{"A":1,"a":2}}`, true, 64, 0, false, false},
		{"trailing-value", `{"query":"{a}"} {"query":"{b}"}`, true, 64, 0, true, false},
		{"trailing-junk", `{"query":"{a}"}x`, true, 64, 0, true, false},
		{"duplicate-query", `{"query":"{a}","query":"{b}"}`, true, 64, 0, true, false},
		{"case-folded-query", `{"query":"{a}","Query":"{b}"}`, true, 64, 0, true, false},
		{"escaped-duplicate", `{"query":"{a}","\u0071uery":"{b}"}`, true, 64, 0, true, false},
		{"nested-persisted-duplicate", `{"extensions":{"persistedQuery":{"sha256Hash":"a","SHA256Hash":"b"}}}`, true, 64, 0, true, false},
		{"unicode-fold", `{"extensions":{},"extenſions":{}}`, true, 64, 0, true, false},
		{"duplicate-variable", `{"variables":{"x":1,"x":2}}`, true, 64, 0, true, false},
		{"rest-case-sensitive", `{"a":1,"A":2}`, false, 12, 8, false, false},
		{"rest-duplicate", `{"amount":1,"amount":2}`, false, 12, 8, true, false},
		{"rest-array-boundary", `[1,2,3,4,5,6,7,8]`, false, 12, 8, false, false},
		{"rest-array-over-budget", `[1,2,3,4,5,6,7,8,9]`, false, 12, 8, true, true},
		{"rest-depth-boundary", strings.Repeat("[", 12) + "0" + strings.Repeat("]", 12), false, 12, 8, false, false},
		{"rest-depth-over-budget", strings.Repeat("[", 13) + "0" + strings.Repeat("]", 13), false, 12, 8, true, true},
		{"invalid-utf8", "{\"x\":\"\xff\"}", false, 12, 8, true, false},
		{"truncated", `{"x":`, false, 12, 8, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateBoundedAPIJSON([]byte(tc.raw), tc.fold, tc.depth, tc.array)
			if (err != nil) != tc.wantError || errors.Is(err, errAPIJSONBudget) != tc.budget {
				t.Fatalf("error=%v, expected error=%v budget=%v", err, tc.wantError, tc.budget)
			}
		})
	}
	t.Run("decoder-populates-value", func(t *testing.T) {
		var got struct {
			Query     string                     `json:"query"`
			Variables map[string]json.RawMessage `json:"variables"`
		}
		if err := decodeUniqueGraphQLJSON([]byte(`{"Query":"{a}","variables":{"X":1,"x":2}}`), &got, true); err != nil || got.Query != "{a}" || len(got.Variables) != 2 {
			t.Fatalf("decoded=%+v err=%v", got, err)
		}
	})
}
