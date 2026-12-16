package main

import (
	"github.com/corazawaf/coraza/v3"
	txhttp "github.com/corazawaf/coraza/v3/http"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestE062RealCorazaRequestCorrelation(t *testing.T) {
	for _, mode := range []string{"On", "DetectionOnly"} {
		t.Run(mode, func(t *testing.T) {
			waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecRuleEngine " + mode + "\nSecRule REQUEST_URI \"@beginsWith /blocked\" \"id:100001,phase:1,deny,status:403,log,msg:'test'\""))
			if err != nil {
				t.Fatal(err)
			}
			s := e062RequestServer()
			h := s.logWrap("shop", txhttp.WrapHandler(observeCorazaWAF(waf, nil), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) })))
			for _, path := range []string{"/blocked", "/plain"} {
				r := httptest.NewRequest("GET", path, nil)
				r.Header.Set("X-Request-ID", strings.Repeat("a", 32))
				h.ServeHTTP(httptest.NewRecorder(), r)
			}
			rows := s.access.snapshot(2)
			if len(rows) != 2 || !rows[0].Audit.CorazaObserved || !rows[1].Audit.CorazaObserved || rows[0].Audit.RuleCount != 0 || rows[1].Audit.RuleCount != 1 || rows[1].Audit.Rules[0].ID != 100001 || rows[1].Audit.Blocked != (mode == "On") || rows[0].Audit.Blocked || rows[0].Audit.RequestID == rows[1].Audit.RequestID {
				t.Fatalf("exact transaction evidence missing: %+v", rows)
			}
		})
	}
}
