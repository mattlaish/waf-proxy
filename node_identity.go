package main

// Node identity on audit and alert records (HA design, "Audit and alerts").
// Each node keeps its own audit and delivers its own alerts; the node ID lets
// a merged SIEM view show which node produced a record. Standalone nodes add
// nothing, so their records are unchanged.

const nodeLabelMax = 64

func validNodeLabel(id string) bool {
	if id == "" || len(id) > nodeLabelMax {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// nodeLabel is this node's HA node ID, or "" when HA is off or the ID is not
// a plain label.
func (s *server) nodeLabel() string {
	if s == nil {
		return ""
	}
	rt := s.rt.Load()
	if rt == nil || !rt.cfg.HA.Enabled || !validNodeLabel(rt.cfg.HA.NodeID) {
		return ""
	}
	return rt.cfg.HA.NodeID
}

func callNode(f func() string) string {
	if f == nil {
		return ""
	}
	if id := f(); validNodeLabel(id) {
		return id
	}
	return ""
}
