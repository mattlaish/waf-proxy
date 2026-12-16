package main

import (
	"errors"
	"strings"
)

// V3 does not reinterpret older snapshots by silently repairing references.
// The exact target checker and live writers require a closed, bounded graph.
func validateContractV3State(v contractStateFile) error {
	if v.Version != contractReviewStateVersion {
		return nil
	}
	bad := errors.New("contract v3 state graph refused")
	if v.Contracts == nil || v.Versions == nil || v.ContractVersions == nil || v.Operations == nil || v.Bindings == nil || v.Diffs == nil || len(v.Contracts) > 128 || len(v.Versions) > 512 {
		return bad
	}
	seen := map[string]bool{}
	for id, c := range v.Contracts {
		if id != c.ID || id != shortContractHash(c.Application+"|"+strings.ToLower(c.Name)) {
			return bad
		}
		if len(v.ContractVersions[id]) == 0 {
			return bad
		}
	}
	for id, rows := range v.ContractVersions {
		if _, ok := v.Contracts[id]; !ok {
			return bad
		}
		for _, key := range rows {
			x, ok := v.Versions[key]
			if !ok || x.ContractID != id || seen[key] {
				return bad
			}
			seen[key] = true
		}
	}
	if len(seen) != len(v.Versions) {
		return bad
	}
	for id, ver := range v.Versions {
		if ver.ID != id || !scopeDigest(ver.ContentHash) || id != shortContractHash(ver.ContractID+"|"+ver.ContentHash) || len(v.Operations[id]) != ver.OperationCount || ver.OperationCount < 1 || ver.OperationCount > 512 {
			return bad
		}
		ops := map[string]bool{}
		for _, op := range v.Operations[id] {
			if op.VersionID != id || op.ID != shortContractHash(id+"|"+op.Method+"|"+op.Path) || ops[op.ID] {
				return bad
			}
			ops[op.ID] = true
		}
		bound := map[string]bool{}
		for _, b := range v.Bindings[id] {
			if b.ContractVersionID != id || !ops[b.ContractOperationID] || bound[b.ContractOperationID] || b.ID != shortContractHash(id+"|"+b.ContractOperationID) {
				return bad
			}
			bound[b.ContractOperationID] = true
		}
	}
	for id := range v.Operations {
		if _, ok := v.Versions[id]; !ok {
			return bad
		}
	}
	for id := range v.Bindings {
		if _, ok := v.Versions[id]; !ok {
			return bad
		}
	}
	for id, rows := range v.Diffs {
		if _, ok := v.Contracts[id]; !ok || len(rows) > 4096 {
			return bad
		}
		for _, d := range rows {
			from, ok := v.Versions[d.FromVersionID]
			to, ok2 := v.Versions[d.ToVersionID]
			if !ok || !ok2 || d.ContractID != id || from.ContractID != id || to.ContractID != id || d.FromVersionID == d.ToVersionID {
				return bad
			}
		}
	}
	return nil
}
