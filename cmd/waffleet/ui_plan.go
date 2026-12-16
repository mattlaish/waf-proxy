//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
)

// A draft is a deterministic subset of one launch-time private plan, never a
// source of new node authority. Only selection and batch size may be edited.
// Source changes invalidate the form. Exact source order is retained.
type uiSelection struct {
	ID       string
	Selected bool
}

func uiCatalog(base, selected plan) []uiSelection {
	ids := make(map[string]bool, len(selected.Nodes))
	for _, n := range selected.Nodes {
		ids[n.ID] = true
	}
	out := make([]uiSelection, 0, len(base.Nodes))
	for _, n := range base.Nodes {
		out = append(out, uiSelection{n.ID, ids[n.ID]})
	}
	return out
}

func selectUIPlan(base plan, digest string, form url.Values, action string) (plan, string, error) {
	refuse := errors.New("invalid selection or changed source")
	if !hex64.MatchString(digest) || base.BatchSize < 1 || base.BatchSize > 4 || len(base.Nodes) < 1 || len(base.Nodes) > 16 {
		return plan{}, "", refuse
	}
	_, hasBase := form["base"]
	_, hasBatch := form["batch"]
	picks, hasPicks := form["pick"]
	if !hasBase && !hasBatch && !hasPicks {
		// Unedited CLI plan preview/observation remains compatible. Mutation
		// forms must include the exact reviewed source and selected batch.
		if action == "edit" || action == "stage" || action == "apply" {
			return plan{}, "", refuse
		}
		return base, digest, nil
	}
	if !hasBase || !hasBatch || !hasPicks || form.Get("base") != digest || len(picks) < 1 || len(picks) > len(base.Nodes) {
		return plan{}, "", refuse
	}
	batch, err := strconv.Atoi(form.Get("batch"))
	if err != nil || batch < 1 || batch > 4 || strconv.Itoa(batch) != form.Get("batch") {
		return plan{}, "", refuse
	}
	chosen := make(map[string]bool, len(picks))
	for _, id := range picks {
		if !identifier.MatchString(id) || chosen[id] {
			return plan{}, "", refuse
		}
		chosen[id] = true
	}
	selected := plan{Schema: base.Schema, BatchSize: batch, Nodes: make([]node, 0, len(picks))}
	for _, n := range base.Nodes {
		if chosen[n.ID] {
			selected.Nodes = append(selected.Nodes, n)
		}
	}
	if len(selected.Nodes) != len(picks) {
		return plan{}, "", refuse
	}
	if batch == base.BatchSize && len(selected.Nodes) == len(base.Nodes) {
		return base, digest, nil
	}
	// Same exact JSON encoding as a private plan produced by record(). No
	// extra authority, token bytes or browser-supplied paths are introduced.
	b, err := json.MarshalIndent(selected, "", "  ")
	if err != nil || len(b)+1 > 128<<10 {
		return plan{}, "", refuse
	}
	return selected, hash(append(b, '\n')), nil
}
