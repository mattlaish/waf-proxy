package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// decodeUniqueGraphQLJSON validates the complete envelope before decoding it.
// Struct-envelope fields are compared case-insensitively; GraphQL variable
// objects and REST JSON retain case-sensitive keys. The depth budget bounds work.
// The caller already applies the request capture/query-size budget.
func decodeUniqueGraphQLJSON(raw []byte, dst any, foldRoot bool) error {
	if err := validateBoundedAPIJSON(raw, foldRoot, 64, 0); err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

var errAPIJSONBudget = errors.New("JSON exceeds validation budget")

func validateBoundedAPIJSON(raw []byte, foldRoot bool, maxDepth, maxArray int) error {
	if !utf8.Valid(raw) {
		return errors.New("invalid JSON encoding")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var walk func(int, bool) error
	walk = func(depth int, fold bool) error {
		if depth > maxDepth {
			return errAPIJSONBudget
		}
		token, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]struct{}{}
			for d.More() {
				key, err := d.Token()
				if err != nil {
					return err
				}
				name, ok := key.(string)
				if !ok {
					return errors.New("invalid JSON member")
				}
				// Case folding also covers struct decoding of nested extensions.
				if fold {
					name = strings.Map(func(r rune) rune {
						for {
							next := unicode.SimpleFold(r)
							if next <= r {
								return next
							}
							r = next
						}
					}, name)
				}
				if _, exists := seen[name]; exists {
					return errors.New("ambiguous JSON member")
				}
				seen[name] = struct{}{}
				if err := walk(depth+1, fold && (strings.EqualFold(name, "extensions") || strings.EqualFold(name, "persistedquery"))); err != nil {
					return err
				}
			}
		case '[':
			n := 0
			for d.More() {
				n++
				if maxArray > 0 && n > maxArray {
					return errAPIJSONBudget
				}
				if err := walk(depth+1, false); err != nil {
					return err
				}
			}
		default:
			return errors.New("invalid JSON delimiter")
		}
		_, err = d.Token()
		return err
	}
	if err := walk(0, foldRoot); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}
