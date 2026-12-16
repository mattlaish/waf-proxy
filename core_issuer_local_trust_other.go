//go:build !linux

package main

import "errors"

func readLocalIssuerTrustFile(binding string) ([]byte, error) {
	return nil, errors.New("local issuer trust requires Linux")
}
