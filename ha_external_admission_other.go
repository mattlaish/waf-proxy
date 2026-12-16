//go:build !linux

package main

import "errors"

func haExternalAdmissionSupported() bool { return false }
func readHAExternalGrant() ([]byte, error) {
	return nil, errors.New("external HA admission requires Linux")
}

func readHAExternalBaseline() ([]byte, error) {
	return nil, errors.New("external HA admission requires Linux")
}
