//go:build !linux

package main

import (
	"errors"
	"os"
)

func lockOutbox(dir string) (*os.File, error) { return lockDeliveryFile(dir) }
func deliverySingleLink(os.FileInfo) bool     { return false }
func lockDeliveryFile(string) (*os.File, error) {
	return nil, errors.New("durable notification outbox requires Linux local storage")
}

func openAuditHistorySegment(string) (*os.File, error) {
	return nil, errors.New("retained audit requires Linux local storage")
}

func openSecurityHistoryFile(string) (*os.File, error) {
	return nil, errors.New("security history requires Linux local storage")
}

func securityHistoryOwned(os.FileInfo) bool  { return false }
func fileOwner(os.FileInfo) (int, int, bool) { return 0, 0, false }

func lockExistingEvidence(string) (*os.File, error) {
	return nil, errors.New("offline evidence admission requires Linux")
}

func lockExistingAuditCatalog(string) (*os.File, error) {
	return nil, errors.New("retained audit capacity expansion requires Linux local storage")
}
