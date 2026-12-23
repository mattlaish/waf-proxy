//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func lockOutbox(dir string) (*os.File, error) {
	return lockDeliveryFile(filepath.Join(dir, "outbox.lock"))
}

func deliverySingleLink(st os.FileInfo) bool {
	v, ok := st.Sys().(*syscall.Stat_t)
	return ok && v.Nlink == 1
}

func lockDeliveryFile(path string) (*os.File, error) {
	return lockDeliveryFileMode(path, syscall.O_CREAT)
}

func lockExistingAuditCatalog(path string) (*os.File, error) {
	return lockDeliveryFileMode(path, 0)
}

func lockDeliveryFileMode(path string, create int) (*os.File, error) {
	fd, err := syscall.Open(path, create|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !deliverySingleLink(st) {
		f.Close()
		return nil, errors.New("unsafe outbox lock")
	}
	if err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("outbox already owned or lock unavailable")
	}
	return f, nil
}

// Retained audit reads must not follow links or block on a substituted FIFO.
func openAuditHistorySegment(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func openSecurityHistoryFile(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

// The new security journal is service-owned, not merely private by mode.
func fileOwner(st os.FileInfo) (int, int, bool) {
	if st == nil {
		return 0, 0, false
	}
	v, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(v.Uid), int(v.Gid), true
}

func securityHistoryOwned(st os.FileInfo) bool {
	if st == nil {
		return false
	}
	v, ok := st.Sys().(*syscall.Stat_t)
	return ok && v.Uid == uint32(os.Geteuid())
}

// Read-only offline admission: never create or repair a lock file.
func lockExistingEvidence(path string) (*os.File, error) {
	f, err := openAuditHistorySegment(path)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	named, n := os.Lstat(path)
	if err != nil || n != nil || !validSecurityHistoryFile(st) || !sameAuditHistoryObservation(st, named) || syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil, errors.New("evidence lock unavailable")
	}
	return f, nil
}
