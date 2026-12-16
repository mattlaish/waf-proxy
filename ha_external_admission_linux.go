//go:build linux

package main

import (
	"errors"
	"io"
	"os"
	"syscall"
)

func haExternalAdmissionSupported() bool { return true }

// A separate root-controlled /run directory, NOT the WAF-owned RuntimeDirectory.
// Fixed relative opens with O_NOFOLLOW and O_NONBLOCK refuse unsafe paths and
// avoid blocking on a special file. The external controller is trusted root.
func readHAExternalGrant() ([]byte, error)    { return readHAExternalFile("permit.json") }
func readHAExternalBaseline() ([]byte, error) { return readHAExternalFile("baseline.json") }
func readHAExternalFile(name string) ([]byte, error) {
	denied := errors.New("external HA admission grant unavailable")
	dirFlags := syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_CLOEXEC | syscall.O_NOFOLLOW
	run, e := syscall.Open("/run", dirFlags, 0)
	if e != nil {
		return nil, denied
	}
	defer syscall.Close(run)
	var st syscall.Stat_t
	if syscall.Fstat(run, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
		return nil, denied
	}
	dir, e := syscall.Openat(run, "waf-ha-admission", dirFlags, 0)
	if e != nil {
		return nil, denied
	}
	defer syscall.Close(dir)
	if syscall.Fstat(dir, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
		return nil, denied
	}
	fd, e := syscall.Openat(dir, name, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, denied
	}
	f := os.NewFile(uintptr(fd), "external HA grant")
	if f == nil {
		syscall.Close(fd)
		return nil, denied
	}
	defer f.Close()
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Uid != 0 || st.Nlink != 1 || st.Mode&0022 != 0 || st.Size <= 0 || st.Size > haExternalGrantMaxBytes {
		return nil, denied
	}
	b, e := io.ReadAll(io.LimitReader(f, haExternalGrantMaxBytes+1))
	if e != nil || int64(len(b)) != st.Size {
		return nil, denied
	}
	var after syscall.Stat_t
	if syscall.Fstat(fd, &after) != nil || after.Dev != st.Dev || after.Ino != st.Ino || after.Mode != st.Mode || after.Uid != st.Uid || after.Gid != st.Gid || after.Nlink != st.Nlink || after.Size != st.Size || after.Mtim != st.Mtim || after.Ctim != st.Ctim {
		return nil, denied
	}
	return b, nil
}
