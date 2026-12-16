//go:build linux

package main

import (
	"errors"
	"io"
	"os"
	"syscall"
)

// Fixed root-controlled trust directory, no arbitrary caller paths.
func readLocalIssuerTrustFile(binding string) ([]byte, error) {
	if !scopeDigest(binding) {
		return nil, errors.New("invalid issuer binding")
	}
	name := binding + ".json"
	denied := errors.New("local issuer trust snapshot unavailable")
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
	dir, e := syscall.Openat(run, "waf-issuer-trust", dirFlags, 0)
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
	f := os.NewFile(uintptr(fd), "local issuer trust snapshot")
	if f == nil {
		syscall.Close(fd)
		return nil, denied
	}
	defer f.Close()
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Uid != 0 || st.Nlink != 1 || st.Mode&0022 != 0 || st.Size <= 0 || st.Size > apiIdentityMaxJWKSBytes {
		return nil, denied
	}
	b, e := io.ReadAll(io.LimitReader(f, apiIdentityMaxJWKSBytes+1))
	if e != nil || int64(len(b)) != st.Size {
		return nil, denied
	}
	var after syscall.Stat_t
	if syscall.Fstat(fd, &after) != nil || after.Dev != st.Dev || after.Ino != st.Ino || after.Mode != st.Mode || after.Uid != st.Uid || after.Gid != st.Gid || after.Nlink != st.Nlink || after.Size != st.Size || after.Mtim != st.Mtim || after.Ctim != st.Ctim {
		return nil, denied
	}
	return b, nil
}
