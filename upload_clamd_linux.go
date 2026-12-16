//go:build linux

package main

import (
	"net"
	"os"
	"syscall"
)

func localClamdSupported() bool { return true }
func localClamdPeer(c *net.UnixConn, uid uint32) (int32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var inner error
	if err = raw.Control(func(fd uintptr) {
		cred, inner = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if inner != nil || cred == nil || cred.Uid != uid || cred.Pid <= 0 {
		return 0, errClamdProtocol
	}
	return cred.Pid, nil
}

// Require a separately mounted ext4/XFS filesystem and root-controlled
// ancestors. The operator independently owns encryption and backup exclusion.
func validateQuarantineVolume() error {
	if os.Geteuid() == 0 {
		return errQuarantineStore
	}
	var parent, volume *syscall.Stat_t
	for _, path := range []string{"/", "/var", "/var/lib", quarantineVolume} {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return errQuarantineStore
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return errQuarantineStore
		}
		if path == "/var/lib" {
			parent = st
		}
		if path == quarantineVolume {
			volume = st
		}
	}
	info, err := os.Lstat(quarantineDir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !securityHistoryOwned(info) {
		return errQuarantineStore
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || volume.Dev == parent.Dev || st.Dev != volume.Dev {
		return errQuarantineStore
	}
	var fs syscall.Statfs_t
	// Linux ST_NOSUID=2, ST_NODEV=4, ST_NOEXEC=8, ST_RDONLY=1.
	if syscall.Statfs(quarantineDir, &fs) != nil || (fs.Type != 0xEF53 && fs.Type != 0x58465342) || fs.Flags&0xf != 0xe {
		return errQuarantineStore
	}
	return nil
}
