//go:build !linux

package main

import "net"

func localClamdSupported() bool                                 { return false }
func localClamdPeer(c *net.UnixConn, uid uint32) (int32, error) { return 0, errClamdProtocol }

func validateQuarantineVolume() error { return errQuarantineStore }
