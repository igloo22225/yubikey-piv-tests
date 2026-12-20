//go:build linux || darwin

package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Use stable inodes: removing the lock file on release would race a second
// opener. The kernel releases the actual lock even on a deadline or SIGKILL.
func lockResource(resource string) (func(), error) {
	root, err := stateDir()
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(root, "locks")
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, fmt.Sprintf("%x", sha256.Sum256([]byte(resource)))), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("locking %s: %w", resource, err)
	}
	return func() { _ = f.Close() }, nil
}
