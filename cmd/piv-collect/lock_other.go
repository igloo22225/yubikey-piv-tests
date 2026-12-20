//go:build !linux && !darwin

package main

import (
	"fmt"
	"sync"
)

// Without flock, exclude only concurrent use within this process. PC/SC
// hardware collection is built for Linux and macOS; this serves -fake runs.
var held sync.Map

func lockResource(resource string) (func(), error) {
	if _, busy := held.LoadOrStore(resource, struct{}{}); busy {
		return nil, fmt.Errorf("locking %s: already held", resource)
	}
	return func() { held.Delete(resource) }, nil
}
