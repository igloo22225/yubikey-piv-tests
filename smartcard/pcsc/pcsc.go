// Package pcsc provides an OS PC/SC implementation of smartcard.Backend.
// The CGo backend requires -tags pcsc or -tags hardware (with cgo on
// Linux/macOS); otherwise Backend returns an unsupported stub.
package pcsc

import "github.com/igloo22225/yubikey-piv-tests/smartcard"

// Backend returns a smartcard.Backend backed by the operating system's PC/SC
// smart card service (pcsc-lite on Linux, PCSC.framework on macOS).
func Backend() smartcard.Backend { return backend{} }
