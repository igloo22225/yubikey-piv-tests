// Copyright 2026 Filippo Valsorda
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Modified from filippo.io/yubikey-agent/internal/piv/hardware_test.go to use
// hwtest.Config and smartcard/fakeyk directly.

//go:build hardware

package conformance_test

import (
	"fmt"
	"os"
	"runtime"
	"testing"

	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/hwtest"
)

func TestMain(m *testing.M) {
	serials, err := hwtest.SerialsFromEnv("HWTEST_SERIALS")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	hwtest.Main(m, hwtest.Config{
		AllowedSerials:       serials,
		ConflictingProcesses: []string{"yubikey-agent", "lugh", "scdaemon"},
	})
}

// TestHardwareConformance runs conformanceTests against each connected
// hardware test key and a matching fake card, verifying identical results and
// APDU exchanges via [hwtest.Compare].
func TestHardwareConformance(t *testing.T) {
	profile := fakeyk.PCSCProfileLinuxPCSCLite
	if runtime.GOOS == "darwin" {
		profile = fakeyk.PCSCProfileMacOS
	}
	for _, k := range hwtest.Keys(t) {
		var fw *fakeyk.Firmware
		for _, f := range fakeyk.Firmwares() {
			if f.Version() == k.Version && f.FIPS() == k.FIPS {
				fw = f
			}
		}
		if fw == nil {
			t.Errorf("%v: no fake matches the firmware of the key", k)
			continue
		}
		for _, tt := range conformanceTests {
			t.Run(k.String()+"/"+tt.name, func(t *testing.T) {
				var keyExchanges, fakeExchanges hwtest.Exchanges
				onKey := t.Run("key", func(t *testing.T) {
					k.Reset(t)
					tt.test(t, target{
						backend:     keyExchanges.Record(k.Backend()),
						reader:      k.Reader(),
						version:     k.Version,
						serial:      k.Serial,
						fips:        k.FIPS,
						pcscProfile: profile,
					})
				})
				onFake := t.Run("fake", func(t *testing.T) {
					tg := fakeTarget(t, fw, k.Serial, profile)
					tg.backend = fakeExchanges.Record(tg.backend)
					tg.fips = k.FIPS
					// Disable touch-policy checks on the fake so its APDU
					// sequence matches the unattended hardware run.
					tg.touches = nil
					tt.test(t, tg)
				})
				if onKey != onFake {
					t.Error("the fake does not behave like the key")
				}
				if err := hwtest.Compare(&keyExchanges, &fakeExchanges); err != nil {
					t.Errorf("the fake does not answer like the key: %v", err)
				}
			})
		}
	}
}
