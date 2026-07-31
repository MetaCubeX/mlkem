// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !race && !msan && !asan && !goexperiment.boringcrypto && !plan9 && !s390x

package mlkem_test

import (
	"bytes"
	"runtime"
	"strings"
	"testing"

	. "github.com/metacubex/mlkem"
)

func TestAllocations(t *testing.T) {
	// Keep the upstream limit for key generation, parsing, encapsulation
	// and decapsulation. Go 1.20 places more temporary buffers on the heap.
	var expected float64 = 10
	if strings.HasPrefix(runtime.Version(), "go1.20") {
		expected = 12
	}
	if allocs := testing.AllocsPerRun(100, func() {
		k, err := GenerateKey768()
		if err != nil {
			t.Fatalf("GenerateKey768: %v", err)
		}
		seed := k.Bytes()
		kk, err := NewDecapsulationKey768(seed)
		if err != nil {
			t.Fatalf("NewDecapsulationKey768: %v", err)
		}
		ekBytes := kk.EncapsulationKey().Bytes()
		ek, err := NewEncapsulationKey768(ekBytes)
		if err != nil {
			t.Fatalf("NewEncapsulationKey768: %v", err)
		}
		sharedKey, ciphertext := ek.Encapsulate()
		decapsulatedKey, err := kk.Decapsulate(ciphertext)
		if err != nil {
			t.Fatalf("Decapsulate: %v", err)
		}
		if !bytes.Equal(sharedKey, decapsulatedKey) {
			t.Fatal("shared keys do not match")
		}
		sink ^= sharedKey[0]
	}); allocs > expected {
		t.Errorf("expected %0.0f allocations, got %0.1f", expected, allocs)
	}
}
