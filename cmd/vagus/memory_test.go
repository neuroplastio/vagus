package main

import "testing"

func TestOverloadedThresholds(t *testing.T) {
	for _, tc := range []struct {
		was         bool
		used, limit uint64
		want        bool
	}{
		{false, 79, 100, false},
		{false, 80, 100, true},
		{true, 75, 100, true},
		{true, 70, 100, true},
		{true, 69, 100, false},
		{false, 1 << 40, 0, false},
		{true, 1 << 40, 0, false},
	} {
		if got := overloaded(tc.was, tc.used, tc.limit); got != tc.want {
			t.Errorf("overloaded(%v, %d, %d) = %v", tc.was, tc.used, tc.limit, got)
		}
	}
}
