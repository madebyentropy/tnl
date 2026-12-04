package config

import "testing"

func TestVisitorPostQuantumRequired(t *testing.T) {
	for _, test := range []struct {
		name    string
		require *bool
		want    bool
	}{
		{"omitted", nil, true},
		{"required", new(true), true},
		{"explicit exception", new(false), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := VisitorPostQuantumRequired(test.require); got != test.want {
				t.Fatalf("required = %v, want %v", got, test.want)
			}
		})
	}
}
