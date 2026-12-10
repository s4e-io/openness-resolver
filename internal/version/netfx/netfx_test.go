package netfx

import (
	"errors"
	"testing"
)

func TestCompare(t *testing.T) {
	c := Comparator{}
	cases := []struct {
		in, fixed string
		want      int
	}{
		{"4.8.4811.0", "4.8.4813.0", -1},
		{"4.8.4813.0", "4.8.4813.0", 0},
		{"4.8.9366.0", "4.8.4813.0", 1},
		{"4.8.10011.0", "4.8.9366.0", 1},
		{"4.7.3221.0", "4.7.4152.0", -1},
		{"2.0.50727.8990", "2.0.50727.9192", -1},
	}
	for _, tc := range cases {
		got, err := c.Compare(tc.in, tc.fixed)
		if err != nil || got != tc.want {
			t.Errorf("Compare(%s, %s) = %d, %v; want %d", tc.in, tc.fixed, got, err, tc.want)
		}
	}
	for _, bad := range [][2]string{{"2.0.50727.9192", "4.8.4813.0"}, {"14.8.4161.0", "4.8.4813.0"}} {
		if _, err := c.Compare(bad[0], bad[1]); !errors.Is(err, ErrLineMismatch) {
			t.Errorf("Compare(%s, %s): want ErrLineMismatch, got %v", bad[0], bad[1], err)
		}
	}
	if _, err := c.Compare("4.8", "4.8.4813.0"); err == nil {
		t.Error("short version must not parse")
	}
}

func TestReleaseFamily(t *testing.T) {
	for rel, want := range map[int]string{533325: "4.8.1", 533320: "4.8.1", 528449: "4.8", 528040: "4.8", 461814: "4.7.2", 461310: "4.7.1", 460805: "4.7", 394806: "4.6.2", 394254: ""} {
		if got := ReleaseFamily(rel); got != want {
			t.Errorf("ReleaseFamily(%d) = %q want %q", rel, got, want)
		}
	}
}
