package cli

import "testing"

func TestParseBytes(t *testing.T) {
	cases := map[string]uint64{"4096": 4096, "64KiB": 65536, "16MiB": 16 << 20, "1M": 1 << 20, " 8K ": 8192}
	for in, want := range cases {
		got, err := ParseBytes(in)
		if err != nil || got != want {
			t.Fatalf("%q -> %d %v, want %d", in, got, err, want)
		}
	}
	if _, err := ParseBytes("lots"); err == nil {
		t.Fatal("garbage accepted")
	}
}
