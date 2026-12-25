package agentb

import (
	"testing"
)

func TestMediaAffinityKeyPairing(t *testing.T) {
	cases := [][2]string{
		{"---an6lH3gc.opus", "---an6lH3gc.info.json"},
		{"--0_Hqq8260.m4a", "--0_Hqq8260.info.json"},
		{"--5eLH0dCW8.webm", "--5eLH0dCW8.info.json"},
		{"sub/dir/abc123.opus", "sub/dir/abc123.info.json"},
	}
	for _, tc := range cases {
		k1 := mediaAffinityKey(tc[0])
		k2 := mediaAffinityKey(tc[1])
		if k1 != k2 || k1 == "" {
			t.Fatalf("affinity key mismatch for %q (%q) vs %q (%q)", tc[0], k1, tc[1], k2)
		}
	}
}
