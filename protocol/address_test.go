package protocol

import (
	"strings"
	"testing"
)

// One text per address: Go's decoder skips a line feed and a carriage return,
// so length alone would let another text through.
func TestAnAddressHasOneText(t *testing.T) {
	if _, err := ParseAddress("d_" + strings.Repeat("a", 77)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"d_" + strings.Repeat("a", 76) + "\n",
		"d_" + strings.Repeat("a", 76) + "\r",
		"d_" + "\n" + strings.Repeat("a", 76),
		"d_" + strings.Repeat("a", 75) + "\r\n",
		"d_" + strings.Repeat("a", 76) + "=",
		"d_" + strings.Repeat("a", 74) + "a===",
		"d_" + strings.Repeat("a", 76) + "1",
	} {
		if a, err := ParseAddress(bad); err == nil {
			t.Errorf("%q read as %s", bad, a)
		}
	}
}
