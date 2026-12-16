package sh_test

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dromas-dev/dromas-client/protocol"
)

// The script signs and verifies signatures of exactly the protocol's
// SignatureSize, its pass runs for the protocol's PassLifetime, and its check
// of an answer's Date stops at the protocol's PassSkew: it writes its own
// numbers, so nothing else ties them together.
func TestTheScriptsBoundIsTheProtocols(t *testing.T) {
	script, err := os.ReadFile("dromas.sh")
	if err != nil {
		t.Fatal(err)
	}
	size := strconv.Itoa(protocol.SignatureSize)
	for _, f := range []string{"dr_sign", "dr_verify"} {
		if !regexp.MustCompile(`\n` + f + `\(\)\{[^\n]*\n[^\n]*\[ "\$\(wc -c < "\$[23](\.new)?"\)" -eq ` + size + ` \]`).Match(script) {
			t.Errorf("%s does not hold a signature to %s bytes", f, size)
		}
	}
	if n := strings.Count(string(script), `"$(wc -c < "$3")" -eq `+size+` ]`); n != 2 {
		t.Errorf("dr_verify and dr_signed hold a signature to %s bytes %d times, want 2", size, n)
	}
	if life := strconv.Itoa(int(protocol.PassLifetime / time.Second)); !strings.Contains(string(script), `-le `+life+` ] && { cat "$DR/pass"; return; }`) || !strings.Contains(string(script), `'$t + `+life+` | todate')      # who is calling`) {
		t.Errorf("dr_pass does not sign and keep a pass for %v", protocol.PassLifetime)
	}
	if skew := strconv.Itoa(int(protocol.PassSkew / time.Second)); !strings.Contains(string(script), `[ $((n - d)) -gt `+skew+` ] || [ $((d - n)) -gt `+skew+` ]`) {
		t.Errorf("dr_datecheck does not stop at a Date more than %v off", protocol.PassSkew)
	}
}
