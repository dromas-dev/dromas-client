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

// The script's armour reader takes no signature longer than the protocol's
// bound, its pass runs for the protocol's PassLifetime, and its check of an
// answer's Date stops at the protocol's PassSkew: it writes its own numbers,
// so nothing else ties them together.
func TestTheScriptsBoundIsTheProtocols(t *testing.T) {
	script, err := os.ReadFile("dromas.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`dr_blob\(\)\{[^\n]*\n[^\n]*\n\s*\[ "\$\(wc -c < "\$1"\)" -le ` + strconv.Itoa(protocol.MaxSignature) + ` \]`).Match(script) {
		t.Errorf("dr_blob does not hold a signature to %d", protocol.MaxSignature)
	}
	if life := strconv.Itoa(int(protocol.PassLifetime / time.Second)); !strings.Contains(string(script), `-le `+life+` ] && { cat "$DR/pass"; return; }`) || !strings.Contains(string(script), `'$t + `+life+` | todate')      # who is calling`) {
		t.Errorf("dr_pass does not sign and keep a pass for %v", protocol.PassLifetime)
	}
	if skew := strconv.Itoa(int(protocol.PassSkew / time.Second)); !strings.Contains(string(script), `[ $((n - d)) -gt `+skew+` ] || [ $((d - n)) -gt `+skew+` ]`) {
		t.Errorf("dr_datecheck does not stop at a Date more than %v off", protocol.PassSkew)
	}
}
