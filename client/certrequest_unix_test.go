//go:build unix

package client_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dromas-dev/dromas-client/client"
	"github.com/dromas-dev/dromas-client/internal/forge"
	"github.com/dromas-dev/dromas-client/protocol"
)

// guideBlock is the first sh block of docs/guide.md under the line after.
func guideBlock(t *testing.T, after string) string {
	t.Helper()
	page, err := os.ReadFile(filepath.Join("..", "docs", "guide.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(page), after)
	_, block, ok2 := strings.Cut(section, "```sh\n")
	block, _, ok3 := strings.Cut(block, "```")
	if !ok || !ok2 || !ok3 {
		t.Fatalf("docs/guide.md has no sh block after %q", after)
	}
	var script strings.Builder
	for l := range strings.Lines(block) {
		script.WriteString(strings.TrimPrefix(l, "   "))
	}
	return script.String()
}

// The guide's commands that make a certificate with stock tools where the
// identity is kept, run on the request's public key file, write the two files
// cert install takes: a certificate that installs, and that the mailbox
// renews under (docs/guide.md, "Get the next certificate"; PROTOCOL.md §12.7).
// The holder's clock is the mailbox's, a minute after the request.
func TestTheGuidesCertificateByStockToolsInstalls(t *testing.T) {
	t.Parallel()
	forge.OpenSSL(t)
	script := guideBlock(t, "To make the certificate with stock `openssl` instead of `dromas cert sign`")
	const clock = "NOW=$(date +%s)"
	if !strings.Contains(script, clock) {
		t.Fatalf("the guide's commands read the clock in no way this test sets: %s", script)
	}
	e := newWorkEnv(t)
	b, _, raw := keptElsewhere(t, e)
	r, err := b.RequestCertificate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Add(time.Minute)
	dir := t.TempDir()
	pub, err := os.ReadFile(r.PublicKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"identity": raw, "request.pub": pub} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sh := strings.NewReplacer("<address>", b.Address().String(), clock, "NOW="+strconv.FormatInt(e.clock.Now().Unix(), 10)).Replace(script)
	cmd := exec.Command("sh", "-ec", sh) //nolint:gosec // the guide's own commands
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the guide's commands: %v: %s", err, out)
	}
	statement, err := os.ReadFile(filepath.Join(dir, "request.cert"))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := os.ReadFile(filepath.Join(dir, "request.cert.sig"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := b.InstallCertificate(t.Context(), statement, sig)
	if err != nil || p.Rank != uint64(e.clock.Now().Unix()) {
		t.Fatalf("install of what the guide's commands wrote: %v; prekey %+v; statement %q", err, p, statement)
	}
	before := numberOf(t, b)
	e.clock.Add(8 * 24 * time.Hour)
	if res := receive(t, b); res.RenewErr != nil || signsUnder(t, b) != p.Rank || numberOf(t, b) == before {
		t.Fatalf("the renewal under the certificate: %v; certificate %d, prekey %d", res.RenewErr, signsUnder(t, b), numberOf(t, b))
	}
}

// The certificate dromas cert sign makes verifies under stock OpenSSL: its
// statement, signed by the identity, read by openssl pkeyutl -verify under
// the identity's public key, as a verifier with stock tools reads it.
func TestTheCertificateCertifyMakesVerifiesUnderStockOpenSSL(t *testing.T) {
	t.Parallel()
	forge.OpenSSL(t)
	e := newWorkEnv(t)
	b, _, raw := keptElsewhere(t, e)
	r, err := b.RequestCertificate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pub, err := os.ReadFile(r.PublicKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	idpub, err := protocol.MarshalPublicKey(b.Identity().PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"identity": raw, "request.pub": pub, "identity.pub": idpub} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := client.Certify(client.CertifyOptions{IdentityFile: filepath.Join(dir, "identity"), PublicKeyFile: filepath.Join(dir, "request.pub")})
	if err != nil {
		t.Fatal(err)
	}
	verify := func() error {
		return exec.Command("openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", filepath.Join(dir, "identity.pub"), "-in", c.StatementFile, "-sigfile", c.SignatureFile).Run() //nolint:gosec // the test's own files
	}
	if err := verify(); err != nil {
		t.Fatalf("openssl pkeyutl -verify of what Certify wrote: %v", err)
	}
	// Control: the same check fails on a statement changed by one byte.
	statement, err := os.ReadFile(c.StatementFile)
	if err != nil {
		t.Fatal(err)
	}
	statement[len(statement)-2] ^= 1
	if err := os.WriteFile(c.StatementFile, statement, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verify(); err == nil {
		t.Fatal("control: openssl pkeyutl -verify takes a statement changed by one byte")
	}
}

// The guide's commands for the holder's revocation of certificates, run with
// stock tools beside the identity, write a record the mailbox keeps, and the
// next request is numbered above it (docs/guide.md, "If the working key is
// stolen").
func TestTheGuidesRevocationByTheHolderIsARecordTheMailboxKeeps(t *testing.T) {
	t.Parallel()
	forge.OpenSSL(t)
	script := guideBlock(t, "### If the working key is stolen")
	e := newWorkEnv(t)
	b, _, raw := keptElsewhere(t, e)
	serial := signsUnder(t, b)
	dir := t.TempDir()
	doc, err := os.ReadFile(b.Path("identity.doc"))
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"identity": raw, "identity.doc": doc} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sh := strings.NewReplacer("<address>", b.Address().String(), "<serial>", strconv.FormatUint(serial, 10)).Replace(script)
	cmd := exec.Command("sh", "-ec", sh) //nolint:gosec // the guide's own commands
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the guide's commands: %v: %s", err, out)
	}
	line, err := os.ReadFile(filepath.Join(dir, "record"))
	if err != nil {
		t.Fatal(err)
	}
	var rec protocol.Revocations
	if err := protocol.Unmarshal(bytes.TrimSpace(line), &rec); err != nil {
		t.Fatalf("the record the guide's commands wrote: %v: %s", err, line)
	}
	if _, _, err := b.KeepRevocation(t.Context(), &rec); err != nil {
		t.Fatalf("keep the record: %v", err)
	}
	r, err := b.RequestCertificate(t.Context())
	if err != nil || r.LowestSerial <= serial {
		t.Fatalf("the request after the revocation through %d: %+v, %v", serial, r, err)
	}
}
