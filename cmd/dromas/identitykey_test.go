package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/dromas-dev/dromas-client/client"
	"github.com/dromas-dev/dromas-client/internal/fakeserver"
)

// encryptIdentity wraps the identity key file at file with passphrase, as
// age -p does, in the file itself, so that its permissions stay. The work
// factor is age's least, for a test's time.
func encryptIdentity(t *testing.T, file, passphrase string) {
	t.Helper()
	raw, err := os.ReadFile(file) //nolint:gosec // the test's own
	if err != nil {
		t.Fatal(err)
	}
	r, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		t.Fatal(err)
	}
	r.SetWorkFactor(10)
	var out bytes.Buffer
	w, err := age.Encrypt(&out, r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_TRUNC, 0) //nolint:gosec // the test's own
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(out.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// failed is the "error" line a command's failure prints.
func failed(t *testing.T, err error) map[string]any {
	t.Helper()
	var errs bytes.Buffer
	report(err, &errs)
	var l map[string]any
	if jerr := json.Unmarshal(errs.Bytes(), &l); jerr != nil {
		t.Fatalf("%v: %q", jerr, errs.String())
	}
	return l
}

// An identity kept apart from a mailbox under certificates, its key file
// wrapped by age -p, signs only once something gives the passphrase: with no
// terminal, or prompting off, a revocation fails with identity_locked,
// naming the key file. status says the key file has a passphrase, and needs
// no look for it while no renewal is due.
func TestAWrappedKeyFileIsLockedUntilAPassphraseIsGiven(t *testing.T) {
	cleanEnv(t)
	srv := fakeserver.New(t, time.Now)
	dir := t.TempDir()
	t.Setenv("DROMAS_CONFIG", configFor(t, dir))
	t.Setenv("DROMAS_SERVER_URL", srv.URL)
	if err := do(t.Context(), "init", []string{"--offline"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "identity")
	encryptIdentity(t, file, "correct horse")
	for _, flags := range [][]string{{"--no-prompt"}, nil} {
		err := do(t.Context(), "revocation make", flags, nil, io.Discard, io.Discard)
		if l := failed(t, err); l["code"] != client.IdentityLocked || l["identity_file"] != file {
			t.Errorf("a revocation with no passphrase, %v: %v", flags, l)
		}
	}
	var out bytes.Buffer
	if err := do(t.Context(), "status", nil, nil, &out, io.Discard); err != nil {
		t.Errorf("status of a locked mailbox with no renewal due: %v", err)
	}
	if !strings.Contains(out.String(), `"identity_key":"passphrase"`) {
		t.Errorf("status: %s", out.String())
	}
}

// terminalStdin has isTerminal take stdin as a terminal, for one test: go test
// gives none.
func terminalStdin(t *testing.T) {
	t.Helper()
	was := isTerminal
	isTerminal = func(io.Reader) bool { return true }
	t.Cleanup(func() { isTerminal = was })
}

// The terminal's prompt reads a passphrase as readpassphrase(3), which ssh
// reads one with: an end of input (^D) and an empty line are no passphrase; a
// ^C at the prompt ends the command's context, as an interrupt by a signal
// does; and an interrupt by a signal restores the terminal's settings, echo
// among them, and ends the read at once with the interrupt's error, a read
// still blocked. A terminal itself is a test by hand, under a pseudo-terminal:
// go test gives none.
func TestTheTerminalPromptReadsAsReadpassphrase(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		pass []byte
		err  error
		want []byte
		werr error
	}{
		"a passphrase":  {pass: []byte("correct horse"), want: []byte("correct horse")},
		"^D":            {err: io.EOF, werr: client.ErrNoPassphrase},
		"an empty line": {pass: []byte{}, werr: client.ErrNoPassphrase},
		"^C":            {err: errInterrupted, werr: context.Canceled},
	} {
		ctx, interrupt := context.WithCancel(t.Context())
		restored := false
		got, err := askTerminal(ctx, interrupt, func() ([]byte, error) { return c.pass, c.err }, func() error { restored = true; return nil })
		if !bytes.Equal(got, c.want) || !errors.Is(err, c.werr) || (c.werr == nil && err != nil) {
			t.Errorf("%s: %q, %v", name, got, err)
		}
		if restored || (ctx.Err() != nil) != errors.Is(c.werr, context.Canceled) {
			t.Errorf("%s: the settings restored by askTerminal: %v; the command's context: %v", name, restored, ctx.Err())
		}
		interrupt()
	}

	ctx, interrupt := context.WithCancel(t.Context())
	blocked := make(chan struct{})
	defer close(blocked)
	restored := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		_, err := askTerminal(ctx, interrupt, func() ([]byte, error) { <-blocked; return nil, io.EOF }, func() error { restored <- struct{}{}; return nil })
		done <- err
	}()
	interrupt()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("an interrupt at the prompt: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("an interrupt did not end the prompt")
	}
	select {
	case <-restored:
	default:
		t.Error("an interrupt left the terminal's settings unrestored")
	}
}

// recv renews a mailbox under a certificate while its identity's key is
// locked, under the certificate it holds (PROTOCOL.md §12.7): no
// renewal_failed line, and exit status 0, at each recv.
func TestRecvRenewsUnderTheCertificateItHoldsWhileTheKeyIsLocked(t *testing.T) {
	ctx := context.Background()
	// Made 25 hours ago, by a clock the server shares (TestRecvSaysARenewalFailed).
	var ago atomic.Int64
	ago.Store(int64(25 * time.Hour))
	clock := func() time.Time { return time.Now().Add(-time.Duration(ago.Load())) }
	srv := fakeserver.New(t, clock)
	b, err := client.Init(ctx, t.TempDir(), client.Options{Base: srv.URL, Now: clock, WorkingKey: true})
	if err != nil {
		t.Fatal(err)
	}
	ago.Store(0)
	encryptIdentity(t, b.Path("identity"), "correct horse")
	useMailbox(t, b.Dir())
	t.Setenv("DROMAS_SERVER_URL", srv.URL)
	var out bytes.Buffer
	if err := do(ctx, "recv", []string{"--no-prompt"}, nil, &out, io.Discard); err != nil {
		t.Fatalf("recv: %v: %s", err, out.String())
	}
	if strings.Contains(typesOf(printed(t, out.String())), "renewal_failed") {
		t.Errorf("recv: %s", out.String())
	}
}

// No prompt opens once the command's context has ended: nothing would restore
// the terminal it made raw (#803 item 2).
func TestNoPromptOpensOnceTheCommandIsInterrupted(t *testing.T) {
	terminalStdin(t)
	ctx, interrupt := context.WithCancel(t.Context())
	interrupt()
	var errs bytes.Buffer
	e := &cli{ctx: ctx, interrupt: interrupt, cfg: &config{}, stdin: os.Stdin, stderr: &errs}
	if _, err := e.passphrase("identity"); !errors.Is(err, context.Canceled) || errs.Len() != 0 {
		t.Errorf("the prompt after an interrupt: %v; said %q", err, errs.String())
	}
}

// keysRead notes a ^C, which term.Terminal reads as the end of input, so the
// prompt takes it as an interrupt, and a ^D as no passphrase (#803 item 10).
func TestKeysReadNotesACtrlC(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]bool{"pass\r": false, "pa\x03": true, "\x04": false} {
		k := &keysRead{r: strings.NewReader(in)}
		if _, err := io.ReadAll(k); err != nil {
			t.Fatal(err)
		}
		if k.interrupted != want {
			t.Errorf("%q: interrupted %v", in, k.interrupted)
		}
	}
}
