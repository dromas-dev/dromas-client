package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dromas-dev/dromas-client/client"
	"github.com/dromas-dev/dromas-client/internal/fakeserver"
	"github.com/dromas-dev/dromas-client/protocol"
)

// The identity holder's flow, end to end through the command line
// (PROTOCOL.md §12.7): cert request on the mailbox hands over the working
// key's public key file and nothing to sign; cert sign, where the identity is
// kept, with no config file, makes the certificate; cert install takes it, and
// recv renews under it once a renewal is due.
func TestCertRequestSignInstall(t *testing.T) {
	ctx := context.Background()
	var ahead atomic.Int64
	clock := func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	srv := fakeserver.New(t, clock)
	b, err := client.Init(ctx, t.TempDir(), client.Options{Base: srv.URL, Now: clock, WorkingKey: true})
	if err != nil {
		t.Fatal(err)
	}
	holder := t.TempDir()
	identity := filepath.Join(holder, "identity")
	if err := os.Rename(b.Path("identity"), identity); err != nil {
		t.Fatal(err)
	}
	useMailbox(t, b.Dir())
	t.Setenv("DROMAS_SERVER_URL", srv.URL)
	opt := client.Options{Now: clock}
	// The holder signs a minute after the mailbox's certificate was made, so
	// its clock's serial is above that certificate's.
	ahead.Store(int64(time.Minute))

	var out bytes.Buffer
	if err := doWith(ctx, opt, "cert request", nil, nil, &out, io.Discard); err != nil {
		t.Fatalf("cert request: %v", err)
	}
	ls := printed(t, out.String())
	if typesOf(ls) != "certificate_request" || ls[0]["address"] != b.Address().String() || ls[0]["public_key_file"] != b.Path("work", "request.pub") ||
		ls[0]["max_certificate_lifetime_seconds"] != json.Number(strconv.FormatInt(int64(protocol.MaxCertificateLifetime/time.Second), 10)) {
		t.Fatalf("cert request printed %s", out.String())
	}
	for _, gone := range []string{"certificate", "command"} {
		if _, ok := ls[0][gone]; ok {
			t.Errorf("the request carries %q: %s", gone, out.String())
		}
	}
	pub, err := os.ReadFile(ls[0]["public_key_file"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(holder, "request.pub"), pub, 0o600); err != nil {
		t.Fatal(err)
	}

	// Where the identity is kept there is no config file: one named that is
	// not there is never read.
	t.Setenv("DROMAS_CONFIG", filepath.Join(t.TempDir(), "none.toml"))
	out.Reset()
	signedFrom := clock().Unix()
	if err := doWith(ctx, opt, "cert sign", []string{"--identity-file", identity, filepath.Join(holder, "request.pub")}, nil, &out, io.Discard); err != nil {
		t.Fatalf("cert sign: %v: %s", err, out.String())
	}
	signedTo := clock().Unix()
	ls = printed(t, out.String())
	serial := ls[0]["certificate_serial"]
	n, err := serial.(json.Number).Int64()
	// The serial is the holder's clock as cert sign read it, a second that may
	// have turned while the command ran.
	if err != nil || n < signedFrom || n > signedTo || typesOf(ls) != "certificate_signed" || ls[0]["address"] != b.Address().String() ||
		ls[0]["certificate_file"] != filepath.Join(holder, "request.cert") || ls[0]["signature_file"] != filepath.Join(holder, "request.cert.sig") {
		t.Fatalf("cert sign printed %s", out.String())
	}
	before, err := protocol.ParseTime(ls[0]["certificate_not_before"].(string))
	if err != nil {
		t.Fatal(err)
	}
	after, err := protocol.ParseTime(ls[0]["certificate_not_after"].(string))
	if err != nil || after.Sub(before) != protocol.MaxCertificateLifetime || clock().Sub(before) < protocol.MaxSkew {
		t.Fatalf("the certificate runs from %s to %s, at %s: %v", before, after, clock(), err)
	}

	useMailbox(t, b.Dir())
	out.Reset()
	if err := doWith(ctx, opt, "cert install", []string{filepath.Join(holder, "request.cert"), filepath.Join(holder, "request.cert.sig")}, nil, &out, io.Discard); err != nil {
		t.Fatalf("cert install: %v: %s", err, out.String())
	}
	if typesOf(printed(t, out.String())) != "prekey" {
		t.Fatalf("cert install printed %s", out.String())
	}
	under := func() json.Number {
		t.Helper()
		st, err := client.Open(b.Dir(), client.Options{Base: srv.URL, Now: clock})
		if err != nil {
			t.Fatal(err)
		}
		s, err := st.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return json.Number(strconv.FormatUint(s.CertificateSerial, 10))
	}
	if got := under(); got != serial {
		t.Fatalf("signs under certificate %s after the install, want %s", got, serial)
	}
	installed := inUse(t, b)
	ahead.Store(int64(25 * time.Hour))
	out.Reset()
	if err := doWith(ctx, opt, "recv", nil, nil, &out, io.Discard); err != nil || out.Len() != 0 || inUse(t, b) == installed || under() != serial {
		t.Fatalf("recv a day later: %v: %s; prekey %s, %s before, under %s", err, out.String(), inUse(t, b), installed, under())
	}
}

// cert sign's command line is checked before anything is read: it needs the
// identity key file named, and a serial and a lifetime a certificate may have
// (PROTOCOL.md §7).
func TestCertSignRefusesALineNoCertificateCanCome(t *testing.T) {
	ctx := context.Background()
	t.Setenv("DROMAS_CONFIG", filepath.Join(t.TempDir(), "none.toml"))
	for name, args := range map[string][]string{
		"no identity key file":               {"request.pub"},
		"serial 0":                           {"--identity-file", "identity", "--serial", "0", "request.pub"},
		"serial above 2^53 - 1":              {"--identity-file", "identity", "--serial", strconv.FormatUint(protocol.MaxSerial+1, 10), "request.pub"},
		"longer than the protocol's maximum": {"--identity-file", "identity", "--lifetime", "45d1h1s", "request.pub"},
		"no time for a message":              {"--identity-file", "identity", "--lifetime", "7d1h", "request.pub"},
	} {
		var out bytes.Buffer
		err := do(ctx, "cert sign", args, nil, &out, io.Discard)
		var wrong *usageError
		if !errors.As(err, &wrong) || out.Len() != 0 {
			t.Errorf("%s: %v; printed %q", name, err, out.String())
		}
	}
}
