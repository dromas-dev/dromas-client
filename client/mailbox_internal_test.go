package client

import (
	"bytes"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dromas-dev/dromas-client/protocol"

	"filippo.io/age"
)

// With no HTTP client given, requests are bounded by requestTimeout (stall),
// so a server that stops answering cannot hold the mailbox's lock for ever, and
// the client has no Timeout of its own, which would cut a ciphertext's body
// on a slow link whatever moved (#381). A client given is used as it is,
// its own timeouts its choice.
func TestOnlyTheDefaultClientIsBoundedByTheMailbox(t *testing.T) {
	t.Parallel()
	if b, err := newMailbox(t.TempDir(), Options{}); err != nil || !b.stall || b.http.Timeout != 0 {
		t.Fatalf("the default HTTP client: bounded by the mailbox %v, Timeout %v", b.stall, b.http.Timeout)
	}
	if b, err := newMailbox(t.TempDir(), Options{HTTPClient: &http.Client{Timeout: time.Second}}); err != nil || b.stall || b.http.Timeout != time.Second {
		t.Fatalf("a client given: bounded by the mailbox %v, Timeout %v", b.stall, b.http.Timeout)
	}
}

// A pass names the server by its host, lowercase, and
// its port as a number, with none when it is 80 or 443, so
// https://dromas.dev:443 and https://dromas.dev name one server, as the server
// reads its Host (PROTOCOL.md §8).
func TestAPassNamesTheServer(t *testing.T) {
	t.Parallel()
	for base, want := range map[string]string{
		"https://dromas.dev":       "dromas.dev",
		"https://dromas.dev:443":   "dromas.dev",
		"https://Dromas.dev:0443/": "dromas.dev",
		"http://dromas:443":        "dromas",
		"http://dromas:8080":       "dromas:8080",
		"http://dromas:80":         "dromas",
		"http://dromas:":           "dromas",
		"http://[::1]:8080":        "[::1]:8080",
		"https://[::1]:443":        "[::1]",
	} {
		if got, err := (&Mailbox{base: strings.TrimRight(base, "/")}).serverName(); err != nil || got != want {
			t.Errorf("%s: the pass names %q, %v; want %q", base, got, err, want)
		}
	}
	if got, err := (&Mailbox{base: "https://dromas.dev:65536"}).serverName(); err == nil {
		t.Errorf("a port that is no port: named %q", got)
	}
	// A host is lowercased in ASCII alone: one whose K is the Kelvin sign,
	// which Unicode's rules lower to k, names no server, never key.example
	// (#405).
	if got, err := (&Mailbox{base: "https://\u212aey.example"}).serverName(); err == nil {
		t.Errorf("a host that is not ASCII: named %q", got)
	}
}

// https on port 80 is no server this client calls, whatever else names it, and
// http on 80 or 443 to this machine is, with those ports dropped from its name
// (PROTOCOL.md §8, §11.1).
func TestHTTPSOnPort80IsRefused(t *testing.T) {
	t.Parallel()
	for _, base := range []string{"https://dromas.dev:80", "https://dromas.dev:0080/", "HTTPS://Dromas.dev:80", "https://[::1]:80"} {
		if _, err := newMailbox(t.TempDir(), Options{Base: base}); err == nil || !strings.Contains(err.Error(), "never on port 80") {
			t.Errorf("%s: %v", base, err)
		}
	}
	for _, base := range []string{"https://dromas.dev", "https://dromas.dev:443", "https://dromas.dev:8080", "https://[2001:db8::80]", "http://127.0.0.1:80", "http://127.0.0.1:443"} {
		if err := checkServerURL(base); err != nil {
			t.Errorf("%s: %v", base, err)
		}
	}
}

// A link is its server's by its server name, however the two are written, and
// any other is refused (PROTOCOL.md §4.3).
func TestALinkIsComparedByServerName(t *testing.T) {
	t.Parallel()
	addr := protocol.Address{}
	own, another, notALink, notOne := "", "a link to another server", "not a link to an address", "not an address: "
	upper := strings.ToUpper(addr.String()) // the address as a person may give it, which is folded
	for _, c := range []struct{ base, s, want string }{
		{"https://dromas.dev", addr.String(), own},
		{"https://dromas.dev", "https://dromas.dev/to/" + addr.String(), own},
		{"https://dromas.dev", "https://dromas.dev:443/to/" + addr.String(), own},
		{"https://dromas.dev", "https://dromas.dev:0443/to/" + addr.String(), own},
		{"https://dromas.dev", "https://Dromas.DEV/to/" + addr.String(), own},
		{"https://dromas.dev:443", "https://dromas.dev/to/" + addr.String(), own},
		{"https://dromas.dev:8443", "https://dromas.dev:8443/to/" + addr.String(), own},
		{"http://127.0.0.1", "http://127.0.0.1:80/to/" + addr.String(), own},
		{"http://127.0.0.1:80", "http://127.0.0.1/to/" + addr.String(), own},
		{"https://[::1]:443", "https://[::1]/to/" + addr.String(), own},
		{"https://dromas.dev/base", "https://dromas.dev:443/base/to/" + addr.String(), own},

		{"https://dromas.dev", "https://other.example/to/" + addr.String(), another},
		{"https://dromas.dev", "https://dromas.dev:8443/to/" + addr.String(), another},
		{"https://dromas.dev", "https://dromas.dev@other.example/to/" + addr.String(), another},
		{"https://dromas.dev", "https://dromas.dev.other.example/to/" + addr.String(), another},
		{"https://dromas.dev", "ftp://dromas.dev/to/" + addr.String(), another},
		{"https://dromas.dev", "http://dromas.dev/to/" + addr.String(), another},
		{"http://127.0.0.1", "https://127.0.0.1/to/" + addr.String(), another},
		{"https://dromas.dev", "https://someone@dromas.dev/to/" + addr.String(), another},
		{"https://dromas.dev:443", "https://someone@dromas.dev:443/to/" + addr.String(), another},
		{"https://dromas.dev", "https://dromas.dev:80/to/" + addr.String(), another},
		{"https://dromas.dev", "https://dromas.dev:0080/to/" + addr.String(), another},
		{"https://dromas.dev", "https://dromas.dev:65536/to/" + addr.String(), another},
		{"http://127.0.0.1:8080", "http://127.0.0.1/to/" + addr.String(), another},

		// A link's path is read as the server reads it, and its query and
		// fragment are not read (PROTOCOL.md §4.3); what a person gives is
		// folded (§4.2).
		{"https://dromas.dev", "https://dromas.dev/to/" + addr.String() + "?x=1", own},
		{"https://dromas.dev", "https://dromas.dev/to/" + addr.String() + "#x", own},
		{"https://dromas.dev", "https://dromas.dev/to/d%5F" + addr.String()[2:], own},
		{"https://dromas.dev", "https://dromas.dev/to/%64_" + addr.String()[2:], own},
		{"https://dromas.dev", "https://dromas.dev/%74o/" + addr.String(), own},
		{"https://dromas.dev", "https://dromas.dev/to/" + upper, own},
		{"https://dromas.dev", upper, own},

		{"https://dromas.dev", "https://dromas.dev/to/" + addr.String() + "/", notALink},
		{"https://dromas.dev", "https://dromas.dev/" + addr.String(), notALink},
		{"https://dromas.dev", "https://dromas.dev//to/" + addr.String(), notALink},
		{"https://dromas.dev", "https://dromas.dev/to/" + addr.String() + "%2Fx", "expected 79 characters, got 81"},
		{"https://dromas.dev", "https://dromas.dev/to/", "expected 79 characters, got 0"},
		{"https://dromas.dev", "not an address", "expected 79 characters, got 14"},
		{"https://dromas.dev", addr.String()[:74], "expected 79 characters, got 74"},
		{"https://dromas.dev", addr.String()[:78] + "1", notOne},
		{"https://dromas.dev", "e_" + addr.String()[2:], notOne},
	} {
		got, err := (&Mailbox{base: c.base}).Destination(c.s)
		switch {
		case c.want == own && (err != nil || got != addr):
			t.Errorf("%s at %s: %v, %v", c.s, c.base, got, err)
		case c.want != own && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s at %s: %v, want %q", c.s, c.base, err, c.want)
		}
	}
}

// counting is an age identity that counts the calls reaching its own Unwrap,
// where a key agreement begins.
type counting struct {
	age.Identity
	n *int
}

func (c counting) Unwrap(s []*age.Stanza) ([]byte, error) { *c.n++; return c.Identity.Unwrap(s) }

// greaseOnly is an age recipient that writes stanzas of grease alone, under
// labels, so that it sits beside a recipient of any type.
type greaseOnly struct{ labels []string }

func (g greaseOnly) Wrap(k []byte) ([]*age.Stanza, error) {
	s, _, err := g.WrapWithLabels(k)
	return s, err
}

func (g greaseOnly) WrapWithLabels([]byte) ([]*age.Stanza, []string, error) {
	return []*age.Stanza{{Type: "x-grease", Args: []string{"x"}, Body: []byte("grease")}}, g.labels, nil
}

// A file without exactly one native recipient stanza reaches no key
// agreement: the stanzas are counted before age is given any prekey
// (decrypt, oneNative; PROTOCOL.md §12.3 check 1), whatever its native stanzas'
// order, and a file with one is decrypted, one key agreement for
// the one prekey given (#417 item 1). One with none is its own case (item 4).
func TestNoKeyAgreementBeforeTheStanzasAreCounted(t *testing.T) {
	t.Parallel()
	pq, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []struct {
		name  string
		own   age.Identity
		to    age.Recipient
		other func() age.Recipient
		label []string
	}{
		{"post-quantum", pq, pq.Recipient(), func() age.Recipient { s, _ := age.GenerateHybridIdentity(); return s.Recipient() }, []string{"postquantum"}},
	} {
		for _, c := range []struct {
			name string
			to   []age.Recipient
			want error
		}{
			{"a stranger's stanza, then the mailbox's", []age.Recipient{kind.other(), kind.to}, errNotOneNative},
			{"the mailbox's stanza, then a stranger's", []age.Recipient{kind.to, kind.other()}, errNotOneNative},
			{"the mailbox's stanza twice", []age.Recipient{kind.to, kind.to}, errNotOneNative},
			{"strangers' stanzas around the mailbox's", []age.Recipient{kind.other(), kind.other(), kind.to, kind.other()}, errNotOneNative},
			{"grease alone", []age.Recipient{greaseOnly{kind.label}}, errNoNative},
			{"the mailbox's stanza between grease", []age.Recipient{greaseOnly{kind.label}, kind.to, greaseOnly{kind.label}}, nil},
		} {
			var ct bytes.Buffer
			w, err := age.Encrypt(&ct, c.to...)
			if err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			n := 0
			_, err = decrypt(ct.Bytes(), []age.Identity{counting{kind.own, &n}})
			want := 1
			if c.want != nil {
				want = 0
			}
			if !errors.Is(err, c.want) || c.want == nil && err != nil || n != want {
				t.Errorf("%s, %s: %v; the prekey's own Unwrap was reached %d times, want %d", kind.name, c.name, err, n, want)
			}
		}
	}
}

// An address a person gives is read in either case, in an address list its
// owner writes as on its command line, and a wrong length is said as such
// (PROTOCOL.md §4.2).
func TestAnAddressAPersonGivesIsFolded(t *testing.T) {
	t.Parallel()
	b := &Mailbox{dir: t.TempDir()}
	a := protocol.AddressOf([]byte("a"))
	if err := os.WriteFile(b.path("allowed"), []byte(strings.ToUpper(a.String())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := b.addresses("allowed"); err != nil || len(got) != 1 || got[0] != a {
		t.Errorf("an owner's list in capitals: %v, %v", got, err)
	}
	if err := os.WriteFile(b.path("allowed"), []byte(a.String()[:74]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := b.addresses("allowed"); err == nil || !strings.Contains(err.Error(), "line 1: not an address: expected 79 characters, got 74") {
		t.Errorf("an owner's list with an address cut short: %v", err)
	}
	if got, err := GivenAddress(strings.ToUpper(a.String())); err != nil || got != a {
		t.Errorf("an address in capitals: %v, %v", got, err)
	}
	if _, err := protocol.ParseAddress(strings.ToUpper(a.String())); err == nil {
		t.Error("control: the wire's parser folds")
	}
}
