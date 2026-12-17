package protocol

import (
	"bytes"
	"encoding/base64"
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestPassRoundTrip(t *testing.T) {
	now := time.Date(2026, 10, 12, 21, 30, 15, 500, time.UTC)
	b := newCertMailbox(t)
	cert := b.certify(t, 3, now.Add(-2*time.Hour))
	a := b.id.Address()
	header, notAfter, err := NewPass(b.work, a, cert.Serial(), "dromas.dev", now)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 10, 12, 22, 30, 15, 0, time.UTC); !notAfter.Equal(want) {
		t.Errorf("runs out at %v, want %v", notAfter, want)
	}
	if !strings.HasPrefix(header, `dromas-pass address="`+a.String()+`", rank="3", not_after="2026-10-12T22:30:15Z", signature="`) {
		t.Errorf("header %q", header)
	}
	pass, err := ParsePass(header)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pass.Verify(b.id, cert, "dromas.dev", now)
	if err != nil {
		t.Fatal(err)
	}
	if got.Identity() || !got.Certificate().Same(cert) {
		t.Error("the signer returned is not the certificate the pass was signed under")
	}
	// Good to the last second, for a server whose clock is up to PassSkew
	// behind the mailbox's.
	if _, err := pass.Verify(b.id, cert, "dromas.dev", notAfter.Add(-time.Second)); err != nil {
		t.Errorf("a second before it runs out: %v", err)
	}
	if _, err := pass.Verify(b.id, cert, "dromas.dev", notAfter.Add(-MaxPassLifetime)); err != nil {
		t.Errorf("exactly %v before it runs out: %v", MaxPassLifetime, err)
	}
	other := newCertMailbox(t)
	for name, tc := range map[string]struct {
		id     *Identity
		cert   *Certificate
		server string
		at     time.Time
		want   error
	}{
		"run out":                    {b.id, cert, "dromas.dev", notAfter, ErrPassExpired},
		"long after":                 {b.id, cert, "dromas.dev", notAfter.Add(24 * time.Hour), ErrPassExpired},
		"too far ahead":              {b.id, cert, "dromas.dev", notAfter.Add(-MaxPassLifetime - time.Second), ErrPass},
		"another server":             {b.id, cert, "example.org", now, ErrPass},
		"the same host, a port":      {b.id, cert, "dromas.dev:8443", now, ErrPass},
		"another mailbox's identity": {other.id, cert, "dromas.dev", now, ErrPass},
		"no server name":             {b.id, cert, "", now, ErrPass},
		"a name in capitals":         {b.id, cert, "Dromas.dev", now, ErrPass},
		"a name with a path":         {b.id, cert, "dromas.dev/v1", now, ErrPass},
		"no certificate on record":   {b.id, nil, "dromas.dev", now, ErrCertificate},
		"another certificate":        {b.id, b.certify(t, 4, now), "dromas.dev", now, ErrCertificate},
		"its certificate ended":      {b.id, cert, "dromas.dev", cert.NotAfter(), ErrPassExpired},
	} {
		if _, err := pass.Verify(tc.id, tc.cert, tc.server, tc.at); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", name, err, tc.want)
		}
	}
	// A signature over another statement is no pass: one of the same text at
	// another rank, or another kind of statement of the mailbox's.
	for name, stmt := range map[string][]byte{
		"at rank 0":         PassStatement(a, 0, "dromas.dev", notAfter),
		"a revocation":      RevocationStatement(a),
		"another not_after": PassStatement(a, 3, "dromas.dev", notAfter.Add(time.Minute)),
	} {
		sig, err := Sign(b.work, stmt)
		if err != nil {
			t.Fatal(err)
		}
		forged := &Pass{Address: a, Rank: 3, NotAfter: notAfter, signature: sig}
		if _, err := forged.Verify(b.id, cert, "dromas.dev", now); !errors.Is(err, ErrPass) {
			t.Errorf("a signature over %s: %v", name, err)
		}
	}
	// The identity's pass, at rank 0, verifies as the identity, with a
	// certificate on record or none: holding it to what the call takes is the
	// caller's. The working key's at rank 0 does not.
	for name, k := range map[string]bool{"the identity": true, "the working key": false} {
		key := b.work
		if k {
			key = b.identity
		}
		h, _, err := NewPass(key, a, 0, "dromas.dev", now)
		if err != nil {
			t.Fatal(err)
		}
		p, err := ParsePass(h)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []*Certificate{nil, cert} {
			signer, err := p.Verify(b.id, c, "dromas.dev", now)
			if k && (err != nil || !signer.Identity()) || !k && !errors.Is(err, ErrPass) {
				t.Errorf("a pass at rank 0 signed by %s: %v", name, err)
			}
		}
	}
}

func TestParsePass(t *testing.T) {
	a := "d_" + strings.Repeat("abcdefgh234567", 5) + "abcdefa"
	sig := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, SignatureSize))
	good := `dromas-pass address="` + a + `", rank="1792000000", not_after="2026-10-12T21:40:15Z", signature="` + sig + `"`
	p, err := ParsePass(good)
	if err != nil {
		t.Fatal(err)
	}
	if p.Address.String() != a || p.Rank != 1792000000 || !p.NotAfter.Equal(time.Date(2026, 10, 12, 21, 40, 15, 0, time.UTC)) {
		t.Errorf("parsed %v %v", p.Address, p.NotAfter)
	}
	// What RFC 9110 §11 lets a recipient read is read as the same values
	// (testdata/vectors/pass/ has each form against a real signature).
	for name, form := range map[string]string{
		"the scheme in capitals":      strings.Replace(good, "dromas-pass", "Dromas-Pass", 1),
		"a name in capitals":          strings.Replace(good, "not_after=", "NOT_AFTER=", 1),
		"no space after a comma":      strings.Replace(good, `", not_after`, `",not_after`, 1),
		"another order":               `dromas-pass not_after="2026-10-12T21:40:15Z", rank="1792000000", address="` + a + `", signature="` + sig + `"`,
		"whitespace around = and ,":   `dromas-pass address =` + "\t" + `"` + a + `" ,rank= "1792000000" ,not_after= "2026-10-12T21:40:15Z"` + "\t,\t" + `signature ="` + sig + `"`,
		"the rank as a token":         strings.Replace(good, `rank="1792000000"`, `rank=1792000000`, 1),
		"spaces after the scheme":     strings.Replace(good, "dromas-pass ", "dromas-pass   ", 1),
		"the address as a token":      strings.Replace(good, `"`+a+`"`, a, 1),
		"empty list elements":         `dromas-pass , ,address="` + a + `",,rank="1792000000",not_after="2026-10-12T21:40:15Z", signature="` + sig + `",`,
		"whitespace around the value": " " + good + "\t",
	} {
		q, err := ParsePass(form)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if q.Address != p.Address || q.Rank != p.Rank || !q.NotAfter.Equal(p.NotAfter) || !bytes.Equal(q.signature, p.signature) {
			t.Errorf("%s: read as other values", name)
		}
	}
	for name, bad := range map[string]string{
		"empty":                      "",
		"a bearer token":             "Bearer drt1_" + strings.Repeat("A", 50),
		"the scheme alone":           "dromas-pass",
		"a tab after the scheme":     strings.Replace(good, "dromas-pass ", "dromas-pass\t", 1),
		"a name twice":               good + `, Address="` + a + `"`,
		"a backslash":                strings.Replace(good, `address="`, `address="`+"\\", 1),
		"a control character":        strings.Replace(good, `signature="`, `signature="`+"\x01", 1),
		"a quote not closed":         strings.TrimSuffix(good, `"`),
		"no parameter":               "dromas-pass ,",
		"a parameter missing":        `dromas-pass address="` + a + `", rank="1792000000", not_after="2026-10-12T21:40:15Z"`,
		"no rank":                    strings.Replace(good, `rank="1792000000", `, "", 1),
		"a rank with a leading zero": strings.Replace(good, `rank="1792000000"`, `rank="01792000000"`, 1),
		"a rank of 00":               strings.Replace(good, `rank="1792000000"`, `rank="00"`, 1),
		"a rank past 2^53 − 1":       strings.Replace(good, `rank="1792000000"`, `rank="9007199254740992"`, 1),
		"a space in the signature":   strings.Replace(good, sig, sig[:4]+" "+sig[4:], 1),
		"a line break in the base64": strings.Replace(good, sig, sig[:4]+"\n"+sig[4:], 1),
		"an extra parameter":         good + `, extra="1"`,
		"a trailing newline":         good + "\n",
		"an address in capitals":     strings.Replace(good, a, strings.ToUpper(a), 1),
		"a short address":            strings.Replace(good, a, a[:63], 1),
		"a time with an offset":      strings.Replace(good, "21:40:15Z", "21:40:15+", 1),
		"a time that is no time":     strings.Replace(good, "2026-10-12T21:40:15Z", "2026-13-12T21:40:15Z", 1),
		"no quotes":                  strings.ReplaceAll(good, `"`, ""), // ":" and "=" are not a token's
		"an empty signature":         strings.Replace(good, sig, "", 1),
		"base64url in the signature": strings.Replace(good, sig, strings.NewReplacer("+", "-", "/", "_").Replace(sig)+"-", 1),
		"loose base64 padding":       strings.Replace(good, sig, sig+"=", 1),
	} {
		if _, err := ParsePass(bad); !errors.Is(err, ErrPass) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The value is bounded by what a pass can be: one carrying a rank of 16
	// digits and a signature of SignatureSize bytes is the longest, and
	// parses. A longer value is refused for its length, before the grammar or
	// the base64 is read.
	longest := `dromas-pass address="` + a + `", rank="1000000000000000", not_after="2026-10-12T21:40:15Z", signature="` + sig + `"`
	if len(longest) != MaxPassAuthorization {
		t.Errorf("a pass with a rank of 16 digits is %d bytes long, and MaxPassAuthorization is %d", len(longest), MaxPassAuthorization)
	}
	if _, err := ParsePass(longest[:len(longest)-1] + `"`); err != nil {
		t.Errorf("the longest pass: %v", err)
	}
	if _, err := ParsePass(longest + ","); !errors.Is(err, ErrPass) || !strings.Contains(err.Error(), "longer than a pass can be") {
		t.Errorf("a pass a byte too long: %v", err)
	}
}

func TestCheckServerName(t *testing.T) {
	longest := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 61)
	for _, s := range []string{"dromas.dev", "dromas:8080", "127.0.0.1:8013", "localhost", "[::1]:8080", "a-b.example.org:8443", "[2001:db8::1]", "[::ffff:192.0.2.1]:8443", "dromas.dev:1", "dromas.dev:65535", longest} {
		if err := CheckServerName(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"", "Dromas.dev", "https://dromas.dev", "dromas.dev/", "dromas.dev:", "dromas.dev:123456", "dromas dev", "dromas.dev\n", "-dromas.dev", "dromas.dev.:80x", strings.Repeat("a", 256),
		longest + "a", "a..b", "a-.b", "a.-b", "dromas.dev.", "_dromas.dev", "dromas~dev", "dromas%2edev", strings.Repeat("a", 64) + ".dev",
		"dromas.dev:80", "dromas.dev:443", "[::1]:80", "[::1]:443", "dromas.dev:0", "dromas.dev:0808", "dromas.dev:65536", "[:]:8080", "[:1]:8080", "[:::::1]:808", "[::1", "[192.0.2.1]", "[::1%25en0]", "[::G]", "[::A]", "[v1.x]"} {
		if err := CheckServerName(s); !errors.Is(err, ErrPass) {
			t.Errorf("%q: %v", s, err)
		}
	}
}

// ServerName writes a URL's host and port, or a Host, as a name CheckServerName
// takes, wherever it can: a port of 80 or 443 goes, and what is no port stays,
// for CheckServerName to refuse.
func TestServerName(t *testing.T) {
	for in, want := range map[string]string{
		"dromas.dev": "dromas.dev", "Dromas.DEV": "dromas.dev", "dromas.dev:": "dromas.dev",
		"dromas.dev:443": "dromas.dev", "dromas.dev:0443": "dromas.dev", "dromas.dev:80": "dromas.dev", "dromas.dev:00080": "dromas.dev",
		"dromas.dev:8443": "dromas.dev:8443", "dromas.dev:08443": "dromas.dev:8443", "127.0.0.1:80": "127.0.0.1", "127.0.0.1:8080": "127.0.0.1:8080",
		"[::1]": "[::1]", "[::1]:443": "[::1]", "[::1]:8080": "[::1]:8080",
	} {
		got := ServerName(in)
		if got != want {
			t.Errorf("ServerName(%q) = %q, want %q", in, got, want)
		}
		if err := CheckServerName(got); err != nil {
			t.Errorf("ServerName(%q) = %q: %v", in, got, err)
		}
	}
	for _, in := range []string{"dromas.dev:65536", "dromas.dev:+443", "dromas.dev:443x", "dromas.dev:0", "\u212aey.example"} {
		if got := ServerName(in); CheckServerName(got) == nil {
			t.Errorf("ServerName(%q) = %q, a name", in, got)
		}
	}
}

// senderForm is the one form a sender writes a pass in (PROTOCOL.md §8),
// the only one a server took before it read passes as RFC 9110 lets it.
var senderForm = regexp.MustCompile(`\A` + PassScheme + ` address="(d_[a-z2-7]{77})", rank="(0|[1-9][0-9]{0,15})", not_after="([0-9TZ:-]{20})", signature="([A-Za-z0-9+/]+={0,2})"\z`)

// Whatever ParsePass takes, in any form, it reads as the values of a pass in
// the one form a sender writes: those values, written in that form, are
// taken and read back the same. So a looser read of the header gives no value
// the sender's form could not, and the statement the signature covers is
// built from the same values either way.
func FuzzParsePass(f *testing.F) {
	header := strings.TrimSuffix(string(read(f, "a/pass.authorization")), "\n")
	f.Add(header)
	f.Add(strings.TrimSuffix(string(read(f, "b/pass.authorization")), "\n"))
	m, err := filepath.Glob(filepath.Join(vectors, "pass", "*.authorization"))
	if err != nil || len(m) == 0 {
		f.Fatalf("no pass/ vectors: %v", err)
	}
	for _, name := range m {
		f.Add(string(read(f, filepath.Join("pass", filepath.Base(name)))))
	}
	f.Fuzz(func(t *testing.T, v string) {
		p, err := ParsePass(v)
		if err != nil {
			if !errors.Is(err, ErrPass) {
				t.Fatalf("refused, but not as ErrPass: %v", err)
			}
			return
		}
		if len(v) > MaxPassAuthorization {
			t.Fatalf("took a value of %d bytes", len(v))
		}
		canonical := p.Authorization()
		if !senderForm.MatchString(canonical) {
			t.Fatalf("its values are not a sender's: %q", canonical)
		}
		q, err := ParsePass(canonical)
		if err != nil {
			t.Fatalf("its values in a sender's form are refused: %v", err)
		}
		if q.Address != p.Address || q.Rank != p.Rank || !q.NotAfter.Equal(p.NotAfter) || !bytes.Equal(q.signature, p.signature) || q.Authorization() != canonical {
			t.Fatalf("its values in a sender's form read otherwise: %q", canonical)
		}
	})
}

func TestLowerASCIILowersAToZAlone(t *testing.T) {
	for in, want := range map[string]string{
		"Dromas-Pass":    "dromas-pass",
		"BYTES":          "bytes",
		"byteſ":          "byteſ",
		"KEY":            "Key",
		"İD":             "İd",
		"[]^_`{|}~@AZaz": "[]^_`{|}~@azaz",
	} {
		if got := LowerASCII(in); got != want {
			t.Errorf("LowerASCII(%q) = %q, want %q", in, got, want)
		}
	}
}
