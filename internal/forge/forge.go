// Package forge is how a test plays the hostile operator in front of
// internal/fakeserver: a read of a mailbox served otherwise than the server holds
// it, a message put in a mailbox as only the operator can, a call answered as a server
// that is down. The Go client's tests and the script's share it, so each
// forgery is written once, as an operator could make it.
package forge

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/dromas-dev/dromas-client/internal/fakeserver"
	"github.com/dromas-dev/dromas-client/protocol"
)

// ReadOf reports whether r is a read of a mailbox, GET /v1/<address>, and of
// which mailbox.
func ReadOf(r *http.Request) (protocol.Address, bool) {
	rest, ok := strings.CutPrefix(r.URL.Path, "/v1/")
	if !ok || r.Method != http.MethodGet || strings.Contains(rest, "/") {
		return protocol.Address{}, false
	}
	a, err := protocol.ParseAddress(rest)
	return a, err == nil
}

// RevocationsOf reports whether r is a read of an address's revocations, GET
// /v1/<address>/revocation, and of which address.
func RevocationsOf(r *http.Request) (protocol.Address, bool) {
	rest, ok := strings.CutPrefix(r.URL.Path, "/v1/")
	addr, ok2 := strings.CutSuffix(rest, "/revocation")
	if !ok || !ok2 || r.Method != http.MethodGet || strings.Contains(addr, "/") {
		return protocol.Address{}, false
	}
	a, err := protocol.ParseAddress(addr)
	return a, err == nil
}

// Serve answers r, a read of a mailbox, with the mailbox s holds, edited first: an
// operator that serves a mailbox otherwise than it holds it. A revoked mailbox is
// served as it was before, from its last prekey, with none of what its
// identity signed about it, so edit can make it look like any mailbox.
func Serve(t testing.TB, s *fakeserver.Server, w http.ResponseWriter, r *http.Request, next http.Handler, edit func(*protocol.MailboxResponse)) {
	t.Helper()
	a, _ := ReadOf(r)
	rec := httptest.NewRecorder()
	// The operator answers the edited read in full, whatever the read's
	// condition, with no tag.
	r = r.Clone(r.Context())
	r.Header.Del("If-None-Match")
	next.ServeHTTP(rec, r)
	var br protocol.MailboxResponse
	var p protocol.Problem
	switch {
	case rec.Code == http.StatusOK && protocol.Unmarshal(rec.Body.Bytes(), &br) == nil:
	case rec.Code == http.StatusGone && protocol.Unmarshal(rec.Body.Bytes(), &p) == nil && p.Record != nil:
		br.Identity = p.Record.Identity
		br.Prekey, br.PrekeySignature = s.Prekey(a)
		br.Certificate, br.CertificateSignature = s.CurrentCertificate(a)
	default:
		t.Fatalf("an operator edits the read of a mailbox, and the server answered %d", rec.Code)
	}
	edit(&br)
	fakeserver.WriteJSON(w, http.StatusOK, br)
}

// Carry answers r as next answers it, but that a 410 mailbox_revoked carries rec in
// place of the record its server holds, or none for nil: an operator that
// says an address is revoked and shows another record, or none.
func Carry(w http.ResponseWriter, r *http.Request, next http.Handler, rec *protocol.Revocations) {
	got := httptest.NewRecorder()
	next.ServeHTTP(got, r)
	if got.Code == http.StatusGone {
		Refuse(w, protocol.CodeMailboxRevoked, func(p *protocol.Problem) { p.Record = rec })
		return
	}
	for k, v := range got.Header() {
		w.Header()[k] = v
	}
	w.WriteHeader(got.Code)
	_, _ = w.Write(got.Body.Bytes())
}

// Hides puts an operator in front of s that serves every mailbox without what
// its identity signed about it: a revoked mailbox as if it were not, and no
// revocation of a mailbox's certificates. A read of an address's revocations
// is answered 404 revocation_not_found.
func Hides(t testing.TB, s *fakeserver.Server) {
	s.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if _, ok := RevocationsOf(r); ok {
			Refuse(w, protocol.CodeRevocationNotFound)
			return
		}
		if _, ok := ReadOf(r); !ok {
			next.ServeHTTP(w, r)
			return
		}
		Serve(t, s, w, r, next, func(br *protocol.MailboxResponse) { br.RevokedCertificates, br.RevokedCertificatesSignature = nil, nil })
	})
}

// Capture records the body of the next request to s matching method and
// path suffix: JSON, or a send's ciphertext.
func Capture(s *fakeserver.Server, method, suffix string) *[]byte {
	var got []byte
	s.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.Method == method && strings.HasSuffix(r.URL.Path, suffix) && got == nil {
			got, _ = io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(got))
		}
		next.ServeHTTP(w, r)
	})
	return &got
}

// FailOnce answers the first request to s matching method and path suffix
// with a 503, as a server that is down would.
func FailOnce(s *fakeserver.Server, method, suffix string) {
	failed := false
	s.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.Method == method && strings.HasSuffix(r.URL.Path, suffix) && !failed {
			failed = true
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Refuse answers as the server refuses a call, with code under its own
// status and type; each of with sets a member it carries.
func Refuse(w http.ResponseWriter, code protocol.Code, with ...func(*protocol.Problem)) {
	p := protocol.Problem{Type: code.TypeURI(), Title: code.Title(), Status: int64(code.Status()), Code: code, Detail: "forged by the test"}
	for _, set := range with {
		set(&p)
	}
	w.Header().Set("Content-Type", protocol.ProblemContentType)
	w.WriteHeader(code.Status())
	_ = json.NewEncoder(w).Encode(p)
}

// Line is an envelope's line as a sender writes it: from the mailbox whose
// identity document it carries, to a mailbox, sent at at.
func Line(t testing.TB, doc []byte, from, to protocol.Address, body string, at time.Time) []byte {
	t.Helper()
	env, err := protocol.NewEnvelope(from, to, body, at)
	if err != nil {
		t.Fatal(err)
	}
	env.Identity = doc
	l, err := env.Line()
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// Signer is a key a test signs with as a mailbox does: its identity's, with
// no Cert, or a working key's, under Cert.
type Signer struct {
	Key  *mldsa.PrivateKey
	Cert *protocol.Certificate
}

// Rank is the rank s signs at (PROTOCOL.md §5): its certificate's serial, or
// 0 for the identity.
func (s Signer) Rank() uint64 {
	if s.Cert == nil {
		return 0
	}
	return s.Cert.Serial()
}

// Signature is s's signature over m, as the stock tools make one.
func (s Signer) Signature(t testing.TB, m []byte) []byte {
	t.Helper()
	sig, err := protocol.Sign(s.Key, m)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// Sign signs an envelope's line as s, as a sender does: the line, with the
// certificate's two members added where s is a working key (PROTOCOL.md
// §9.1), and the signature over it, the two parts a plaintext begins with.
func Sign(t testing.TB, s Signer, line []byte) [][]byte {
	t.Helper()
	line = Under(t, line, s.Cert)
	return [][]byte{line, s.Signature(t, line)}
}

// Under is line, an envelope's line, with the members that carry cert added
// before its closing brace: none where cert is nil.
func Under(t testing.TB, line []byte, cert *protocol.Certificate) []byte {
	t.Helper()
	if cert == nil {
		return line
	}
	i := bytes.LastIndexByte(line, '}')
	if i < 0 {
		t.Fatalf("no object in the line %q to add a certificate to", line)
	}
	members, err := json.Marshal(map[string]protocol.Bytes{"certificate": cert.Statement(), "certificate_signature": cert.Signature()})
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Join([][]byte{line[:i], []byte(","), members[1 : len(members)-1], line[i:]}, nil)
}

// Encrypt encrypts the parts, one after the other, to a mailbox's current
// prekey as s holds it.
func Encrypt(t testing.TB, s *fakeserver.Server, to protocol.Address, parts ...[]byte) []byte {
	t.Helper()
	st, _ := s.Prekey(to)
	p, err := protocol.ParsePrekey(st)
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.Recipient()
	if err != nil {
		t.Fatal(err)
	}
	var ct bytes.Buffer
	w, err := age.Encrypt(&ct, r)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range parts {
		if _, err := w.Write(part); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return ct.Bytes()
}

// Seal encrypts what a sender encrypts, an envelope's line and then whatever
// follows it, to a mailbox's current prekey as s holds it, and stores it in that
// mailbox, as only the operator can. It returns the id it is stored under: the
// hash of the ciphertext.
func Seal(t testing.TB, s *fakeserver.Server, to protocol.Address, plaintext ...[]byte) string {
	t.Helper()
	ct := Encrypt(t, s, to, plaintext...)
	h := sha256.Sum256(ct)
	id := hex.EncodeToString(h[:])
	s.Inject(to, id, ct)
	return id
}

// Listed is a list as an operator writes it: the members PROTOCOL.md §11.11
// gives one, and a from beside each entry, which it gives none and a reader
// ignores, as it does every member it does not know (§3.3).
type Listed struct {
	Count    int64         `json:"total_count"`
	Messages []ListedEntry `json:"messages"`
}

// ListedEntry is one entry of a Listed: its members, and a from of any
// value, written only when it is set.
type ListedEntry struct {
	protocol.MessageInfo
	From any `json:"from,omitempty"`
}

// List answers r, a mailbox's list, with each list it answers edited first, and
// any other request as next does: an operator's own list, a from beside each
// entry among what it can write.
func List(t testing.TB, w http.ResponseWriter, r *http.Request, next http.Handler, edit func(*Listed)) {
	if r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/messages") {
		next.ServeHTTP(w, r)
		return
	}
	rec := httptest.NewRecorder()
	next.ServeHTTP(rec, r)
	for k, v := range rec.Header() {
		if k != "Content-Length" {
			w.Header()[k] = v
		}
	}
	var l protocol.MessageList
	if rec.Code != http.StatusOK {
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
		return
	}
	if err := protocol.Unmarshal(rec.Body.Bytes(), &l); err != nil {
		t.Errorf("an operator edits a list, and the server's is none: %v", err)
		return
	}
	listed := Listed{Count: l.Count, Messages: make([]ListedEntry, len(l.Messages))}
	for i, m := range l.Messages {
		listed.Messages[i].MessageInfo = m
	}
	edit(&listed)
	fakeserver.WriteJSON(w, http.StatusOK, listed)
}

// Lists has s answer every list with it edited first (List).
func Lists(t testing.TB, s *fakeserver.Server, edit func(*Listed)) {
	s.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) { List(t, w, r, next, edit) })
}

// SignEnvelope signs env as s, as a sender does: the envelope names s's
// certificate, where s is a working key, and s signs its line.
func SignEnvelope(s Signer, env *protocol.Envelope) (line, signature []byte, err error) {
	env.Certificate, env.CertificateSignature = nil, nil
	if s.Cert != nil {
		env.Certificate, env.CertificateSignature = s.Cert.Statement(), s.Cert.Signature()
	}
	return protocol.SignEnvelope(env, s.Key)
}

// openSSLVersion is what "openssl version" prints first: the library's name
// and its major and minor version.
var openSSLVersion = regexp.MustCompile(`\A(\S+) ([0-9]+)\.([0-9]+)\.`)

// OpenSSL skips t unless the openssl on PATH is OpenSSL 3.5 or later, the
// first release with ML-DSA, the stock tool an identity holder signs with
// (PROTOCOL.md §12.7); LibreSSL, macOS's /usr/bin/openssl, has none.
func OpenSSL(t testing.TB) {
	t.Helper()
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl is not installed")
	}
	out, err := exec.Command("openssl", "version").Output()
	m := openSSLVersion.FindSubmatch(out)
	if err != nil || m == nil {
		t.Fatalf("openssl version: %q, %v", out, err)
	}
	major, _ := strconv.Atoi(string(m[2]))
	minor, _ := strconv.Atoi(string(m[3]))
	if string(m[1]) != "OpenSSL" || major < 3 || major == 3 && minor < 5 {
		t.Skipf("this openssl has no ML-DSA, which OpenSSL 3.5 or later has: it is %s", bytes.TrimSpace(out))
	}
}

// Served is a read of a mailbox whose identity document is doc, serving
// statement and s's signature over it, with s's certificate beside them where
// s is a working key (PROTOCOL.md §5.2).
func (s Signer) Served(doc, statement, signature []byte) protocol.MailboxResponse {
	br := protocol.MailboxResponse{Identity: doc, Prekey: statement, PrekeySignature: signature}
	if s.Cert != nil {
		br.Certificate, br.CertificateSignature = s.Cert.Statement(), s.Cert.Signature()
	}
	return br
}

// Renewal is the body of a renewal of statement and s's signature over it,
// with s's certificate beside them where s is a working key (PROTOCOL.md
// §5.2, §11.9).
func (s Signer) Renewal(statement, signature []byte) protocol.PrekeyRequest {
	req := protocol.PrekeyRequest{Prekey: statement, PrekeySignature: signature}
	if s.Cert != nil {
		req.Certificate, req.CertificateSignature = s.Cert.Statement(), s.Cert.Signature()
	}
	return req
}
