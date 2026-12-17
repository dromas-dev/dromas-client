package sh_test

import (
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode"

	"github.com/dromas-dev/dromas-client/internal/fakeserver"
	"github.com/dromas-dev/dromas-client/internal/forge"
	"github.com/dromas-dev/dromas-client/protocol"
)

// The script's mailbox made, sending and reading, against a server that forges.

// served is the serial of mailbox b's prekey as the server serves it, and the
// rank of its signer: 0 for the identity, which signs every statement of the
// script's own mailbox (PROTOCOL.md §5).
func (w *world) served(b *shMailbox) (prekey, rank uint64) {
	w.t.Helper()
	s := w.prekey(b)
	id, err := protocol.ParseIdentity([]byte(b.read("identity.doc")))
	if err != nil {
		w.t.Fatal(err)
	}
	p, c, err := protocol.VerifyPrekey(id, s.st, s.sig, s.cert, s.csig, time.Now())
	if err != nil {
		w.t.Fatalf("the statement served for %s: %v", b.addr, err)
	}
	return p.Serial, c.Rank()
}

// envelope is an envelope's line from mailbox from to address to, carrying the
// identity document doc, sent ago before now.
func envelope(t *testing.T, from, to protocol.Address, doc []byte, msgID, body string, ago time.Duration) []byte {
	t.Helper()
	e, err := protocol.NewEnvelope(from, to, body, time.Now().Add(-ago))
	if err != nil {
		t.Fatal(err)
	}
	e.MsgID, e.Identity = msgID, doc
	l, err := e.Line()
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// line is an envelope's line as mailbox b writes one to to.
func (b *shMailbox) line(to protocol.Address, msgID, body string, ago time.Duration) []byte {
	return envelope(b.w.t, b.addr, to, []byte(b.read("identity.doc")), msgID, body, ago)
}

// signer is what signs as a mailbox: its identity's key, or a working key
// with the certificate its identity made of it, the statement and the
// identity's signature over it (PROTOCOL.md §5).
type signer struct {
	key        *mldsa.PrivateKey
	cert, csig []byte
}

// keyIn is the key in a key file, the PKCS #8 of its seed alone, as the script
// and the Go client keep one, signing as the identity.
func (w *world) keyIn(file string) signer {
	w.t.Helper()
	k, err := protocol.ParseKey(mustRead(w.t, file))
	if err != nil {
		w.t.Fatalf("%s: %v", file, err)
	}
	return signer{key: k}
}

// doc is the identity document of s's key, as the identity.
func (s signer) doc(t *testing.T) []byte {
	t.Helper()
	id, err := protocol.NewIdentity(s.key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return id.Document()
}

// rank is the signer's rank: its certificate's serial, or 0 for the identity.
func (s signer) rank() uint64 {
	if s.cert == nil {
		return 0
	}
	n, _ := strconv.ParseUint(strings.Split(string(s.cert), "\n")[2], 10, 64)
	return n
}

// signWith is s's signature over line, raw, as the protocol carries one
// (PROTOCOL.md §3.2).
func (w *world) signWith(s signer, line []byte) []byte {
	w.t.Helper()
	sig, err := protocol.Sign(s.key, line)
	if err != nil {
		w.t.Fatal(err)
	}
	return sig
}

// identity is mailbox b's identity, as a signer.
func (b *shMailbox) identity() signer { return b.w.keyIn(b.file("identity")) }

// sign signs line as mailbox b does: with its identity.
func (b *shMailbox) sign(line []byte) []byte { return b.w.signWith(b.identity(), line) }

// certify makes a new working key and a certificate of it, at serial, that
// b's identity signs as a client makes one (PROTOCOL.md §7), from an hour ago
// for 45 days.
func (w *world) certify(b *shMailbox, serial uint64) signer {
	w.t.Helper()
	return w.certifyBy(b.identity(), b.addr, serial)
}

// certifyBy is certify, by the identity id of the mailbox a.
func (w *world) certifyBy(id signer, a protocol.Address, serial uint64) signer {
	w.t.Helper()
	work, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		w.t.Fatal(err)
	}
	st, err := protocol.NewCertificateStatement(a, work.PublicKey(), serial, time.Now(), protocol.MaxCertificateLifetime)
	if err != nil {
		w.t.Fatal(err)
	}
	return signer{key: work, cert: st, csig: w.signWith(id, st)}
}

// under is an envelope's line from mailbox from to address to, carrying the
// identity document doc and the certificate of s, sent now: what s signs as
// a message.
func under(t *testing.T, from, to protocol.Address, doc []byte, s signer, msgID, body string) []byte {
	t.Helper()
	e, err := protocol.NewEnvelope(from, to, body, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	e.MsgID, e.Identity, e.Certificate, e.CertificateSignature = msgID, doc, s.cert, s.csig
	l, err := e.Line()
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// inject puts the parts, encrypted to to's prekey as the server holds it, in
// mailbox to, under id or, given none, its hash: as only the operator can. It
// returns the id.
func (w *world) inject(to *shMailbox, id string, parts ...[]byte) string {
	w.t.Helper()
	ct := forge.Encrypt(w.t, w.srv, to.addr, parts...)
	return w.put(to, id, ct)
}

// put puts a ciphertext in mailbox to, as inject does.
func (w *world) put(to *shMailbox, id string, ct []byte) string {
	if id == "" {
		h := sha256.Sum256(ct)
		id = hex.EncodeToString(h[:])
	}
	w.srv.Inject(to.addr, id, ct)
	return id
}

// randomID is an id no ciphertext hashes to.
func randomID() string {
	h := sha256.Sum256([]byte(time.Now().String()))
	return hex.EncodeToString(h[:])
}

// bare reports whether a send left nothing behind: no outbox, and none of
// the files it wrote to post its message (dr_spent).
func (b *shMailbox) bare() bool {
	for _, f := range []string{"outbox", "body.txt", "send.P", "seal.P", "seal.sig", "seal.age", "seal.query", "mailbox.json", "receipt.json"} {
		if exists(b.file(f)) {
			return false
		}
	}
	return true
}

// A send leaves no copy of its body outside sent/, posted or refused at its
// post: every file of the mailbox is read, not a list of the files a send
// writes.
func TestASendLeavesNoCopyOfItsBody(t *testing.T) {
	w := newWorld(t)
	a, b := w.mailbox(), w.mailbox()
	copies := func(body string) []string {
		var held []string
		_ = filepath.WalkDir(a.dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				if d != nil && d.IsDir() && d.Name() == "sent" {
					return filepath.SkipDir
				}
				return err
			}
			if s, err := os.ReadFile(p); err == nil && strings.Contains(string(s), body) {
				held = append(held, strings.TrimPrefix(p, a.dir+string(filepath.Separator)))
			}
			return nil
		})
		return held
	}
	posted := "posted " + randomID()
	a.mustSend(b, posted)
	if held := copies(posted); held != nil {
		t.Errorf("a send that was posted left its body in %v", held)
	}
	w.srv.SetMiddle(func(rw http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.Method == http.MethodPost {
			forge.Refuse(rw, protocol.CodeUnavailable)
			return
		}
		next.ServeHTTP(rw, r)
	})
	refused := "refused " + randomID()
	if r := a.send(b.addr.String(), refused); r.rc == 0 {
		t.Fatalf("a send the server refused: %v", r)
	}
	if held := copies(refused); held != nil {
		t.Errorf("a send the server refused left its body in %v", held)
	}
}

// mailboxLine is the line init and addr print.
func (w *world) mailboxLine(b *shMailbox) string {
	return fmt.Sprintf(`{"type":"mailbox","address":"%s","link":"%s/to/%s"}`+"\n", b.addr, w.srv.URL, b.addr)
}

// init: an address that is the identity's hash and a mailbox in use at once,
// its first number this machine's clock, keys and the pass 0600, a pass and
// no token; init again changes nothing.
func TestScriptInit(t *testing.T) {
	w := newWorld(t)
	if r := w.empty().sh("dr_recv"); r.rc == 0 || !strings.Contains(r.err, "no mailbox in") {
		t.Errorf("recv where there is no mailbox: %v", r)
	}
	a := w.empty()
	out := a.must("dr_init")
	t0 := time.Now().Unix()
	a.addr = mustAddress(t, a.dir)
	if out != w.mailboxLine(a) {
		t.Errorf("dr_init printed %q", out)
	}
	if protocol.Address(sha512.Sum384([]byte(a.read("identity.doc")))) != a.addr {
		t.Error("the address is not the identity document's hash")
	}
	n := a.num()
	if p, c := w.served(a); p != n || c != 0 || !slices.Equal(w.calls(0), []string{"PUT /v1/" + a.addr.String()}) {
		t.Errorf("the mailbox is not in use at once, at its number %d, signed by its identity, by one call: served %d by a signer of rank %d, calls %q", n, p, c, w.calls(0))
	}
	if int64(n) > t0 || t0-int64(n) >= 300 {
		t.Errorf("the mailbox's first number %d is not this machine's clock, %d", n, t0)
	}
	for _, f := range []string{"identity", "pass", fmt.Sprintf("prekeys/%d.agekey", n)} {
		if fi, err := os.Stat(a.file(f)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v, not 0600", f, fi.Mode(), err)
		}
	}
	if a.has("work") {
		t.Error("the mailbox keeps a working key: its identity signs")
	}
	id, err := protocol.ParseIdentity([]byte(a.read("identity.doc")))
	if err != nil {
		t.Fatal(err)
	}
	if p, err := protocol.ParsePass(strings.TrimSpace(a.read("pass"))); err != nil {
		t.Errorf("the pass: %v", err)
	} else if signer, err := p.Verify(id, nil, strings.TrimPrefix(w.srv.URL, "http://"), time.Now()); err != nil || !signer.Identity() {
		t.Errorf("the pass is not signed by the mailbox's identity: %v", err)
	}
	if a.has("token") || !strings.HasPrefix(a.read("pass"), `dromas-pass address="`+a.addr.String()+`", rank="0", not_after="`) {
		t.Errorf("the mailbox keeps a token, or no pass it signed: %q", a.read("pass"))
	}
	if out := a.must("dr_init"); out != w.mailboxLine(a) {
		t.Errorf("dr_init again: %q", out)
	}
}

// Two sends in a row and both read, to an address or a link; a link to
// another server or what is no address refused; what the server holds; what
// the reader asks it, pins, prints and keeps.
func TestScriptSendsAndReads(t *testing.T) {
	w := newWorld(t)
	a, b := w.mailbox(), w.mailbox()
	posted := forge.Capture(w.srv, http.MethodPost, "/messages")
	a.mustSend(b, "hello B")
	if r := a.send(w.srv.URL+"/to/"+b.addr.String(), "second, \"quoted\" <tags> & ünïcode\n"); r.rc != 0 {
		t.Fatalf("the second send, to B's link: %v", r)
	}
	if out := a.must("dr_addr"); out != w.mailboxLine(a) {
		t.Errorf("dr_addr: %q", out)
	}
	for _, l := range []string{"https://elsewhere.example/to/" + b.addr.String(), w.srv.URL + ".example/to/" + b.addr.String()} {
		if r := a.send(l, "x"); r.rc == 0 || !strings.Contains(r.err, "a link to another server: this mailbox's server is "+w.srv.URL) {
			t.Errorf("a link to another server, %s: %v", l, r)
		}
	}
	for l, want := range map[string]string{
		w.srv.URL + "/to/" + b.addr.String() + "/": "not a link to an address on this mailbox's server",
		w.srv.URL + "/v1/" + b.addr.String():       "not a link to an address on this mailbox's server",
		b.addr.String()[:74]:                       "not an address: expected 79 characters, got 74",
	} {
		if r := a.send(l, "x"); r.rc == 0 || !strings.Contains(r.err, want) {
			t.Errorf("neither an address nor a link, %s: %v", l, r)
		}
	}
	// What a person gives is folded (PROTOCOL.md §4.2), a link's address
	// among it.
	for _, l := range []string{strings.ToUpper(b.addr.String()), strings.ToUpper(w.srv.URL) + "/to/" + strings.ToUpper(b.addr.String())} {
		if r := a.send(l, "folded"); r.rc != 0 {
			t.Errorf("an address in capitals, %s: %v", l, r)
		}
	}
	if w.srv.Count(b.addr) != 4 || !a.bare() {
		t.Errorf("a refused destination made a message: %d held", w.srv.Count(b.addr))
	}
	if strings.Contains(string(*posted), "SSH SIGNATURE") || strings.Contains(string(*posted), `"from"`) {
		t.Error("a post carries a signature or an envelope in the clear")
	}
	w.honest()
	n := len(w.srv.Requests())
	d := b.recv()
	if d.rc != 0 || !slices.Equal(d.bodies(), []string{"hello B", "second, \"quoted\" <tags> & ünïcode\n", "folded", "folded"}) {
		t.Fatalf("B's drain: %v", d)
	}
	var reads []string
	for _, c := range w.calls(n) {
		if rest, ok := strings.CutPrefix(c, "GET /v1/"); ok && (!strings.Contains(rest, "/") || strings.HasSuffix(rest, "/revocation")) {
			reads = append(reads, c)
		}
	}
	if !slices.Equal(reads, []string{"GET /v1/" + a.addr.String() + "/revocation"}) || b.read("peers/"+a.addr.String()+"/identity.doc") != a.read("identity.doc") {
		t.Errorf("B asked about a sender it never met other than by one read of its revocations, or pinned another identity: %q", reads)
	}
	if strings.Contains(strings.Join(d.messages, ""), `"identity"`) {
		t.Error("a delivered line carries the identity document")
	}
	inbox := b.files("inbox")
	if w.srv.Count(b.addr) != 0 || len(inbox) != 4 {
		t.Errorf("not each acked and kept: %d held, inbox %q", w.srv.Count(b.addr), inbox)
	}
	var seen []string
	for l := range strings.Lines(b.read("seen")) {
		seen = append(seen, strings.Fields(l)[0]+".json")
	}
	slices.Sort(seen)
	for _, f := range inbox {
		if l := b.read("inbox/" + f); l == "" || strings.Contains(l, "\n") {
			t.Errorf("inbox/%s is not one line, with no line feed", f)
		}
	}
	if !slices.Equal(inbox, seen) {
		t.Errorf("inbox/ is not named by the hashes in seen: %q, %q", inbox, seen)
	}
}

// A retry, sealed again to a new ciphertext with the same msg_id, is
// delivered once. (That the server stores a byte-identical post once is
// dromas-server's to test.)
func TestScriptDeliversARetryOnce(t *testing.T) {
	w := newWorld(t)
	a, b := w.mailbox(), w.mailbox()
	if err := os.WriteFile(a.file("retry.P"), a.line(b.addr, "11111111-2222-4333-8444-555555555555", "once", 0), 0o600); err != nil {
		t.Fatal(err)
	}
	post := fmt.Sprintf(`dr_seal %s "$DR/retry" && dr_owner POST "/v1/%s/messages?$(cat "$DR/seal.query")" "$DR/seal.age" > /dev/null`, b.addr, b.addr)
	a.must(post + "\n" + post)
	if w.srv.Count(b.addr) != 2 {
		t.Fatalf("two seals of one envelope are %d ciphertexts", w.srv.Count(b.addr))
	}
	if d := b.recv(); len(d.messages) != 1 || !strings.Contains(d.said, "duplicate") {
		t.Errorf("a retry is not delivered once: %v", d)
	}
}

// listing puts an operator in front of the server that rewrites each list it
// answers with edit (forge.Lists).
func (w *world) listing(edit func(*forge.Listed)) { forge.Lists(w.t, w.srv, edit) }

// A message a server forges, a replay, and what is no message: each REFUSED,
// kept in refused/ with its reason, and acked; nothing pinned by it. A from the
// server lists is never read.
func TestScriptRefusesForgedMessages(t *testing.T) {
	w := newWorld(t)
	a, b, c, d := w.mailbox(), w.mailbox(), w.mailbox(), w.mailbox()
	op := w.operator()
	pinned := func() string { return b.read("peers/" + a.addr.String() + "/identity.doc") }
	// A genuine message from A, to pin it, and kept to relabel and replay.
	posted := forge.Capture(w.srv, http.MethodPost, "/messages")
	a.mustSend(b, "genuine")
	genuine := *posted
	w.honest()
	if dr := b.recv(); len(dr.messages) != 1 {
		t.Fatalf("the genuine message: %v", dr)
	}
	refusals := 0
	refused := func(what, want string, d drain) {
		t.Helper()
		refusals++
		if len(d.messages) != 0 || !strings.Contains(d.said, want) {
			t.Errorf("%s: %v", what, d)
		}
	}
	// In A's name, with A's identity document, under the operator's certificate.
	forged := func(from *shMailbox) []byte {
		l := under(t, from.addr, b.addr, []byte(from.read("identity.doc")), op.work, "00000000-0000-4000-8000-000000000000", "PAPAYA")
		return slices.Concat(l, w.signWith(op.work, l))
	}
	w.inject(b, "", forged(a))
	r := b.sh("dr_recv")
	refusals++
	if !strings.Contains(r.out, `"code":"invalid_signature","detail":"it is not signed for this mailbox by the sender's identity, or by a working key the sender's identity certified"}`) || r.err != "" || w.srv.Count(b.addr) != 0 || pinned() != a.read("identity.doc") {
		t.Errorf("a message in A's name under the operator's certificate: %v", r)
	}
	var l struct{ Type, ID, Code, Detail string }
	if !strings.HasPrefix(r.out, `{"type":"refused","id":"`) || strings.Count(r.out, "\n") != 1 || jsonLine(r.out, &l) != nil || len(l.ID) != 64 {
		t.Errorf("a refusal is not one line of JSON on stdout, its type first: %q", r.out)
	}
	w.inject(b, "", forged(d))
	refused("first contact, a message in D's name under the operator's certificate", "invalid_signature", b.recv())
	if b.has("peers/" + d.addr.String()) {
		t.Error("the forgery pinned D")
	}
	// A from the server made up, with a line feed and a signer after it,
	// beside the operator's own message, which its identity signs: the from
	// is never read, so the message is the operator's, as its signature says,
	// and nothing is built from it.
	opDoc := []byte(mustReadString(t, filepath.Join(op.dir, "identity.doc")))
	ol := envelope(t, op.addr, b.addr, opDoc, "00000000-0000-4000-8000-000000000001", "PAPAYA", 0)
	w.inject(b, "", ol, w.signWith(op.id, ol))
	madeUp := a.addr.String() + "\n* " + op.addr.String()
	w.listing(func(l *forge.Listed) {
		for i := range l.Messages {
			l.Messages[i].From = madeUp
		}
	})
	if dr := b.recv(); len(dr.messages) != 1 || !strings.Contains(dr.messages[0], `"from":"`+op.addr.String()+`"`) || w.srv.Count(b.addr) != 0 {
		t.Errorf("the operator's message under a from it made up, with a newline: %v", dr)
	}
	w.honest()
	if out := b.must(`grep -rqsI '^\*' "$DR/peers" "$DR/signers" && echo planted || true`); out != "" {
		t.Error("a signer line was built from a from the server made up")
	}
	// A's genuine ciphertext, listed as C's: a replay of A's, whoever the list
	// names; then A's again, under its own id, and a new one.
	w.put(b, randomID(), genuine)
	w.listing(func(l *forge.Listed) {
		for i := range l.Messages {
			l.Messages[i].From = c.addr.String()
		}
	})
	refused("A's message listed as C's", "message_already_received", b.recv())
	w.honest()
	if b.has("peers/" + c.addr.String()) {
		t.Error("the message listed as C's pinned C")
	}
	w.put(b, "", genuine)
	if dr := b.recv(); len(dr.messages) != 0 || dr.said != "" || w.srv.Count(b.addr) != 0 {
		t.Errorf("a replay under an id already handled is more than acked again: %v", dr)
	}
	w.put(b, randomID(), genuine)
	refused("a replay under a new id", "message_already_received", b.recv())
	// A genuine new message under an id that is not its hash; one older than the TTL; a key twice.
	wl := a.line(b.addr, "44444444-2222-4333-8444-555555555555", "wrong id", 0)
	w.inject(b, randomID(), wl, a.sign(wl))
	refused("a genuine message under an id that is not its hash", "not the SHA-256 of its ciphertext", b.recv())
	old := a.line(b.addr, "22222222-2222-4333-8444-555555555555", "old", protocol.TTL+24*time.Hour)
	w.inject(b, "", old, a.sign(old))
	refused("sent_at older than the TTL", fmt.Sprintf("older than %d days", protocol.TTL/(24*time.Hour)), b.recv())
	dup := fmt.Appendf(nil, `{"v":1,"from":"%s","from":"%s","to":"%s","sent_at":"%s","msg_id":"55555555-2222-4333-8444-555555555555","identity":"%s","body":"twice"}`+"\n",
		c.addr, a.addr, b.addr, time.Now().UTC().Format(protocol.TimeLayout), b64(a.read("identity.doc")))
	w.inject(b, "", dup, a.sign(dup))
	refused("an envelope with a key twice", "no member named twice", b.recv())
	// Each part has one place: what follows the signature is never read, a
	// line before the envelope is the envelope, a blank line before the
	// signature is the signature's first byte, and no signature is no message
	// (PROTOCOL.md §9.2): each refused as the Go client refuses it.
	fromA := a.line(b.addr, "66666666-2222-4333-8444-555555555551", "real, from A", 0)
	fromASig := a.sign(fromA)
	hidden := c.line(b.addr, "66666666-2222-4333-8444-555555555552", "hidden, from C", 0)
	w.inject(b, "", fromA, fromASig, hidden, c.sign(hidden))
	if dr := b.recv(); !slices.Equal(dr.bodies(), []string{"real, from A"}) || strings.Contains(dr.said+strings.Join(dr.messages, ""), c.addr.String()) || b.has("peers/"+c.addr.String()) {
		t.Errorf("a second signed envelope after the first one's signature: %v", dr)
	}
	for _, parts := range [][][]byte{{[]byte("\n"), fromA, fromASig}, {fromA, []byte("\n"), fromASig}, {fromA}} {
		w.inject(b, "", parts...)
	}
	refusals += 3
	if dr := b.recv(); len(dr.messages) != 0 || dr.refused("invalid_envelope") != 1 || dr.refused("invalid_signature") != 1 || dr.refused("malformed_message") != 1 {
		t.Errorf("a line before the envelope, a blank line before the signature, or no signature: %v", dr)
	}
	// The two refusals of A's genuine ciphertext share its hash, so one file.
	q, _ := filepath.Glob(b.file("refused/*.json"))
	reasons, _ := filepath.Glob(b.file("refused/*.reason"))
	if len(q) != refusals-1 || len(reasons) != refusals-1 || len(b.files("inbox")) != 3 {
		t.Errorf("not every refusal kept in refused/ with its reason, or one delivered: %d refusals, %d kept in refused/, %d reasons, inbox %q", refusals, len(q), len(reasons), b.files("inbox"))
	}
	// Each keeps the ciphertext and the id the script hashed, and none of
	// the server's strings (dr_kept; #454 item 1).
	for _, f := range q {
		var kept map[string]any
		if err := protocol.Unmarshal(mustRead(t, f), &kept); err != nil || !slices.Equal(slices.Sorted(maps.Keys(kept)), []string{"ciphertext", "id"}) {
			t.Errorf("refused/%s keeps the members %v, want ciphertext and id alone: %v", filepath.Base(f), slices.Sorted(maps.Keys(kept)), err)
		}
	}
	for _, f := range reasons {
		code, _, _ := strings.Cut(mustReadString(t, f), ": ")
		if !slices.Contains([]string{"invalid_identity", "malformed_message", "invalid_signature", "sender_mismatch", "recipient_mismatch", "message_already_received", "id_mismatch", "message_expired", "invalid_envelope"}, code) {
			t.Errorf("%s: %q is no code", f, code)
		}
	}
	// A listed from of A's address and a line feed is never read, and a
	// listed id with a line feed added is compared in jq, never through a
	// shell variable, which drops it.
	lf := a.line(b.addr, "77777777-2222-4333-8444-555555555551", "a from with a line feed", 0)
	w.inject(b, "", lf, a.sign(lf))
	w.listing(func(l *forge.Listed) { l.Messages[0].From = a.addr.String() + "\n" })
	if dr := b.recv(); !slices.Equal(dr.bodies(), []string{"a from with a line feed"}) || w.srv.Count(b.addr) != 0 {
		t.Errorf("A's message under a from with a line feed: %v", dr)
	}
	lfid := a.line(b.addr, "77777777-2222-4333-8444-555555555552", "an id with a line feed", 0)
	w.inject(b, "", lfid, a.sign(lfid))
	w.listing(func(l *forge.Listed) { l.Messages[0].ID += "\n" })
	if dr := b.recv(); len(dr.messages) != 0 || w.srv.Count(b.addr) != 1 {
		t.Errorf("a listed id with a line feed added was fetched as the id it was cut to: %v", dr)
	}
	w.honest()
	b.recv()
	// A body with the line breaks some readers split on, raw: still one line.
	seps := "a\u0085b c d"
	a.mustSend(b, seps)
	dr := b.recv()
	if len(dr.messages) != 1 || strings.Count(dr.messages[0], "\n") != 1 || strings.ContainsAny(dr.messages[0], "\u0085  ") || !slices.Equal(dr.bodies(), []string{seps}) {
		t.Errorf("U+0085, U+2028 and U+2029 in a body: %v", dr)
	}
	// A body with every control that JSON leaves raw (Unicode's Cc above
	// U+001F) and U+FFF9 to U+FFFB: each escaped, the value the same.
	var controls strings.Builder
	for r := rune(0x20); r <= unicode.MaxRune; r++ {
		if unicode.Is(unicode.Cc, r) || (r >= 0xFFF9 && r <= 0xFFFB) {
			controls.WriteRune(r)
		}
	}
	a.mustSend(b, "a"+controls.String()+"b")
	dr = b.recv()
	if len(dr.messages) != 1 || strings.ContainsAny(dr.messages[0], controls.String()) || !slices.Equal(dr.bodies(), []string{"a" + controls.String() + "b"}) {
		t.Errorf("the controls JSON leaves raw, and U+FFF9 to U+FFFB, in a body: %v", dr)
	}
}

// jsonLine reads one line of JSON into v.
func jsonLine(s string, v any) error { return json.Unmarshal([]byte(s), v) }

func mustReadString(t *testing.T, name string) string { return string(mustRead(t, name)) }

// b64 is s in standard base64, as a byte member carries it.
func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// keyOf is a prekey statement's key, its fifth line.
func keyOf(st string) string { return strings.Split(st, "\n")[4] }

// withLine is a text with its line n, from 1, replaced.
func withLine(s []byte, n int, l string) []byte {
	ls := strings.Split(string(s), "\n")
	ls[n-1] = l
	return []byte(strings.Join(ls, "\n"))
}

// stmt is a prekey statement, its signature, and the certificate beside it,
// if its signer is a working key.
type stmt struct{ st, sig, cert, csig []byte }

// prekey is mailbox b's statement as the server holds it, with its current
// certificate.
func (w *world) prekey(b *shMailbox) stmt {
	st, sig := w.srv.Prekey(b.addr)
	cert, csig := w.srv.CurrentCertificate(b.addr)
	return stmt{st, sig, cert, csig}
}

// statement is a prekey statement for mailbox b, at serial, for key, until
// notAfter, signed by s, naming s's rank, with s's certificate beside it.
func (w *world) statement(b *shMailbox, serial uint64, key, notAfter string, s signer) stmt {
	w.t.Helper()
	st := fmt.Appendf(nil, "dromas-prekey-v1\n%s\n%d\n%d\n%s\n%s\n", b.addr, s.rank(), serial, key, notAfter)
	return stmt{st, w.signWith(s, st), s.cert, s.csig}
}

// serving serves mailbox b's read with the statement given in place of its
// own, and the certificate beside it.
func (w *world) serving(b *shMailbox, s stmt) {
	w.reading(b.addr, func(br *protocol.MailboxResponse) {
		br.Prekey, br.PrekeySignature, br.Certificate, br.CertificateSignature = s.st, s.sig, s.cert, s.csig
	})
}

// The sender's checks: what a mailbox is served is checked before anything is
// encrypted, and what fails one sends nothing and keeps nothing.
func TestScriptChecksTheMailboxItIsServed(t *testing.T) {
	w := newWorld(t)
	a, b, c, d := w.mailbox(), w.mailbox(), w.mailbox(), w.mailbox()
	op := w.operator()
	a.mustSend(b, "pins B")
	b1 := b.num()
	refused := func(what string, s *shMailbox, to string, want string) {
		t.Helper()
		n := len(w.srv.Requests())
		r := s.send(to, "secret")
		for _, c := range w.calls(n) {
			if strings.HasPrefix(c, "POST ") {
				t.Errorf("%s: posted", what)
			}
		}
		if r.rc == 0 || !strings.Contains(r.err, want) || !s.bare() || s.has("seal.age") || s.has("seal.query") {
			t.Errorf("%s: %v", what, r)
		}
	}
	st, _ := w.srv.Prekey(b.addr)
	w.reading(b.addr, func(br *protocol.MailboxResponse) { br.Prekey = withLine(br.Prekey, 5, op.recipient()) })
	refused("the operator swaps B's prekey", a, b.addr.String(), "not signed by its identity, or by a working key its identity certified")
	w.honest()
	if r := a.send(b.addr.String(), "bad \xff byte"); r.rc == 0 || !strings.Contains(r.err, "not UTF-8") || !a.bare() || w.posts(b.addr) != 1 {
		t.Errorf("a body that is not UTF-8: %v", r)
	}
	// First contact, the recipient's identity forged by the server: the
	// operator's, with a statement its own working key signed for C's address.
	opSt := w.statement(c, 99, op.recipient(), notAfter(), op.work)
	opDoc := mustRead(t, filepath.Join(op.dir, "identity.doc"))
	w.reading(c.addr, func(br *protocol.MailboxResponse) {
		br.Identity, br.Prekey, br.PrekeySignature, br.Certificate, br.CertificateSignature = opDoc, opSt.st, opSt.sig, opSt.cert, opSt.csig
	})
	refused("first contact, a server-forged identity for the recipient", d, c.addr.String(), "does not hash")
	if d.has("peers/" + c.addr.String()) {
		t.Error("the forged identity was pinned")
	}
	// A key holder's padded identity document hashes to its own address: an
	// operator that serves it as a mailbox is refused it, so one key never gets a
	// second address. Its own identity signs the statement.
	eDoc := append(op.id.doc(t), " \n"...)
	e := &shMailbox{w: w, addr: protocol.AddressOf(eDoc)}
	eSt := w.statement(e, 1, op.recipient(), notAfter(), op.id)
	w.srv.SetMiddle(func(rw http.ResponseWriter, r *http.Request, next http.Handler) {
		if x, ok := forge.ReadOf(r); ok && x == e.addr {
			fakeserver.WriteJSON(rw, http.StatusOK, protocol.MailboxResponse{Identity: eDoc, Prekey: eSt.st, PrekeySignature: eSt.sig})
			return
		}
		next.ServeHTTP(rw, r)
	})
	refused("a padded identity document that hashes to its own address", a, e.addr.String(), "is not an identity document")
	if a.has("peers/" + e.addr.String()) {
		t.Error("the padded identity was pinned")
	}
	// What B's identity could sign, with the server's help.
	bi := b.identity()
	key := keyOf(string(st))
	// A statement that verifies raises the floor, refused as expired or not
	// (PROTOCOL.md §6); one with no valid not_after does not verify.
	for _, c := range []struct {
		what, notAfter, want string
		signer               signer
		serial, floor        uint64
	}{
		{"a not_after of never", "never", "no valid not_after", bi, b1 + 9, b1},
		{"an expired prekey, validly signed, at a higher serial", "2020-01-01T00:00:00Z", "expired", bi, b1 + 9, b1 + 9},
	} {
		w.serving(b, w.statement(b, c.serial, key, c.notAfter, c.signer))
		refused(c.what, a, b.addr.String(), c.want)
		if s := strings.TrimSpace(a.read("peers/" + b.addr.String() + "/serial")); s != fmt.Sprint(c.floor) {
			t.Errorf("%s: the serial recorded is %s, want %d", c.what, s, c.floor)
		}
	}
	// An age recipient of a type nobody defines, a published test key, and an
	// X25519 recipient, which is no prekey's type.
	for _, v := range []string{"unsupported-type", "unsupported-type-x25519"} {
		other := keyOf(mustReadString(t, filepath.Join(vectors, "prekey", v+".txt")))
		w.serving(b, w.statement(b, b1+9, other, notAfter(), bi))
		want := fmt.Sprintf(`{"type":"error","code":"unsupported_prekey_type","detail":"REFUSED: %s's prekey is an age recipient of a type this script cannot encrypt to, so nothing is sent"}`+"\n", b.addr)
		refused(v, a, b.addr.String(), want)
		if a.read("peers/"+b.addr.String()+"/serial") != fmt.Sprintln(b1+9) {
			t.Errorf("%s: a prekey of a type the script lacks was recorded", v)
		}
	}
}

// notAfter is a prekey's not_after protocol.PrekeyLifetime out, the longest a client makes one.
func notAfter() string {
	return time.Now().Add(protocol.PrekeyLifetime).UTC().Format(protocol.TimeLayout)
}

// A send the server refuses or fails says so and keeps nothing to post
// again; a server's word that a mailbox is revoked, with nothing shown, revokes
// nothing; the same send run again goes.
func TestScriptKeepsNothingOfAFailedSend(t *testing.T) {
	w := newWorld(t)
	a, b := w.mailbox(), w.mailbox()
	for _, c := range []struct {
		code protocol.Code
		want string
	}{
		{protocol.CodeContentTooLarge, "nothing is sent"},
		{protocol.CodeMailboxRevoked, "showed no revocation that verifies"},
		{protocol.CodeUnavailable, "nothing is sent"},
	} {
		w.srv.SetMiddle(func(rw http.ResponseWriter, r *http.Request, next http.Handler) {
			if r.Method == http.MethodPost {
				forge.Refuse(rw, c.code)
				return
			}
			next.ServeHTTP(rw, r)
		})
		if r := a.send(b.addr.String(), "secret"); r.rc == 0 || !strings.Contains(r.err, c.want) || !a.bare() || w.srv.Count(b.addr) != 0 || a.has("peers/"+b.addr.String()+"/revoke.sig") {
			t.Errorf("a post answered %s: %v", c.code, r)
		}
	}
	w.honest()
	a.mustSend(b, "secret")
	if w.srv.Count(b.addr) != 1 {
		t.Error("the same send run again did not go")
	}
}

// A message from A listed as C's, an address its server holds a mailbox at, is
// delivered as A's: C is neither read nor pinned, and the replay set names
// A.
func TestScriptReadsNoFromTheServerLists(t *testing.T) {
	w := newWorld(t)
	a, b, c := w.mailbox(), w.mailbox(), w.mailbox()
	a.mustSend(b, "from A")
	var named atomic.Int32
	w.srv.SetMiddle(func(rw http.ResponseWriter, r *http.Request, next http.Handler) {
		if strings.HasPrefix(r.URL.Path, "/v1/"+c.addr.String()) {
			named.Add(1)
		}
		forge.List(t, rw, r, next, func(l *forge.Listed) {
			for i := range l.Messages {
				l.Messages[i].From = c.addr.String()
			}
		})
	})
	if d := b.recv(); !slices.Equal(d.bodies(), []string{"from A"}) || w.srv.Count(b.addr) != 0 {
		t.Errorf("A's message listed as C's: %v", d)
	}
	if named.Load() != 0 || b.has("peers/"+c.addr.String()) || strings.Contains(b.read("seen"), c.addr.String()) {
		t.Errorf("calls that named C: %d; C pinned: %v; the replay set: %q", named.Load(), b.has("peers/"+c.addr.String()), b.read("seen"))
	}
}

// A revoked sender's message listed as another mailbox's is refused as revoked:
// the revocation read is of the sender its signature proves.
func TestScriptAsksAboutTheSenderItsSignatureProves(t *testing.T) {
	w := newWorld(t)
	a, b, c := w.mailbox(), w.mailbox(), w.mailbox()
	a.mustSend(b, "from A, revoked since")
	a.revoke()
	w.listing(func(l *forge.Listed) {
		for i := range l.Messages {
			l.Messages[i].From = c.addr.String()
		}
	})
	if d := b.recv(); len(d.messages) != 0 || d.refused("sender_revoked") != 1 {
		t.Errorf("a revoked sender's message listed as C's: %v", d)
	}
}

// The script reads a link to its server as the Go client does
// (Mailbox.Destination): the scheme and server name in any case, a default
// port written or not, the address percent-decoded and folded, and the query
// and fragment unread (PROTOCOL.md §4.2, §4.3). A link to another server, one
// with user information, https on port 80 and a path of another form are
// refused.
func TestTheScriptReadsALinkAsTheGoClientDoes(t *testing.T) {
	t.Parallel()
	need(t, scriptTools...)
	a := protocol.AddressOf([]byte("a")).String()
	for link, ok := range map[string]bool{
		"https://dromas.dev/to/" + a:                       true,
		"HTTPS://Dromas.DEV/to/" + a:                       true,
		"https://dromas.dev:443/to/" + a:                   true,
		"https://dromas.dev/to/" + a + "?utm=x#y":          true,
		"https://dromas.dev/to/d%5F" + a[2:]:               true,
		"https://dromas.dev/to/" + strings.ToUpper(a):      true,
		strings.ToUpper(a):                                 true,
		"https://dromas.dev:80/to/" + a:                    false,
		"https://dromas.dev:8443/to/" + a:                  false,
		"https://someone@dromas.dev/to/" + a:               false,
		"http://dromas.dev/to/" + a:                        false,
		"https://dromas.dev/to/" + a + "/":                 false,
		"https://dromas.dev/v1/" + a:                       false,
		"https://dromas.dev/to/d%00" + a[2:]:               false,
		"https://dromas.dev/to/" + a[:40] + "%00" + a[40:]: false,
		"https://dromas.dev/to/" + a[:78] + "%5F":          false,
		a[:78]: false,
	} {
		out, err := bash(t, append(scratch(t), "DR_SERVER_URL=https://dromas.dev"), "dr_dest '"+link+"'")
		if got := err == nil && strings.TrimSpace(out) == a; got != ok {
			t.Errorf("%s: %q, %v; want taken %v", link, out, err, ok)
		}
	}
}
