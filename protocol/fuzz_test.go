package protocol

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json/jsontext"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"filippo.io/age"
)

// What a reader runs on bytes nobody has vouched for yet, before a signature
// verifies, is fuzzed here, each target seeded from the vectors (#49). Each
// holds the code to what it promises: no panic, a refusal is an error with no
// result beside it, and whatever else its doc comment says. Run one at a time:
//
//	go test -run '^$' -fuzz '^FuzzExamine$' -fuzztime 2m -parallel 1 ./protocol

// seeds adds every vector file that pattern matches, as one argument.
func seeds(f *testing.F, patterns ...string) {
	f.Helper()
	n := 0
	for _, p := range patterns {
		m, err := filepath.Glob(filepath.Join(vectors, p))
		if err != nil {
			f.Fatal(err)
		}
		for _, name := range m {
			b, err := os.ReadFile(name) //nolint:gosec // a vector of this repo
			if err != nil {
				f.Fatal(err)
			}
			f.Add(b)
			n++
		}
	}
	if n == 0 {
		f.Fatalf("no vectors match %v", patterns)
	}
}

// fuzzNow is the vectors' clock.
func fuzzNow(f *testing.F) time.Time {
	f.Helper()
	now, err := ParseTime(strings.TrimSpace(string(read(f, "now"))))
	if err != nil {
		f.Fatal(err)
	}
	return now
}

// fuzzIdentity is a vector mailbox's identity.
func fuzzIdentity(f *testing.F, mailbox string) *Identity {
	f.Helper()
	id, err := ParseIdentity(read(f, mailbox+"/identity.doc"))
	if err != nil {
		f.Fatal(err)
	}
	return id
}

// envelopeSender and objectFields read an envelope's line before anything
// is verified. objectFields takes only one JSON object with no name twice,
// as the protocol reads one, and leaves each member as its raw JSON;
// envelopeSender takes only a line objectFields takes, in UTF-8, and gives
// from as the string it holds, and the identity document, the certificate
// and its signature as the bytes whose one base64 encoding the line holds,
// the last two together or neither. A refusal is invalid_envelope,
// invalid_identity or invalid_signature, with nothing beside it.
func FuzzEnvelopeSender(f *testing.F) {
	seeds(f, "envelope/*.json", "json/*.json", "message/*.line")
	f.Fuzz(func(t *testing.T, line []byte) {
		fields, ferr := objectFields(line)
		switch {
		case ferr != nil && fields != nil:
			t.Fatalf("objectFields refused, with %d fields beside it", len(fields))
		case ferr != nil && !isRefusal(ferr, RefusedInvalidEnvelope):
			t.Fatalf("objectFields refused as %v", ferr)
		case ferr == nil:
			if why := independentlyRead(line); why != "" {
				t.Fatalf("objectFields took a text the protocol does not read: %s", why)
			}
			for name, raw := range fields {
				if !jsontext.Value(raw).IsValid() {
					t.Fatalf("member %q is not a JSON value: %q", name, raw)
				}
			}
		}

		s, err := envelopeSender(line)
		if err != nil {
			if s != nil {
				t.Fatalf("refused, with %+v beside it", s)
			}
			if !isRefusal(err, RefusedInvalidEnvelope) && !isRefusal(err, RefusedInvalidIdentity) {
				t.Fatalf("refused as %v", err)
			}
			return
		}
		doc, from := s.doc, s.from
		if ferr != nil || !utf8.Valid(line) {
			t.Fatalf("took a line objectFields refuses (%v), or one that is not UTF-8", ferr)
		}
		var want string
		if raw, ok := fields["from"]; ok && string(raw) != "null" && unmarshalString(raw, &want) != nil {
			t.Fatalf("took a from that is no string: %s", raw)
		}
		if from != want {
			t.Fatalf("from is %q, the line holds %q", from, want)
		}
		raw, ok := fields["identity"]
		if !ok {
			if doc != nil {
				t.Fatal("a document from a line with no identity member")
			}
			return
		}
		var b64 string
		if string(raw) != "null" && (unmarshalString(raw, &b64) != nil || len(doc) == 0 || base64.StdEncoding.EncodeToString(doc) != b64) {
			t.Fatalf("the document %q is not the bytes whose one encoding the line holds, %s", doc, raw)
		}
		// A certificate and its signature come together, each the bytes
		// whose one encoding the line holds, or neither does; any other
		// pair is marked, and neither is read.
		if (len(s.cert) == 0) != (len(s.certSig) == 0) {
			t.Fatal("a certificate without its signature, or the other way")
		}
		if s.notPair {
			if len(s.cert) != 0 {
				t.Fatal("a certificate read from a pair that is not one")
			}
			return
		}
		for name, b := range map[string][]byte{"certificate": s.cert, "certificate_signature": s.certSig} {
			raw, ok := fields[name]
			if !ok || string(raw) == "null" {
				if len(b) != 0 {
					t.Fatalf("%s from a line with none", name)
				}
				continue
			}
			var b64 string
			if unmarshalString(raw, &b64) != nil || base64.StdEncoding.EncodeToString(b) != b64 {
				t.Fatalf("the %s is not the bytes whose one encoding the line holds", name)
			}
		}
	})
}

// CheckCertificate takes only a statement of the form PROTOCOL.md §7 gives,
// six lines each ending in LF, that the identity's own key signed, naming the
// identity's address, a serial from 1 to MaxSerial, two times no further
// apart than MaxCertificateLifetime with now between them, and a working key
// of ML-DSA-87 that is not the identity key; the certificate it gives is
// those values, and the statement written again from them is the statement.
// A refusal is ErrCertificate, ErrCertificateTime or ErrIdentityType, with no
// certificate beside it. Each statement is tried against each vector
// identity, at the vectors' clock and at an offset, with the signature given
// and with the identity's own deterministic signature over it, which only an
// identity's vector key can make.
func FuzzCheckCertificate(f *testing.F) {
	now := fuzzNow(f)
	ids := map[string]*Identity{"a": fuzzIdentity(f, "a"), "b": fuzzIdentity(f, "b")}
	keys := map[string]*mldsa.PrivateKey{"a": vectorKey(f, "a"), "b": vectorKey(f, "b")}
	for _, p := range []string{"*/work.cert", "cert/*.cert", "prekey/*.cert"} {
		m, err := filepath.Glob(filepath.Join(vectors, p))
		if err != nil {
			f.Fatal(err)
		}
		for _, name := range m {
			st, _ := os.ReadFile(name)           //nolint:gosec // a vector of this repo
			sig, _ := os.ReadFile(name + ".sig") //nolint:gosec // a vector of this repo
			f.Add(st, sig, int64(0))
		}
	}
	f.Fuzz(func(t *testing.T, statement, sig []byte, offset int64) {
		at := now.Add(time.Duration(offset%(100*24*3600)) * time.Second)
		for m, id := range ids {
			for _, s := range [][]byte{sig, vectorSignQuiet(keys[m], statement)} {
				c, err := CheckCertificate(id, statement, s, at)
				if err != nil {
					if c != nil {
						t.Fatal("refused, with a certificate beside it")
					}
					if !errors.Is(err, ErrCertificate) && !errors.Is(err, ErrCertificateTime) && !errors.Is(err, ErrIdentityType) {
						t.Fatalf("refused as %v", err)
					}
					continue
				}
				again, err := CertificateStatement(id.Address(), c.Serial(), c.NotBefore(), c.NotAfter(), c.WorkingKey())
				switch {
				case err != nil || !bytes.Equal(again, statement):
					t.Fatalf("the statement %q is not its values written again: %v", statement, err)
				case Verify(id.PublicKey(), statement, s) != nil:
					t.Fatal("took a statement its identity did not sign")
				case c.WorkingKey().Equal(id.PublicKey()):
					t.Fatal("took a certificate of the identity key itself")
				case c.Serial() == 0 || c.Serial() > MaxSerial:
					t.Fatalf("took the serial %d", c.Serial())
				case c.Lifetime() > MaxCertificateLifetime || at.Before(c.NotBefore()) || !at.Before(c.NotAfter()):
					t.Fatalf("took a certificate from %v to %v at %v", c.NotBefore(), c.NotAfter(), at)
				}
			}
		}
	})
}

// vectorSignQuiet is key's deterministic signature over m, or nil where it
// signs nothing: OpenSSL signs no empty input, and nor does this.
func vectorSignQuiet(key *mldsa.PrivateKey, m []byte) []byte {
	if len(m) == 0 {
		return nil
	}
	sig, err := key.SignDeterministic(m, &mldsa.Options{})
	if err != nil {
		return nil
	}
	return sig
}

// Examine, and OpenSigned with it, refuses with one of the closed set of
// codes and no message beside it, and always gives Findings. It gives a
// message only with a signature that verifies over the line as it arrived,
// the SignatureSize bytes after it, by the identity the envelope carries or
// under the certificate it carries, from that identity's address to this
// mailbox. Findings say who signed only when that signature verifies: the
// identity's own at any time, a certificate's at its own start.
func FuzzExamine(f *testing.F) {
	now := fuzzNow(f)
	me := fuzzIdentity(f, "b").Address()
	seeds(f, "plain/*.txt", "message/a-to-b.plain")
	codes := []string{RefusedMalformedMessage, RefusedInvalidEnvelope, RefusedInvalidIdentity, RefusedKeyType, RefusedInvalidSignature, RefusedSenderMismatch, RefusedRecipientMismatch, RefusedMessageExpired, RefusedMessageNotYetValid}
	f.Fuzz(func(t *testing.T, plaintext []byte) {
		m, found, err := Examine(plaintext, me, now)
		opened, oerr := OpenSigned(plaintext, me, now)
		if (err == nil) != (oerr == nil) || (m == nil) != (opened == nil) {
			t.Fatalf("Examine says %v, OpenSigned %v", err, oerr)
		}
		if found == nil {
			t.Fatal("no Findings")
		}
		if found.Signed && found.Identity == nil {
			t.Fatal("Findings say signed, by no identity")
		}
		i := bytes.IndexByte(plaintext, '\n')
		var line, sig []byte
		if i >= 0 && len(plaintext)-i-1 >= SignatureSize {
			line, sig = plaintext[:i+1], plaintext[i+1:i+1+SignatureSize]
		}
		if found.Signed {
			s := fuzzSender(line)
			if s == nil {
				t.Fatal("Findings say signed, and the line carries no sender")
			}
			id, perr := ParseIdentity(s.doc)
			if perr != nil || id.Address() != *found.Identity {
				t.Fatalf("Findings say signed by %s, which the envelope carries no document of", found.Identity)
			}
			at := now
			if found.Rank != 0 {
				var berr error
				if at, berr = CertificateBegan(s.cert); berr != nil {
					t.Fatalf("Findings say signed by rank %d, and the envelope carries no certificate: %v", found.Rank, berr)
				}
			}
			v, verr := VerifySigned(id, line, sig, s.cert, s.certSig, at)
			if verr != nil || v.Rank() != found.Rank || v.Identity() != found.Began.IsZero() || v.Identity() != found.Ends.IsZero() {
				t.Fatalf("Findings say signed by rank %d, and the signature does not verify as that signer at its start: %v", found.Rank, verr)
			}
		}
		if err != nil {
			var refused *EnvelopeError
			if m != nil || !errors.As(err, &refused) || !slices.Contains(codes, refused.Code) {
				t.Fatalf("refused as %v, with %v beside it", err, m)
			}
			return
		}
		s := fuzzSender(line)
		switch {
		case line == nil || !bytes.Equal(m.Line, line) || !bytes.Equal(m.Signature, sig):
			t.Fatal("the message's line or signature is not what arrived")
		case m.Sender.Address() != m.Envelope.From || m.Envelope.To != me || s == nil || !bytes.Equal(m.Sender.Document(), s.doc):
			t.Fatalf("a message from %s to %s, signed by %s", m.Envelope.From, m.Envelope.To, m.Sender.Address())
		case !found.Signed || *found.Identity != m.Sender.Address():
			t.Fatal("a message whose Findings do not say who signed it")
		}
		v, err := VerifySigned(m.Sender, line, sig, s.cert, s.certSig, now)
		if err != nil || v.Rank() != m.Signer.Rank() || v.Identity() != m.Signer.Identity() || found.Rank != m.Signer.Rank() {
			t.Fatalf("a message whose signature does not verify as its signer: %v", err)
		}
	})
}

// fuzzSender is what an envelope's line says of who signed it, read as
// envelopeSender reads it, or nil.
func fuzzSender(line []byte) *sender {
	s, err := envelopeSender(line)
	if err != nil {
		return nil
	}
	return s
}

// VerifyRevocation and VerifyRevokedCertificates, given an address, a
// document, a statement and a signature: each gives a result only for a
// document that is an identity of that address, its SHA-384, whose own key
// signed its fixed statement or a revocation of certificates in its exact
// form naming that address; and a refusal is ErrRevocation,
// ErrRevokedCertificates or ErrIdentityType, with nothing beside it. An
// address of any length but 48 bytes is the document's SHA-384. The seeds
// hold, beside the vectors, A's revocation and revocation of certificates of
// B's address, signed by A's identity: all is right in them but the
// document's hash. ParseRevokedCertificates takes a statement only in its
// exact form, which it writes back as it was.
func FuzzRevocationVerifiers(f *testing.F) {
	docs := [][]byte{read(f, "a/identity.doc"), read(f, "b/identity.doc")}
	for _, doc := range docs {
		own := Address(sha512.Sum384(doc))
		for _, p := range []string{"revoke/*.sig", "*/revoke.sig"} {
			m, _ := filepath.Glob(filepath.Join(vectors, p))
			for _, name := range m {
				sig, _ := os.ReadFile(name) //nolint:gosec // a vector of this repo
				f.Add(own[:], doc, RevocationStatement(own), sig)
			}
		}
		m, _ := filepath.Glob(filepath.Join(vectors, "revoked", "*.txt"))
		for _, name := range m {
			st, _ := os.ReadFile(name) //nolint:gosec // a vector of this repo
			sig, _ := os.ReadFile(strings.TrimSuffix(name, ".txt") + ".sig")
			f.Add(own[:], doc, st, sig)
		}
	}
	signerA := vectorKey(f, "a")
	b := Address(sha512.Sum384(read(f, "b/identity.doc")))
	certsOfB, err := NewRevokedCertificates(b, 4)
	if err != nil {
		f.Fatal(err)
	}
	for _, statement := range [][]byte{RevocationStatement(b), certsOfB.Statement()} {
		f.Add(b[:], read(f, "a/identity.doc"), statement, vectorSignQuiet(signerA, statement))
	}
	f.Fuzz(func(t *testing.T, addr, doc, statement, sig []byte) {
		a := Address(sha512.Sum384(doc))
		if len(addr) == len(a) {
			a = Address(addr)
		}
		hashed := Address(sha512.Sum384(doc)) == a
		id, err := VerifyRevocation(a, doc, sig)
		switch {
		case err == nil && !hashed:
			t.Fatal("a revocation taken with a document that does not hash to its address")
		case err != nil && id != nil:
			t.Fatal("a revocation refused, with an identity beside it")
		case err != nil && !errors.Is(err, ErrRevocation) && !errors.Is(err, ErrIdentityType):
			t.Fatalf("a revocation refused as %v", err)
		case err == nil && (id.Address() != a || Verify(id.PublicKey(), RevocationStatement(a), sig) != nil):
			t.Fatal("a revocation taken that its identity did not sign")
		}

		r, err := VerifyRevokedCertificates(a, doc, statement, sig)
		switch {
		case err == nil && !hashed:
			t.Fatal("a revocation of certificates taken with a document that does not hash to its address")
		case err != nil && r != nil:
			t.Fatal("a revocation of certificates refused, with one beside it")
		case err != nil && !errors.Is(err, ErrRevokedCertificates) && !errors.Is(err, ErrIdentityType):
			t.Fatalf("a revocation of certificates refused as %v", err)
		case err == nil && (r.Address != a || !bytes.Equal(r.Statement(), statement)):
			t.Fatalf("a revocation of certificates taken through %d of %s, from %q", r.Through, r.Address, statement)
		case err == nil:
			id, perr := ParseIdentity(doc)
			if perr != nil || Verify(id.PublicKey(), statement, sig) != nil {
				t.Fatal("a revocation of certificates taken that its identity did not sign")
			}
		}

		p, err := ParseRevokedCertificates(statement)
		switch {
		case err != nil && p != nil:
			t.Fatal("a statement refused, with a revocation beside it")
		case err != nil && !errors.Is(err, ErrRevokedCertificates):
			t.Fatalf("a statement refused as %v", err)
		case err == nil && (!bytes.Equal(p.Statement(), statement) || p.Through == 0 || p.Through > MaxSerial):
			t.Fatalf("the statement %q reads as through %d", statement, p.Through)
		}
	})
}

// Unmarshal takes only a JSON text that keeps PROTOCOL.md §3.3's rules, read
// here apart from its own reading: one object and nothing after it, UTF-8
// with no surrogate or noncharacter in a name or a string, no name twice in
// any object, nested at most MaxDepth deep, and no number past binary64. Each
// kind of answer a client reads is tried, and a request as a server reads it.
func FuzzUnmarshal(f *testing.F) {
	seeds(f, "json/*.json", "answer/*.json", "envelope/*.json")
	f.Fuzz(func(t *testing.T, data []byte) {
		kinds := make([]func() any, 0, len(answerTypes)+1)
		for _, k := range answerTypes {
			kinds = append(kinds, k)
		}
		kinds = append(kinds, func() any { return new(ACLDocument) })
		why := independentlyRead(data)
		for _, kind := range kinds {
			for _, request := range []bool{false, true} {
				v := kind()
				parse := Unmarshal
				if request {
					parse = UnmarshalRequest
				}
				if err := parse(data, v); err == nil && why != "" {
					t.Fatalf("%T took a text the protocol does not read: %s", v, why)
				}
			}
		}
	})
}

// ReadStanzas reads a header only as age reads it: it errs, with nothing
// beside it, exactly where age.ExtractHeader does, and otherwise each stanza
// age lists is sorted once: as many native stanzas as age lists of a type a
// prekey has, each of one of those types, and Other only where a stanza age
// lists is neither native nor of grease's type.
func FuzzReadStanzas(f *testing.F) {
	seeds(f, "message/*.age")
	f.Fuzz(func(t *testing.T, ct []byte) {
		st, err := ReadStanzas(ct)
		hdr, herr := age.ExtractHeader(bytes.NewReader(ct))
		if err != nil {
			if st.Native != nil || st.Other {
				t.Fatalf("an error with a result beside it: %+v, %v", st, err)
			}
			if herr == nil {
				var noMatch *age.NoIdentityMatchError
				if _, derr := age.DecryptHeader(hdr, nobody{}); errors.As(derr, &noMatch) {
					t.Fatalf("refused a header age reads: %v", err)
				}
			}
			return
		}
		if herr != nil {
			t.Fatalf("read a header age does not: %v", herr)
		}
		var noMatch *age.NoIdentityMatchError
		if _, derr := age.DecryptHeader(hdr, nobody{}); !errors.As(derr, &noMatch) {
			t.Fatalf("read a header age's decryption does not: %v", derr)
		}
		native, other := 0, false
		for _, typ := range noMatch.StanzaTypes {
			switch {
			case typ == string(PostQuantum):
				native++
			case !grease.MatchString(typ):
				other = true
			}
		}
		if len(st.Native) != native || other && !st.Other {
			t.Fatalf("age lists %q; read as %+v", noMatch.StanzaTypes, st)
		}
		for _, k := range st.Native {
			if k != PostQuantum {
				t.Fatalf("a native stanza of type %q", k)
			}
		}
	})
}

// nobody is an age identity that matches no stanza.
type nobody struct{}

func (nobody) Unwrap([]*age.Stanza) ([]byte, error) { return nil, age.ErrIncorrectIdentity }

// isRefusal reports whether err is an EnvelopeError with that code.
func isRefusal(err error, code string) bool {
	var e *EnvelopeError
	return errors.As(err, &e) && e.Code == code
}

// independentlyRead holds a text to PROTOCOL.md §3.3's rules apart from this
// package's own check, by jsontext's tokens, and says which it breaks, or ""
// for none.
func independentlyRead(data []byte) string {
	if !utf8.Valid(data) {
		return "not UTF-8"
	}
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		return "a byte-order mark"
	}
	dec := jsontext.NewDecoder(bytes.NewReader(data))
	depth, first, done := 0, true, false
	for {
		tok, err := dec.ReadToken()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "not one JSON value as jsontext reads one: " + err.Error()
		}
		switch {
		case done:
			return "a second value after the object"
		case first && tok.Kind() != '{':
			return "not an object"
		}
		first = false
		switch tok.Kind() {
		case '{', '[':
			if depth++; depth > MaxDepth {
				return "nested past MaxDepth"
			}
		case '}', ']':
			depth--
			done = depth == 0
		case '"':
			for _, r := range tok.String() {
				if r >= 0xD800 && r <= 0xDFFF || r >= 0xFDD0 && r <= 0xFDEF || r&0xFFFE == 0xFFFE {
					return "a surrogate or a noncharacter"
				}
			}
		case '0':
			if _, err := strconv.ParseFloat(tok.String(), 64); err != nil {
				return "a number past binary64"
			}
		}
	}
	if first {
		return "empty"
	}
	return ""
}
