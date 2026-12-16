package protocol

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
)

// What is encrypted to a recipient's prekey is three parts, one after the
// other (PROTOCOL.md §9.2):
//
//	the envelope, one line of JSON ending in a line feed
//	the signature over that line, raw: SignatureSize bytes
//	padding, to the end
//
// Nothing is encoded a second time, nothing is searched for, and what the
// layout adds is the same number of bytes whatever the message's size.
//
// Three rules for a reader. The signature is checked over the first line
// exactly as decrypted, and the envelope's members are read from those same
// bytes, never from anything rebuilt. Each part has one place: line 1 ends at
// the first line feed, the signature is the bytes after it, as many as the
// signer's key type's signatures, which the reader learns from line 1, and
// what follows is never read. And there is one signature, checked against one
// signer, the one the envelope names: its identity, or the certificate it
// carries.

// padFiller is one byte of padding.
const padFiller = '.'

// SignEnvelope returns the envelope's line and the signature over it by key:
// the identity's, where the envelope carries no certificate, or the working
// key of the certificate it carries.
func SignEnvelope(e *Envelope, key *mldsa.PrivateKey) (line, signature []byte, err error) {
	if line, err = e.Line(); err != nil {
		return nil, nil, err
	}
	if signature, err = Sign(key, line); err != nil {
		return nil, nil, err
	}
	return line, signature, nil
}

// Plaintext returns what to encrypt to one key of type t: the envelope's
// line, its signature, and the padding that makes the age file a whole number
// of blocks (pad.go); and that file's size. The caller encrypts what it
// returns and checks the file is that size.
func Plaintext(line, signature []byte, t KeyType) (plaintext []byte, sealed int) {
	sealed, filler := padTo(t, len(line)+len(signature))
	plaintext = make([]byte, 0, len(line)+len(signature)+filler)
	plaintext = append(plaintext, line...)
	plaintext = append(plaintext, signature...)
	return append(plaintext, bytes.Repeat([]byte{padFiller}, filler)...), sealed
}

// Signed is a message that passed OpenSigned.
type Signed struct {
	Envelope *Envelope
	// Line is the envelope exactly as it was signed: the sender's bytes.
	Line []byte
	// Signature is the signature exactly as it arrived.
	Signature []byte
	// Sender is the identity the envelope carries, whose address is From.
	Sender *Identity
	// Signer is the key the signature was made by: the identity, or a working
	// key under a certificate. Holding a certificate to the sender's revocation
	// of certificates is the reader's (PROTOCOL.md §12.3 check 7, Admits).
	Signer *Signer
}

// OpenSigned checks what a recipient decrypted, in the order of PROTOCOL.md
// §12.3 checks 2 to 6, and returns the message only if every check passes. A
// failure is an *EnvelopeError with one of the Refused codes.
//
//  1. It has a line feed, which ends line 1, the envelope.
//  2. The line is UTF-8 JSON, one object with no key twice.
//  3. It carries an identity document in its exact format, and its from is
//     that document's hash; a well-formed document of a key type this client
//     does not verify is refused after its hash, with its own code. It
//     carries a certificate and the identity's signature over it, each a
//     base64 string, or neither; a certificate's line 6 is the base64 of a
//     working key's SubjectPublicKeyInfo, of a type this client verifies. A
//     whole signature of the signer's type follows the line.
//  4. The signature over the line, as decrypted, verifies by that identity,
//     or under that certificate, valid at now. Whether the sender revoked
//     that certificate is the reader's to ask, at check 7 (PROTOCOL.md
//     §12.3).
//  5. The envelope, in OpenEnvelope's order: a body and every member of its
//     type, version 1, to is this mailbox, a msg_id, and a sent_at no older than
//     TTL and no more than MaxSkew ahead.
//
// The identity document and the certificate are read from the envelope before
// the signature is checked. That is sound: the document proves itself, since
// its hash is the address, the certificate proves itself under it, and the
// signature must then verify under them.
func OpenSigned(plaintext []byte, me Address, now time.Time) (*Signed, error) {
	signed, _, err := Examine(plaintext, me, now)
	return signed, err
}

// Findings is what Examine established about a message on the way to its
// verdict, kept with a refused one so that its owner can judge it later. Each
// is a value whose form was checked, or one computed here: nothing the sender
// wrote as text.
type Findings struct {
	// At is this machine's clock when it judged the message.
	At time.Time
	// Identity is the address the identity document the envelope carries
	// hashes to. Anyone can copy a document into an envelope, so it is who
	// signed only when Signed is true.
	Identity *Address
	// Signed reports that the signature over the line verifies, by Identity
	// or a working key it certified, checked at that certificate's own start:
	// so it holds of a certificate that has not begun, or has ended, by At. It
	// says who made the message, not that it is good now.
	Signed bool
	// What follows is kept only when Signed, since before that it is
	// anyone's numbers: the signer's rank (0 for the identity), the moments
	// its certificate begins and ends (zero for the identity), and the
	// envelope's sent_at and msg_id when each has its form.
	Rank        uint64
	Began, Ends time.Time
	SentAt      time.Time
	MsgID       string
}

// Examine is OpenSigned, and returns what it established about the message
// whether or not it passes: Findings, never nil.
func Examine(plaintext []byte, me Address, now time.Time) (*Signed, *Findings, error) {
	f := &Findings{At: now}
	i := bytes.IndexByte(plaintext, '\n')
	if i < 0 {
		return nil, f, &EnvelopeError{RefusedMalformedMessage, "what was decrypted has no line feed to end the envelope's line"}
	}
	line, rest := plaintext[:i+1], plaintext[i+1:]
	s, err := envelopeSender(line)
	if err != nil {
		return nil, f, err
	}
	if len(s.doc) == 0 {
		return nil, f, &EnvelopeError{RefusedInvalidIdentity, "the envelope carries no identity document"}
	}
	a := AddressOf(s.doc)
	f.Identity = &a
	id, err := ParseIdentity(s.doc)
	notTheSenders := &EnvelopeError{RefusedSenderMismatch, "the envelope's from is not the address of the identity it carries"}
	switch {
	case errors.Is(err, ErrIdentityType):
		if s.from != a.String() {
			return nil, f, notTheSenders
		}
		return nil, f, &EnvelopeError{RefusedKeyType, "the sender's identity is of a key type this client does not verify"}
	case err != nil:
		return nil, f, &EnvelopeError{RefusedInvalidIdentity, "the envelope's identity document breaks its format"}
	case s.from != id.Address().String():
		return nil, f, notTheSenders
	}
	if s.notPair {
		return nil, f, &EnvelopeError{RefusedInvalidSignature, "the envelope's certificate and certificate_signature are not both base64, or are not both there"}
	}
	if len(s.cert) > 0 {
		_, err := CertificateKey(s.cert)
		switch {
		case errors.Is(err, ErrIdentityType):
			return nil, f, &EnvelopeError{RefusedKeyType, "the sender's working key is of a key type this client does not verify"}
		case err != nil:
			return nil, f, &EnvelopeError{RefusedInvalidSignature, "the envelope's certificate does not name a working key on its line 6"}
		}
	}
	// One key type, ML-DSA-87, whose signatures are SignatureSize bytes.
	if len(rest) < SignatureSize {
		return nil, f, &EnvelopeError{RefusedMalformedMessage, "what was decrypted ends before the signature after the envelope's line does"}
	}
	signature := rest[:SignatureSize]
	signer, err := VerifySigned(id, line, signature, s.cert, s.certSig, now)
	switch {
	case err == nil:
		f.signed(signer, line)
	case errors.Is(err, ErrCertificateTime):
		f.whoMade(id, line, signature, s.cert, s.certSig)
	}
	switch {
	case errors.Is(err, ErrCertificateTime):
		if errors.Is(err, ErrCertificateNotBegun) {
			return nil, f, &EnvelopeError{RefusedInvalidSignature, "the certificate of the key that signed it has not begun, by this machine's clock"}
		}
		return nil, f, &EnvelopeError{RefusedInvalidSignature, "the certificate of the key that signed it has ended"}
	case errors.Is(err, ErrCertificate):
		return nil, f, &EnvelopeError{RefusedInvalidSignature, "it is not signed under a certificate of the sender's identity"}
	case err != nil:
		return nil, f, &EnvelopeError{RefusedInvalidSignature, "the signature does not verify for its sender"}
	}
	env, err := OpenEnvelope(line, id.Address(), me, now)
	if err != nil {
		return nil, f, err
	}
	return &Signed{Envelope: env, Line: line, Signature: bytes.Clone(signature), Sender: id, Signer: signer}, f, nil
}

// whoMade is for a signature refused for its certificate's time: it is
// verified again at that certificate's own start, so a certificate that is
// not valid now still says whether id made the message.
func (f *Findings) whoMade(id *Identity, line, signature, cert, certSig []byte) {
	began, err := CertificateBegan(cert)
	if err != nil {
		return
	}
	if signer, err := VerifySigned(id, line, signature, cert, certSig, began); err == nil {
		f.signed(signer, line)
	}
}

// signed fills in Signed and what goes with it, for a signature that
// verified by signer.
func (f *Findings) signed(signer *Signer, line []byte) {
	f.Signed, f.Rank = true, signer.Rank()
	if c := signer.Certificate(); c != nil {
		f.Began, f.Ends = c.NotBefore(), c.NotAfter()
	}
	fields, err := objectFields(line)
	if err != nil {
		return
	}
	var s string
	if unmarshalString(fields["sent_at"], &s) == nil {
		if t, err := ParseTime(s); err == nil {
			f.SentAt = t
		}
	}
	s = ""
	if unmarshalString(fields["msg_id"], &s) == nil && msgIDGrammar.MatchString(s) {
		f.MsgID = s
	}
}

// sender is what an envelope's line says of who signed it, read before
// anything is verified: from, as the exact string it holds, the identity
// document, and the certificate and the identity's signature over it, where it
// carries them. notPair is an envelope whose certificate and
// certificate_signature are not both strings of base64, nor both absent:
// neither is read then, and Examine refuses it once the identity is judged
// (PROTOCOL.md §12.3 check 4).
type sender struct {
	from               string
	doc, cert, certSig []byte
	notPair            bool
}

// envelopeSender reads the members of an envelope's line that say who signed
// it, before anything is verified (sender). Each byte member travels as
// canonical standard base64, the one encoding of its bytes, so no two readers
// decode it two ways.
func envelopeSender(line []byte) (*sender, error) {
	if !utf8Valid(line) {
		return nil, invalidEnvelope("the envelope is not UTF-8")
	}
	fields, err := objectFields(line)
	if err != nil {
		return nil, err
	}
	s := &sender{}
	if raw, ok := fields["from"]; ok {
		if err := unmarshalString(raw, &s.from); err != nil {
			return nil, invalidEnvelope("the envelope is malformed: its from is not what that field holds")
		}
	}
	if raw, ok := fields["identity"]; ok {
		if s.doc, ok = base64Member(raw); !ok {
			return nil, &EnvelopeError{RefusedInvalidIdentity, "the envelope's identity is not base64 of an identity document"}
		}
	}
	rawCert, hasCert := fields["certificate"]
	rawSig, hasSig := fields["certificate_signature"]
	if hasCert && string(rawCert) == "null" {
		hasCert = false
	}
	if hasSig && string(rawSig) == "null" {
		hasSig = false
	}
	if hasCert != hasSig {
		s.notPair = true
		return s, nil
	}
	if hasCert {
		cert, ok1 := base64Member(rawCert)
		certSig, ok2 := base64Member(rawSig)
		if !ok1 || !ok2 {
			s.notPair = true
			return s, nil
		}
		s.cert, s.certSig = cert, certSig
	}
	return s, nil
}

// base64Member reads a member that is a JSON string of standard base64 in
// its one encoding, of at least one byte. JSON null is the member left out:
// no bytes, and true.
func base64Member(raw json.RawMessage) ([]byte, bool) {
	if string(raw) == "null" {
		return nil, true
	}
	var b64 string
	if err := unmarshalString(raw, &b64); err != nil {
		return nil, false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil || len(b) == 0 || base64.StdEncoding.EncodeToString(b) != b64 {
		return nil, false
	}
	return b, true
}
