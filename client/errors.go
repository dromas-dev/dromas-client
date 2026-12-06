package client

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/dromas-dev/dromas-client/protocol"
)

// RefusedError is a check that failed. The operation stopped there: nothing
// was encrypted, sent, delivered or recorded past the failed check.
type RefusedError struct {
	// Code is the refusal's code, for a check that has one of its own:
	// RefusedPrekeyType. Otherwise it is empty.
	Code   string
	Reason string
	// renews is set on a refusal that the mailbox's next renewal puts right
	// (renewalMends).
	renews bool
	// clock is set on a refusal that this machine's clock, set right, puts
	// right (clockOff).
	clock bool
}

func (e *RefusedError) Error() string { return "REFUSED: " + e.Reason }

func refuse(format string, args ...any) error {
	return &RefusedError{Reason: fmt.Sprintf(format, args...)}
}

// refuseRenews is refuse, of a refusal that the mailbox's next renewal puts
// right (renewalMends).
func refuseRenews(format string, args ...any) error {
	return &RefusedError{Reason: fmt.Sprintf(format, args...), renews: true}
}

// refuseClock is refuse, of a refusal that this machine's clock, set right,
// puts right (clockOff).
func refuseClock(format string, args ...any) error {
	return &RefusedError{Reason: fmt.Sprintf(format, args...), clock: true}
}

// clockOff reports whether err is a refusal that this machine's clock and its
// server's, once they agree, put right: an answer dated more than
// protocol.PassSkew from this machine's clock (clockApart), a pass the server
// refused for its time, or this mailbox's certificate not begun by its own
// clock. It ends one Receive as [Fatal] does; [Mailbox.Follow] waits it out.
func clockOff(err error) bool {
	var re *RefusedError
	return code(err) == protocol.CodePassExpired || errors.As(err, &re) && re.clock
}

// lookupError is a read of a mailbox that served nothing to seal to: no answer,
// no such mailbox, or "revoked" with nothing that verifies ([Mailbox.resolve]).
// Whatever code it carries, it is no answer about a message, which waits in
// the outbox ([Mailbox.post]).
type lookupError struct{ err error }

func (e *lookupError) Error() string { return e.err.Error() }
func (e *lookupError) Unwrap() error { return e.err }

// Why a message was refused, as codes: with protocol's (malformed_message,
// invalid_envelope, invalid_identity, invalid_signature, sender_mismatch,
// recipient_mismatch, message_expired and the rest), a closed
// set; and why a send refused its recipient's prekey statement when nothing is
// wrong with it (RefusedPrekeyType). A refusal's words are this client's own
// and never quote the message, its claimed sender's text or the server's:
// whoever reads a refusal may be a model.
const (
	RefusedDecryptError           = "decrypt_error"            // not encrypted to a prekey this mailbox holds, or not to exactly one recipient of a prekey's type
	RefusedMessageAlreadyReceived = "message_already_received" // this ciphertext was already received
	RefusedIDMismatch             = "id_mismatch"              // the server's id for it is not the SHA-256 of its ciphertext
	RefusedPrekeyType             = "unsupported_prekey_type"  // the recipient's prekey is an age recipient of a type this client cannot encrypt to
)

// APIError is a non-2xx answer from the server. Problem is the RFC 9457 body
// when the server sent one with a code this client knows, for the status the
// code has, beside the type that is the code's own (PROTOCOL.md §11.3);
// otherwise its code is empty.
type APIError struct {
	Status  int
	Problem protocol.Problem
	// RetryAfter is the server's Retry-After, or zero.
	RetryAfter time.Duration
	// Dated is the time in the answer's Date header, and Read this mailbox's
	// clock when the answer came: both zero unless the call carried a pass
	// and the answer a Date. They are set side by side in the error for a
	// pass or a statement refused for its time, and never adopted: a mailbox
	// checks everything against its own clock, and a server may lie about
	// the time as about anything else.
	Dated, Read time.Time
	// Version is the version the request named (Dromas-Version), for
	// client_version_unsupported's words.
	Version string
}

// Error is the status and the code, then what the code means, in this
// client's own words, with the values the error carries once each is checked
// to its type. Nothing the server wrote is in it: its detail, hint and title
// are for a person reading the body, and whoever reads this may be a model
// (PROTOCOL.md §11.3). A code this client does not know is not printed at all,
// since any text can be made to fit a code's grammar.
func (e *APIError) Error() string {
	c := e.Problem.Code
	s := fmt.Sprintf("ERROR %d: an answer this client does not know", e.Status)
	switch {
	case c.Known():
		s = fmt.Sprintf("ERROR %d %s: %s", e.Status, c, e.words())
	case e.Status >= 300 && e.Status <= 399:
		s = fmt.Sprintf("ERROR %d: a redirect, which this client never follows: the API answers where it is called", e.Status)
	}
	if n := int(e.RetryAfter / time.Second); n == 1 {
		s += "; the server asks to wait 1 second"
	} else if n > 1 {
		s += fmt.Sprintf("; the server asks to wait %d seconds", n)
	}
	return s + e.clock()
}

// words says what e's code means, and what to do about it.
func (e *APIError) words() string {
	p := &e.Problem
	switch p.Code {
	case protocol.CodeInvalidRequest:
		return "the server could not read the request: a bug in this client, or a server that reads the protocol otherwise"
	case protocol.CodeInvalidAddress:
		return "the server does not take that as an address, which is \"d_\" and 64 characters of base64url"
	case protocol.CodeIdentityMismatch:
		return "the server finds that the identity document does not hash to the address, or is not in its one form"
	case protocol.CodeInvalidKey:
		return "the server refused a key, certificate or prekey statement this mailbox sent, as malformed or not verifying: dromas prekey renew signs a new statement, and a mailbox that cannot register needs a new identity (dromas init)"
	case protocol.CodeInvalidValidityPeriod:
		return "the server finds the prekey statement, or the certificate it is under, not valid at its clock: not begun, or ended"
	case protocol.CodeCertificateLifetimeTooLong:
		s := "the server takes no certificate that runs longer than its maximum"
		if p.MaxCertificateLifetime != nil && *p.MaxCertificateLifetime <= protocol.MaxInteger {
			s += fmt.Sprintf(", %d seconds", *p.MaxCertificateLifetime)
		}
		return s + ": a certificate this client makes runs for the maximum the server's document names, which may have changed since, so dromas prekey renew makes one again where this mailbox's identity can sign, and otherwise the identity's holder certifies one from dromas cert request"
	case protocol.CodeUnsupportedKeyType:
		s := "the server does not register identities of this mailbox's key type"
		if t := knownTypes(p.KeyTypes); t != "" {
			s += "; it registers " + t
		}
		return s + ". dromas init makes an ssh-ed25519 identity unless told otherwise"
	case protocol.CodeInvalidRecipients:
		return "the server finds the ciphertext not encrypted to one recipient of the type of the mailbox's prekey: a prekey is post-quantum, which needs age 1.3 or later"
	case protocol.CodeInvalidRevocation:
		return "the server does not take that record as a revocation its address's own identity signed"
	case protocol.CodeInvalidPass:
		return "the server refused this mailbox's pass, and a new one: check that the server's URL names the mailbox's own server"
	case protocol.CodePassExpired:
		return "the server refused this mailbox's pass, and a new one, as not valid at its clock"
	case protocol.CodeCertificateSuperseded:
		s := "the server takes this mailbox's pass by another signer than the one it signs with"
		if p.CertificateSerial != nil && *p.CertificateSerial >= 1 && *p.CertificateSerial <= protocol.MaxSerial {
			s += fmt.Sprintf(", certificate %d", *p.CertificateSerial)
		}
		return s + ", as after a restore or a renewal on another machine: dromas prekey renew publishes a statement above it"
	case protocol.CodeCertificateRevoked:
		return "the server holds the certificate this mailbox signs under as one its identity revoked, at or below its revocation of certificates: dromas prekey renew certifies a new working key above it"
	case protocol.CodeSenderNotRegistered:
		return "the server does not know this mailbox: it is not registered there, or was forgotten there (dromas init registers a mailbox, and dromas prekey renew registers one again)"
	case protocol.CodeSenderRevoked:
		return "the server answers that this mailbox is revoked: this client takes that only from a revocation that verifies"
	case protocol.CodeSenderNotAllowed:
		return "the recipient's ACL does not let this mailbox write to it: only the recipient can change that"
	case protocol.CodeUnsupportedSenderKeyType:
		return "the recipient's client does not verify identities of this mailbox's key type: a mailbox with an ssh-ed25519 identity can write to any mailbox"
	case protocol.CodeInvalidAdoptKey:
		return "the server refused the adopt key as spent, expired, revoked or not its own: ask the account for a new one"
	case protocol.CodeMailboxNotFound:
		return "the server holds no mailbox at that address: never registered, or forgotten"
	case protocol.CodeMessageNotFound:
		return "the server holds no message with that id: acked or expired"
	case protocol.CodeRevocationNotFound:
		return "the server holds no revocation of that address"
	case protocol.CodeMailboxAlreadyExists:
		return "the server holds this address registered with another prekey: dromas prekey renew replaces a registered mailbox's prekey"
	case protocol.CodeSerialTooLow:
		s := "the server holds a higher serial than the one sent"
		switch {
		case p.Through != nil:
			s += fmt.Sprintf(": a revocation of certificates through serial %d", *p.Through)
		case p.PrekeySerial != nil:
			s += fmt.Sprintf(": prekey serial %d, which a new prekey statement must exceed", *p.PrekeySerial)
		}
		return s
	case protocol.CodeConcurrentModification:
		return "the mailbox changed on the server while the request was handled: send it again as it is"
	case protocol.CodePrekeySuperseded:
		return "the mailbox has a newer prekey than the one the message was encrypted to"
	case protocol.CodePrekeyExpired:
		return "the mailbox's prekey has ended, or its signer is revoked, at the server, so it takes no messages until its owner renews it"
	case protocol.CodeRequestTimeout:
		return "the server stopped waiting for the request's body, which arrived too slowly for it: send it again"
	case protocol.CodeMailboxRevoked:
		return "the server answers that that mailbox is revoked: this client takes that only from a revocation that verifies"
	case protocol.CodeClientVersionUnsupported:
		s := "this server no longer takes this client's version"
		if e.Version != "" {
			s += ", " + e.Version
		}
		s += ": upgrade this client"
		if v, ok := MinVersion(p); ok {
			s += "; the oldest it takes is " + v
		}
		return s
	case protocol.CodePreconditionFailed:
		return "what the server holds no longer has the tag the request's If-Match named"
	case protocol.CodeContentTooLarge:
		return "too large for the server" + limit(p, ": its limit is %d")
	case protocol.CodeRateLimited:
		return rateLimited(p)
	case protocol.CodeFetchRateLimited:
		return "the server paces the messages the mailbox fetches: the rest wait on the server"
	case protocol.CodeMailboxFull:
		return "the recipient's mailbox is full"
	case protocol.CodeMailboxRateLimited:
		return "the recipient's mailbox has taken all the new messages it takes for now: dromas outbox flush posts it again"
	case protocol.CodeUnavailable:
		return "the server is not ready to answer"
	}
	return "an answer this client does not know"
}

// MinVersion is the min_version a client_version_unsupported carries, only
// where it is a version (protocol.ParseVersion): a value of any other form is
// none, and a client shows none of it.
func MinVersion(p *protocol.Problem) (string, bool) {
	if p.Code != protocol.CodeClientVersionUnsupported || p.MinVersion == "" {
		return "", false
	}
	if _, err := protocol.ParseVersion(p.MinVersion); err != nil {
		return "", false
	}
	return p.MinVersion, true
}

// quotaWords say what each limit a rate_limited names has counted.
var quotaWords = map[protocol.Quota]string{
	protocol.QuotaPolls:                  "the mailbox has polled as often as the server takes for now",
	protocol.QuotaCalls:                  "the mailbox has made as many calls as the server takes for now",
	protocol.QuotaSends:                  "the mailbox has sent as many messages as the server takes for now",
	protocol.QuotaRenewals:               "the mailbox has renewed its prekey as many times as the server takes for now",
	protocol.QuotaCertificates:           "the mailbox's identity has certified as many new working keys as the server takes for now",
	protocol.QuotaCertificateRevocations: "the mailbox's identity has raised its revocation of certificates as many times as the server takes for now",
	protocol.QuotaRegistrations:          "as many mailboxes have been registered from this machine's IP address as the server takes for now",
	protocol.QuotaRegistrationsRange:     "as many mailboxes have been registered from this machine's IPv6 /48 as the server takes for now",
	protocol.QuotaMisses:                 "this machine's IP address has made as many calls that found no mailbox or carried a pass or statement that does not read as the server takes for now",
	protocol.QuotaMissesRange:            "this machine's IPv6 /48 has made as many calls that found no mailbox or carried a pass or statement that does not read as the server takes for now",
	protocol.QuotaSendsBeforePass:        "this machine's IP address has made as many sends as the server takes for now",
	protocol.QuotaSendsBeforePassRange:   "this machine's IPv6 /48 has made as many sends as the server takes for now",
	protocol.QuotaRequests:               "this machine's IP address has made as many requests as the server takes for now",
	protocol.QuotaRequestsRange:          "this machine's IPv6 /48 has made as many requests as the server takes for now",
}

// rateLimited says which limit a rate_limited names, when this client knows
// it, with how many a day it takes for one counted by the day; otherwise whom
// it was counted against, when this client knows that.
func rateLimited(p *protocol.Problem) string {
	if s, ok := quotaWords[p.QuotaID]; ok {
		switch p.QuotaID {
		case protocol.QuotaSends:
			return s + quotaValue(p, " (%d a day)") + ": an account can lift a mailbox's limits (dromas account join)"
		case protocol.QuotaRenewals, protocol.QuotaCertificates, protocol.QuotaCertificateRevocations:
			return s + quotaValue(p, " (%d a day)")
		}
		return s
	}
	switch p.Subject {
	case protocol.SubjectMailbox:
		return "the server takes no more calls of this kind from this mailbox for now"
	case protocol.SubjectIP:
		return "the server takes no more calls of this kind from this machine's IP address for now"
	}
	return "the server takes no more calls of this kind for now"
}

// quotaValue is format with the quota value p carries, or "" when it carries
// none.
func quotaValue(p *protocol.Problem, format string) string {
	if p.QuotaValue == nil {
		return ""
	}
	return fmt.Sprintf(format, *p.QuotaValue)
}

// limit is format with the limit p carries, or "" when it carries none.
func limit(p *protocol.Problem, format string) string {
	if p.Limit == nil {
		return ""
	}
	return fmt.Sprintf(format, *p.Limit)
}

// knownTypes is the key types among names that this client knows, so that a
// server's list prints nothing a server made up.
func knownTypes(names []string) string {
	var known []string
	for _, n := range names {
		if slices.Contains(protocol.IdentityTypes(), n) && !slices.Contains(known, n) {
			known = append(known, n)
		}
	}
	return strings.Join(known, ", ")
}

// clock is what an error says about this machine's clock when the server
// refused the pass, or a prekey statement, for its time: what the clock
// reads, and the date on the server's answer. A new pass does not cure that
// refusal, so it is nearly always a clock, and a server takes a new pass from a
// mailbox whose clock is less than PassLifetime slow and no more than
// PassSkew fast (protocol.MaxPassLifetime).
//
// The date is the server's word and is given as that. A server may lie about
// the time, and a clock set by a lie makes an ended certificate valid again
// and stale messages fresh, so the sentence sends its reader to a time source of
// their own and never to the server's.
func (e *APIError) clock() string {
	c := e.Problem.Code
	if (c != protocol.CodePassExpired && c != protocol.CodeInvalidValidityPeriod) || e.Dated.IsZero() || e.Read.IsZero() {
		return ""
	}
	return fmt.Sprintf("; the server dates its answer %s, and this machine's clock reads %s, %s. A server refuses a pass from a clock %d minutes or more behind its own, or more than %d ahead, a certificate that has not begun or has ended at its clock, and a prekey statement dated more than an hour ahead of it. Check this machine's clock against a time source you trust, not against the server",
		e.Dated.Format(protocol.TimeLayout), e.Read.Format(protocol.TimeLayout), apart(e.Dated, e.Read), protocol.PassLifetime/time.Minute, protocol.PassSkew/time.Minute)
}

// apart says how the clock reading read stands to the date dated: the same,
// or how far behind or ahead of it.
func apart(dated, read time.Time) string {
	switch d := read.Sub(dated); {
	case d < 0:
		return fmt.Sprintf("%s behind that", -d)
	case d > 0:
		return fmt.Sprintf("%s ahead of that", d)
	}
	return "the same"
}

// clockApart is the refusal of the answer to the call name when the server
// dates it more than protocol.PassSkew from now, this machine's clock when it
// came, either way, and nil otherwise (PROTOCOL.md §12.1). The clock is read
// to the second, as a Date is written. Like a pass refused for its time, the
// refusal names both times, gives the server's as its word, and sends its
// reader to a time source of their own: a client never sets its clock by a
// server's Date, which a server may make up.
func clockApart(name string, dated, now time.Time) error {
	dated, now = dated.UTC(), now.UTC().Truncate(time.Second)
	if d := now.Sub(dated); d <= protocol.PassSkew && d >= -protocol.PassSkew {
		return nil
	}
	return refuseClock("%s: the server dates its answer %s, and this machine's clock reads %s, %s. This client stops when its clock and its server's differ by more than %d minutes, either way, and never sets its clock by a server's. Set this machine's clock from a time source you trust, not from the server",
		name, dated.Format(protocol.TimeLayout), now.Format(protocol.TimeLayout), apart(dated, now), protocol.PassSkew/time.Minute)
}

// codeGrammar is the grammar of a code, as the mailbox's state keeps one for
// each message refused/ holds (refusedRecord).
var codeGrammar = regexp.MustCompile(`\A[a-z0-9_]{1,40}\z`)

// code is the error's code, if err is an [APIError]: read where the call
// that answered is made, never from an error whose calls are not known, so
// it stays in this package.
func code(err error) protocol.Code {
	var e *APIError
	if errors.As(err, &e) {
		return e.Problem.Code
	}
	return ""
}
