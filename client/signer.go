package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/dromas-dev/dromas-client/protocol"
)

// A mailbox's statements, passes and messages are signed by its identity, or
// by a working key under a certificate its identity made (PROTOCOL.md §5);
// every verifier takes the identity's signature, and a certificate above the
// revocation of certificates it holds for the address. A mailbox's statements
// are ordered by (c, p), the identity at rank 0, so once a statement under a
// certificate is taken, an identity statement stands below it and is refused.
//
// This mailbox keeps one signer, the signer of the statement it published
// last: its identity until it has published a statement under a certificate,
// and from then the working key of its current certificate, for its passes
// and its messages too. A renewal is signed under a new certificate once the
// mailbox has published one, where its server serves one, and where its
// owner asks for one (dromas init --offline, dromas cert switch); otherwise
// by the identity.

// signer is what signs a mailbox's statements, passes and messages: its
// identity (sign.Identity), or a working key under its certificate
// (sign.Work).
type signer interface {
	Statement(*protocol.Prekey) ([]byte, error)
	Message(line []byte) ([]byte, error)
	Pass(a protocol.Address, server string, now time.Time) (string, time.Time, error)
}

// signerOf is the signer of statement n, as this mailbox signed it: its
// identity, or the working key under the certificate the statement names as
// its signer, which it returns too. A mailbox that may sign nothing more hands
// out no signer.
func (b *Mailbox) signerOf(n uint64) (signer, *protocol.Certificate, error) {
	if err := b.finished(); err != nil {
		return nil, nil, err
	}
	rank, err := b.rankOf(n)
	if err != nil {
		return nil, nil, err
	}
	if rank == 0 {
		return b.identity, nil, nil
	}
	w, c, err := b.worker(rank)
	if err != nil {
		return nil, nil, err
	}
	return w, c, nil
}

// rankOf is the rank of the signer of statement n, as this mailbox keeps it:
// 0 for its identity, and its certificate's serial for a working key
// (PROTOCOL.md §5). A statement under a new certificate shares its number
// with that certificate; one signed under the certificate in use
// (heldWorker), or one its identity holder gave, does not.
func (b *Mailbox) rankOf(n uint64) (uint64, error) {
	rec, err := b.prekeyOf(n)
	if err != nil {
		return 0, err
	}
	if rec == nil {
		return 0, fmt.Errorf("the mailbox's state file keeps no statement of prekey %d", n)
	}
	o, err := protocol.PrekeyOrder(rec.Statement, rec.Certificate)
	if err != nil {
		return 0, fmt.Errorf("the mailbox's state file keeps a statement of prekey %d that does not parse: %w", n, err)
	}
	return o.Rank, nil
}

// currentSigner is the signer of the statement this mailbox published last.
func (b *Mailbox) currentSigner() (signer, *protocol.Certificate, error) {
	n, err := b.publishedSerial()
	if err != nil {
		return nil, nil, err
	}
	if n == 0 {
		return nil, nil, errors.New("this mailbox has published no prekey: dromas init registers it, and dromas prekey renew recovers one restored from its identity")
	}
	return b.signerOf(n)
}

// publishedRank is the rank of the signer of the statement this mailbox
// published last: zero where it has published none, or its identity signed it.
func (b *Mailbox) publishedRank() (uint64, error) {
	n, err := b.publishedSerial()
	if err != nil || n == 0 {
		return 0, err
	}
	return b.rankOf(n)
}

// certified reports whether the statement this mailbox published last is
// under a certificate: from then on, it signs under one.
func (b *Mailbox) certified() (bool, error) {
	n, err := b.publishedSerial()
	if err != nil || n == 0 {
		return false, err
	}
	rank, err := b.rankOf(n)
	return rank > 0, err
}

// madeCertificate reports whether this mailbox keeps a statement it signed
// under a certificate, published or not: it has made one.
func (b *Mailbox) madeCertificate() (bool, error) {
	ns, err := b.prekeys()
	if err != nil {
		return false, err
	}
	for _, n := range ns {
		if rank, err := b.rankOf(n); err != nil || rank > 0 {
			return err == nil, err
		}
	}
	return false, nil
}

// usesRevoked reports whether this mailbox's own revocation of its
// certificates covers the certificate of the statement it published last.
// Such a mailbox takes no messages and signs none until it publishes a
// statement under a certificate above it. Its identity is covered by none.
// One it cannot read covers nothing here: whoever reads it to apply it says
// so.
func (b *Mailbox) usesRevoked() bool {
	n, err := b.publishedSerial()
	if err != nil || n == 0 {
		return false
	}
	rank, err := b.rankOf(n)
	return err == nil && rank > 0 && b.ownRevokes(rank)
}

// noRoom is the refusal of a certificate at a server whose maximum leaves
// it no time to sign messages.
func noRoom(most time.Duration) error {
	return refuse("this mailbox's server takes no certificate longer than %d seconds, which leaves none to sign messages under: a message is signed only under a certificate with more than %d days left, and one begins an hour before it is made, so no certificate is made here; the identity, which needs none, signs instead unless the mailbox has published a statement under a certificate", int64(most/time.Second), protocol.TTL/(24*time.Hour))
}

// CertificateLifetimeRule says which certificate lifetimes a mailbox takes
// (Options.CertificateLifetime).
const CertificateLifetimeRule = "a certificate lifetime is more than 7 days and an hour (the 7 days a message may wait, and the hour a certificate begins early) and at most 45 days and an hour, in whole seconds"

// CertificateLifetimeAllowed reports whether d is a certificate lifetime that
// [CertificateLifetimeRule] allows: the one copy of that rule.
func CertificateLifetimeAllowed(d time.Duration) bool {
	return d > protocol.TTL+protocol.MaxSkew && d <= protocol.MaxCertificateLifetime && d%time.Second == 0
}

// certificateLifetime is how long a certificate this mailbox makes runs: the
// least of the longest its server takes (serverCertificateLifetime) and the
// owner's Options.CertificateLifetime, and never past protocol.LastDate.
func (b *Mailbox) certificateLifetime(ctx context.Context) (time.Duration, error) {
	if b.lifetime > 0 {
		return b.lifetime, nil
	}
	life, err := b.serverCertificateLifetime(ctx)
	if err != nil {
		return 0, err
	}
	if b.certLife > 0 {
		life = min(life, b.certLife)
	}
	if last := protocol.LastDate.Sub(b.now().Add(-protocol.MaxSkew)); life > last {
		life = last.Truncate(time.Second)
	}
	b.lifetime = life
	return life, nil
}

// serverCertificateLifetime is the longest a certificate this mailbox's
// server takes runs: the least of protocol.MaxCertificateLifetime, which
// every verifier holds a certificate to (PROTOCOL.md §5.2), and
// max_certificate_lifetime_seconds in its document (§11.18). A server that serves more than protocol.MaxCertificateLifetime
// gets no more, and one that names none names 0, under which no certificate
// is made. A maximum that leaves no room to sign messages, the TTL and the
// hour a certificate begins before it is made, refuses the certificate
// (noRoom).
func (b *Mailbox) serverCertificateLifetime(ctx context.Context) (time.Duration, error) {
	var d struct { // the one member read; every other, of any form, is ignored (RFC 7493 §4.2)
		MaxCertificateLifetime uint64 `json:"max_certificate_lifetime_seconds"`
	}
	if _, err := b.call(ctx, http.MethodGet, protocol.DocumentPath, nil, nil, &d); err != nil {
		return 0, fmt.Errorf("this mailbox's server's document, which names the longest certificate the server takes, could not be read: %w", err)
	}
	life := protocol.MaxCertificateLifetime
	if d.MaxCertificateLifetime < uint64(life/time.Second) {
		life = time.Duration(d.MaxCertificateLifetime) * time.Second //nolint:gosec // bounded above
	}
	if life <= protocol.TTL+protocol.MaxSkew {
		return 0, noRoom(life)
	}
	return life, nil
}

// RenewUnderCertificate publishes a new prekey under a certificate, as
// [Mailbox.Rekey] does, whatever signed the mailbox's last statement: what
// dromas cert switch runs. Once a server takes it, an identity statement
// stands below it in the order (c, p) and is refused there and at every
// sender that saw it, so the mailbox signs under certificates from then on,
// for good. Messages its identity signed stay good. On a mailbox already
// under certificates, it is a renewal like any other, with the identity's key
// here. A server whose maximum leaves a certificate no room refuses it before
// anything is signed (noRoom).
func (b *Mailbox) RenewUnderCertificate(ctx context.Context) (*protocol.Prekey, error) {
	return locked(ctx, b, func() (*protocol.Prekey, error) {
		if err := b.keysMatch(); err != nil {
			return nil, err
		}
		p, at, err := b.renewAs(ctx, true, true)
		if err != nil {
			return p, err
		}
		return p, b.prune(at)
	})
}
