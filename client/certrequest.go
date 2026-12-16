package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/dromas-dev/dromas-client/protocol"
)

// A mailbox whose identity is kept elsewhere signs under certificates that
// its identity holder makes (PROTOCOL.md §12.7). The mailbox makes each
// working key, and the holder certifies only the working key's public half,
// by signing the certificate's statement with stock OpenSSL:
// RequestCertificate makes a NEW working key and the statement of its
// certificate, kept as
//
//	work/request        the working key: its seed alone, PKCS #8 PEM
//	work/request.pub    its public key, as openssl pkey -pubout writes it
//	work/request.cert   the statement the holder signs (PROTOCOL.md §7)
//
// with the request's lowest serial in the mailbox's state, and says what the
// holder signs; InstallCertificate checks the signature the holder gives back
// by every rule of §12.7 step 3, keeps the certificate as work/<serial>, and
// renews under it. Between certificates, the mailbox renews under the one in
// use (heldWorker).

// keyCertificateRequest is the record, in the mailbox's own bucket, of the
// certificate request the mailbox made last.
const keyCertificateRequest = "certificate-request"

// certificateRequest is what the state file keeps of a certificate request:
// the lowest serial it gave, and the highest serial the mailbox's identity
// had revoked when it was made.
type certificateRequest struct {
	Lowest         uint64 `json:"lowest"`
	RevokedThrough uint64 `json:"revoked_through"`
}

// A CertificateRequest is what a mailbox asks its identity holder to certify
// (PROTOCOL.md §12.7 step 1).
type CertificateRequest struct {
	// Address is the mailbox's address, the certificate's principal.
	Address protocol.Address `json:"address"`
	// Certificate is the statement of the certificate the request asks for, as
	// work/request.cert keeps it: what the identity holder signs, for the
	// request's new working key, at the request's serial, running from an hour
	// before the request for the longest the request may.
	Certificate protocol.Bytes `json:"certificate"`
	// LowestSerial is the lowest certificate serial the mailbox accepts: one
	// above the highest certificate serial it knows of for itself
	// (PROTOCOL.md §7). The statement's serial is this machine's clock, or the
	// lowest serial where that is higher.
	LowestSerial uint64 `json:"lowest_serial"`
	// Lifetime is the longest the certificate may run, valid before less
	// valid after, in seconds: the least of the protocol's maximum, the
	// server's and the owner's certificate lifetime. The statement runs that
	// long.
	Lifetime int64 `json:"max_certificate_lifetime_seconds"`
	// Command is the openssl command that signs the statement, run where the
	// identity is, with the statement saved as request.cert and the identity
	// key file named identity: it writes request.cert.sig.
	Command string `json:"command"`
}

// requestStem is where a certificate request's files are, without their
// extensions.
func (b *Mailbox) requestStem() string { return b.path("work", "request") }

// RequestCertificate makes a NEW working key for the mailbox's identity
// holder to certify, and the statement of its certificate, and returns the
// request: what [Mailbox.InstallCertificate] then takes the signature of.
// Each request makes a new working key, and replaces the one before. It is
// for a mailbox under certificates: one whose identity signs is refused,
// since it moves to certificates only through dromas cert switch, with its
// identity.
//
// It reads the mailbox at its server first, keeping what verifies of its own
// revocations, so the lowest serial is above every certificate serial the
// mailbox knows of: the one it signs under, the one its server serves, every
// certificate it holds, and the highest its identity has revoked (PROTOCOL.md
// §7). A read it cannot use stops nothing: the serial is above what the
// mailbox knows.
func (b *Mailbox) RequestCertificate(ctx context.Context) (*CertificateRequest, error) {
	return locked(ctx, b, func() (*CertificateRequest, error) {
		if err := b.underCertificates(); err != nil {
			return nil, err
		}
		st, err := b.readOwn(ctx, true, true)
		if err != nil {
			return nil, err
		}
		life, err := b.certificateLifetime(ctx)
		if err != nil {
			return nil, err
		}
		highest, revoked, err := b.highestCertificate(st)
		if err != nil {
			return nil, err
		}
		if err := noneAbove(highest); err != nil {
			return nil, err
		}
		priv, err := newKey()
		if err != nil {
			return nil, err
		}
		file, err := protocol.MarshalKey(priv)
		if err != nil {
			return nil, err
		}
		pub, err := protocol.MarshalPublicKey(priv.PublicKey())
		if err != nil {
			return nil, err
		}
		serial := protocol.SerialAt(b.now(), highest)
		statement, err := protocol.NewCertificateStatement(b.id.Address(), priv.PublicKey(), serial, b.now(), life)
		if err != nil {
			return nil, err
		}
		if err := b.finished(); err != nil {
			return nil, err
		}
		if err := makeDir(b.path("work")); err != nil {
			return nil, err
		}
		stem := b.requestStem()
		if err := writeKey(stem, file); err != nil {
			return nil, err
		}
		if err := writeFile(stem+".pub", pub); err != nil {
			return nil, err
		}
		if err := writeFile(stem+".cert", statement); err != nil {
			return nil, err
		}
		step("request key made")
		rec, err := json.Marshal(certificateRequest{Lowest: highest + 1, RevokedThrough: revoked})
		if err != nil {
			return nil, err
		}
		if err := b.update(func(s store) error { return s.put(bucketMailbox, keyCertificateRequest, rec) }); err != nil {
			return nil, err
		}
		step("request recorded")
		return &CertificateRequest{
			Address:      b.id.Address(),
			Certificate:  statement,
			LowestSerial: highest + 1,
			Lifetime:     int64(life / time.Second),
			Command:      "openssl pkeyutl -sign -rawin -inkey identity -in request.cert -out request.cert.sig",
		}, nil
	})
}

// underCertificates is the refusal of a certificate request, or of a
// certificate to install, on a mailbox whose identity signs.
func (b *Mailbox) underCertificates() error {
	certified, err := b.certified()
	if err != nil {
		return err
	}
	if !certified {
		return refuse("this mailbox has published no prekey statement under a certificate, so it asks for no certificate: dromas init registers or restores it, and dromas cert switch moves one its identity signs to certificates, each run where the identity's key is")
	}
	return nil
}

// highestCertificate is the highest certificate serial this mailbox knows of
// for itself (PROTOCOL.md §5.2), from st, its read of itself: the
// certificate of the statement it published last, the one its server serves,
// each certificate it holds, the highest number a renewal has taken, which a
// working key made for it would be numbered by, and the highest serial its
// identity has revoked, which it returns too.
func (b *Mailbox) highestCertificate(st *ownRead) (highest, revoked uint64, err error) {
	if highest, err = b.publishedRank(); err != nil {
		return 0, 0, err
	}
	if st.served != nil {
		highest = max(highest, st.served.Rank())
	}
	held, err := b.heldCertificates()
	if err != nil {
		return 0, 0, err
	}
	if len(held) > 0 {
		highest = max(highest, held[len(held)-1])
	}
	begun, err := b.highestBegun()
	if err != nil {
		return 0, 0, err
	}
	highest = max(highest, begun)
	own, err := b.revokedCerts(b.id.Address())
	if err != nil {
		return 0, 0, err
	}
	if own != nil {
		revoked = own.Through
	}
	return max(highest, revoked), revoked, nil
}

// InstallCertificate takes the identity's signature over the statement of the
// certificate request the mailbox made last, sig, as openssl pkeyutl -sign
// writes it, and renews under the certificate they make, as the mailbox's
// owner asking (PROTOCOL.md §12.4). It reads the mailbox at its server first,
// keeping what verifies of its own revocations, and then checks the
// certificate by every rule of §12.7 step 3 before anything is kept: every
// rule of §7 at this machine's clock, a serial no lower than the request's
// lowest, and the request's working key. It is refused, too, where it began
// less than an hour before the clock (§12.4), and where the identity has
// revoked certificates above what the request knew of, kept at this mailbox
// or taken by its server from anywhere: the request's working key may have
// been in the mailbox then, so it may be stolen with the rest (§12.7, the
// remedy's step 2), and a new request is made. A revocation of this
// certificate is among those, since the request's lowest serial is above
// every revocation the mailbox kept when it made it. A request made while the
// mailbox's read of itself went unanswered knew only what the mailbox kept,
// so a revocation its server held then refuses the certificate too: the cost
// is a new request.
//
// Where the read goes unanswered, nothing is kept, and the install is run
// again. Once checked, the certificate and its working key are kept as
// work/<serial> first, and the request goes once the renewal is taken: run
// again, it does the same. Until then, recv renews under the certificate in
// use (heldWorker).
func (b *Mailbox) InstallCertificate(ctx context.Context, sig []byte) (*protocol.Prekey, error) {
	return locked(ctx, b, func() (*protocol.Prekey, error) {
		if err := b.keysMatch(); err != nil {
			return nil, err
		}
		if err := b.underCertificates(); err != nil {
			return nil, err
		}
		// The read first: it keeps every revocation of the mailbox's own that
		// its server holds, so the check below meets one its identity holder
		// published from anywhere (PROTOCOL.md §12.7, the remedy's step 2).
		// Where it cannot be made, nothing is kept, and the install is run
		// again once the server answers.
		st, err := b.readOwn(ctx, false, false)
		if err != nil {
			return nil, fmt.Errorf("the certificate is not checked or kept, since this mailbox could not read itself at its server: dromas cert install runs again with the same file once it can: %w", err)
		}
		cert, err := b.checkInstalled(sig)
		if err != nil {
			return nil, err
		}
		stem := b.requestStem()
		file, err := os.ReadFile(stem) //nolint:gosec // a path inside the mailbox's own directory
		if err != nil {
			return nil, fmt.Errorf("the request's working key: %w", err)
		}
		// The key kept is the one certified, read as worker will read it.
		if err := checkPrivateFile(stem); err != nil {
			return nil, err
		}
		if key, err := protocol.ParseKey(file); err != nil {
			return nil, fmt.Errorf("the request's working key: %w", err)
		} else if !key.PublicKey().Equal(cert.WorkingKey()) {
			return nil, refuse("the request's working key %s is not the key its certificate certifies: dromas cert request makes a new request", stem)
		}
		if err := b.writeWork(file, cert); err != nil {
			return nil, err
		}
		step("certificate installed")
		st.certify, st.under = true, cert.Serial()
		p, at, err := b.renewFrom(ctx, st)
		if err != nil {
			return p, err
		}
		if err := b.update(func(s store) error { return s.del(bucketMailbox, keyCertificateRequest) }); err != nil {
			return p, err
		}
		for _, ext := range []string{"", ".pub", ".cert"} {
			if err := removeIfExists(stem + ext); err != nil {
				return p, err
			}
		}
		return p, b.prune(at)
	})
}

// checkInstalled holds sig, the identity holder's signature, and the
// statement of the request this mailbox made last, to that request, and
// returns the certificate they make (InstallCertificate).
func (b *Mailbox) checkInstalled(sig []byte) (*protocol.Certificate, error) {
	var req certificateRequest
	if err := b.view(func(s store) error {
		raw := s.get(bucketMailbox, keyCertificateRequest)
		if raw == nil {
			return refuse("this mailbox has asked for no certificate: dromas cert request makes the request its identity holder certifies")
		}
		return protocol.Unmarshal(raw, &req)
	}); err != nil {
		return nil, err
	}
	stem := b.requestStem()
	asked, err := readPublicKey(stem + ".pub")
	if err != nil {
		return nil, fmt.Errorf("the request's working key: %w", err)
	}
	statement, err := os.ReadFile(stem + ".cert") //nolint:gosec // a path inside the mailbox's own directory
	if err != nil {
		return nil, fmt.Errorf("the request's certificate: %w", err)
	}
	if len(sig) != protocol.SignatureSize {
		return nil, refuse("the file holds no signature as openssl pkeyutl -sign writes one for an ML-DSA-87 key: one is %d bytes, and the file holds %d", protocol.SignatureSize, len(sig))
	}
	cert, err := protocol.CheckCertificate(b.id, statement, sig, b.now())
	switch {
	case errors.Is(err, protocol.ErrCertificateNotBegun):
		return nil, refuse("the certificate has not begun by this machine's clock: check this machine's clock against a time source you trust, or make a new request")
	case errors.Is(err, protocol.ErrCertificateTime):
		return nil, refuse("the certificate has ended: dromas cert request makes a new request")
	case err != nil:
		return nil, refuse("the signature is not the identity's over the request's certificate, or the certificate breaks a rule of PROTOCOL.md §7 for this mailbox's identity: %v", err)
	}
	if !cert.WorkingKey().Equal(asked) {
		return nil, refuse("the request's certificate certifies another key than the request's working key: dromas cert request makes a new request")
	}
	if cert.Serial() < req.Lowest {
		return nil, refuse("the certificate's serial is %d, below %d, the lowest serial this mailbox's request gave: dromas cert request makes a new request", cert.Serial(), req.Lowest)
	}
	own, err := b.revokedCerts(b.id.Address())
	if err != nil {
		return nil, err
	}
	// The request's lowest serial is above every revocation the mailbox kept
	// when it made it, so a revocation of this certificate is one kept since.
	if own != nil && own.Through > req.RevokedThrough {
		return nil, refuse("this mailbox's identity has revoked certificates above those the request knew of, so the request's working key may be stolen with the rest: dromas cert request makes a new request")
	}
	if from := cert.NotBefore().Add(protocol.MaxSkew); from.After(b.now()) {
		return nil, refuse("the certificate began less than an hour before this machine's clock, so this mailbox uses it only from %s (PROTOCOL.md §12.4): install it again then", from.UTC().Format(protocol.TimeLayout))
	}
	return cert, nil
}

// installedAt reports whether working key n is the key of the certificate
// request the mailbox holds: one InstallCertificate kept, its request not yet
// cleared.
func (b *Mailbox) installedAt(n uint64) bool {
	asked, err := os.ReadFile(b.requestStem() + ".pub") //nolint:gosec // a path inside the mailbox's own directory
	if err != nil {
		return false
	}
	at, err := os.ReadFile(b.workStem(n) + ".pub") //nolint:gosec // a path inside the mailbox's own directory
	return err == nil && bytes.Equal(asked, at)
}
