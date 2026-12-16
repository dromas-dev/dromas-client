package client

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dromas-dev/dromas-client/client/internal/sign"
	"github.com/dromas-dev/dromas-client/protocol"
)

// A mailbox that signs under certificates (signer.go) has its identity
// certify a working key, and the working key signs what the mailbox says:
// its prekey statements, its messages and its passes (PROTOCOL.md §5). This
// client makes a new working key, with a new certificate, each time it makes
// a new prekey under a certificate, where the identity's key is here: work/<n>
// is the working key of certificate n, made with prekey n, in the files
// OpenSSL reads and writes for one,
//
//	work/<n>            the working key: its seed alone, PKCS #8 PEM (protocol.MarshalKey)
//	work/<n>.pub        its public key, as openssl pkey -pubout writes it
//	work/<n>.cert       its certificate's statement, serial n (PROTOCOL.md §7)
//	work/<n>.cert.sig   the identity's signature over that statement
//
// so "openssl pkeyutl -sign -rawin -inkey work/<n>" signs with it. Where the
// identity's key is not here, a renewal is signed under the certificate in
// use (heldWorker), and its identity holder certifies the next working key
// (certrequest.go): between certificates, the mailbox renews under its
// current one (PROTOCOL.md §12.7). The one in use is the one under the
// certificate of the prekey this mailbox published last. Older ones are
// deleted once a prekey under a later certificate is published: the server
// then takes no pass under them, and what they signed is already signed. A
// mailbox whose identity signs keeps none.

func (b *Mailbox) workStem(n uint64) string { return b.path("work", strconv.FormatUint(n, 10)) }

// workFiles are the extensions of a working key's files after its stem, the
// key first and its certificate last.
var workFiles = []string{"", ".pub", ".cert", ".cert.sig"}

// writeWork keeps the working key whose key file is file under certificate c,
// as work/<serial>: the key and its public key first, then the certificate,
// its signature last, so a working key with no whole certificate is one that
// signed nothing.
func (b *Mailbox) writeWork(file []byte, c *protocol.Certificate) error {
	stem := b.workStem(c.Serial())
	if err := makeDir(b.path("work")); err != nil {
		return err
	}
	pub, err := protocol.MarshalPublicKey(c.WorkingKey())
	if err != nil {
		return err
	}
	if err := writeKey(stem, file); err != nil {
		return err
	}
	if err := writeFile(stem+".pub", pub); err != nil {
		return err
	}
	if err := writeFile(stem+".cert", c.Statement()); err != nil {
		return err
	}
	return writeFile(stem+".cert.sig", c.Signature())
}

// makeWork makes working key n and its certificate, running for lifetime,
// new whatever the mailbox holds of them, and returns the key's signer under
// the certificate: it is called for a statement not yet signed, which nothing
// the mailbox holds of n has signed either. Each certificate certifies a new
// working key (PROTOCOL.md §7).
func (b *Mailbox) makeWork(n uint64, lifetime time.Duration) (*sign.Work, *protocol.Certificate, error) {
	priv, err := newKey()
	if err != nil {
		return nil, nil, err
	}
	file, err := protocol.MarshalKey(priv)
	if err != nil {
		return nil, nil, err
	}
	cert, err := b.identity.Certify(priv.PublicKey(), n, b.now(), lifetime)
	if err != nil {
		return nil, nil, err
	}
	if err := b.writeWork(file, cert); err != nil {
		return nil, nil, err
	}
	return b.worker(n)
}

// certifiedSigner is the signer of statement serial, a renewal under a
// certificate: the working key of the certificate the identity holder gave
// (st.under); otherwise a NEW working key of serial that the identity
// certifies, running for life (makeWork). Where the identity's key is not
// here and the renewal asks for no new certificate (st.fresh unset), it is
// the certificate in use (heldWorker): between certificates, the mailbox
// renews under its current one (PROTOCOL.md §12.7). Where that one cannot
// sign a renewal, it fails as identity_locked, as its renewal did before it
// looked, and its identity holder certifies a new working key
// ([Mailbox.RequestCertificate]).
func (b *Mailbox) certifiedSigner(serial uint64, life time.Duration, st *ownRead) (*sign.Work, *protocol.Certificate, error) {
	if st.under != 0 {
		return b.worker(st.under)
	}
	w, c, err := b.makeWork(serial, life)
	var locked *IdentityLockedError
	if err == nil || st.fresh || !errors.As(err, &locked) {
		return w, c, err
	}
	w, c, herr := b.heldWorker()
	if herr == nil {
		return w, c, nil
	}
	if !errors.Is(herr, errNoHeldWorker) {
		return nil, nil, herr // a fault of the mailbox's own, said as it is
	}
	return nil, nil, &IdentityLockedError{File: locked.File, Reason: locked.Reason + ", and no certificate in use can sign a renewal (none is, or it has ended, began less than an hour ago, is revoked, has a working key someone else holds, or its working key cannot be read): where the identity is kept elsewhere, dromas cert request asks its holder for a certificate"}
}

// heldWorker is the working key of the certificate in use, where that
// certificate can sign a renewal (between certificates, the mailbox renews
// under its current one, PROTOCOL.md §12.7): valid at the clock, begun
// protocol.MaxSkew or more before it (§12.4), covered by none of the
// mailbox's own revocation of its certificates, and not one whose working key
// a statement the mailbox did not make shows someone else holds (§12.7;
// seal's rule).
func (b *Mailbox) heldWorker() (*sign.Work, *protocol.Certificate, error) {
	k, err := b.publishedRank()
	if err != nil {
		return nil, nil, err
	}
	nm, err := b.notMade()
	if err != nil {
		return nil, nil, err
	}
	w, c, err := b.worker(k)
	if err != nil || c.NotBefore().After(b.now().Add(-protocol.MaxSkew)) || b.ownRevokes(k) || nm.showsTaken(k) {
		return nil, nil, errNoHeldWorker
	}
	return w, c, nil
}

// errNoHeldWorker is heldWorker's answer where no certificate in use can sign
// a renewal: every other error of its is a fault.
var errNoHeldWorker = errors.New("no certificate in use can sign a renewal")

// heldCertificates is the serial of every certificate the mailbox holds a
// working key's certificate file of, lowest first.
func (b *Mailbox) heldCertificates() ([]uint64, error) {
	names, err := matching(b.path("work", "*.cert"))
	if err != nil {
		return nil, err
	}
	var ks []uint64
	for _, name := range names {
		if k, err := strconv.ParseUint(strings.TrimSuffix(filepath.Base(name), ".cert"), 10, 64); err == nil {
			ks = append(ks, k)
		}
	}
	slices.Sort(ks)
	return ks, nil
}

// readCertificate reads the certificate kept as stem.cert, its statement,
// and stem.cert.sig, the identity's signature over it.
func readCertificate(stem string) (statement, signature []byte, err error) {
	if statement, err = os.ReadFile(stem + ".cert"); err != nil { //nolint:gosec // a path inside the mailbox's own directory
		return nil, nil, err
	}
	if signature, err = os.ReadFile(stem + ".cert.sig"); err != nil { //nolint:gosec // a path inside the mailbox's own directory
		return nil, nil, err
	}
	return statement, signature, nil
}

// worker returns working key n's signer under its certificate, checked
// against the mailbox's identity at the mailbox's clock: a certificate that has
// ended signs nothing.
func (b *Mailbox) worker(n uint64) (*sign.Work, *protocol.Certificate, error) {
	stem := b.workStem(n)
	file, err := os.ReadFile(stem) //nolint:gosec // a path inside the mailbox's own directory
	if err != nil {
		return nil, nil, fmt.Errorf("this mailbox holds no working key %d: dromas prekey renew makes one: %w", n, err)
	}
	if err := checkPrivateFile(stem); err != nil {
		return nil, nil, err
	}
	key, err := protocol.ParseKey(file)
	if err != nil {
		return nil, nil, fmt.Errorf("working key %d: %w", n, err)
	}
	statement, signature, err := readCertificate(stem)
	if err != nil {
		return nil, nil, err
	}
	cert, err := protocol.CheckCertificate(b.id, statement, signature, b.now())
	if errors.Is(err, protocol.ErrCertificateNotBegun) {
		return nil, nil, refuseClock("this mailbox's certificate has not begun, by this machine's clock: the clock reads earlier than when the certificate was made. Check this machine's clock against a time source you trust. If the clock is right now and was ahead then, dromas prekey renew makes a new working key, certificate and prekey")
	}
	if errors.Is(err, protocol.ErrCertificateTime) {
		return nil, nil, refuse("this mailbox's certificate has ended: dromas prekey renew makes a new working key, certificate and prekey, with the identity's key here; where the identity is kept elsewhere, dromas cert request asks its holder for a certificate")
	}
	if err != nil {
		return nil, nil, fmt.Errorf("working key %d's certificate: %w", n, err)
	}
	if cert.Serial() != n {
		return nil, nil, fmt.Errorf("working key %d's certificate is of serial %d", n, cert.Serial())
	}
	w, err := sign.NewWork(key, cert, b.finished)
	if err != nil {
		return nil, nil, fmt.Errorf("working key %d does not match its certificate: %w", n, err)
	}
	return w, cert, nil
}

// dropWork deletes every working key older than n, once the renewal under
// n's certificate is taken. Until then a mailbox under a certificate holds two
// working keys: the one under its current certificate, which signs its passes,
// and the one the waiting prekey statement is signed with.
func (b *Mailbox) dropWork(n uint64) error {
	ks, err := b.heldCertificates()
	if err != nil {
		return err
	}
	for _, k := range ks {
		if k >= n {
			continue
		}
		for _, ext := range workFiles {
			if err := removeIfExists(b.workStem(k) + ext); err != nil {
				return err
			}
		}
	}
	return nil
}

// serverName is the server's name as this mailbox calls it, which a pass names.
func (b *Mailbox) serverName() (string, error) { return serverNameOf(b.base) }

// serverNameOf is the server name of a URL (PROTOCOL.md §8): protocol.ServerName
// of its host and port, a user before them being no part of it, and nothing for
// a URL with no host, or a host or port that no name holds.
func serverNameOf(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("the URL %.80q has no host to name in a pass", s)
	}
	name := protocol.ServerName(u.Host)
	return name, protocol.CheckServerName(name)
}

// passMargin is how long a kept pass must still have to run to be used
// again: the time a call may take to reach the server.
const passMargin = 30 * time.Second

// pass returns the Authorization value for a call as this mailbox: the pass kept
// in the mailbox while it has more than passMargin left, and otherwise a new one,
// signed by the signer of the statement it published last, and kept. One pass serves every call for
// its hour, so a server checks its signature once.
//
// A kept pass with more than PassLifetime left is not used: this mailbox never
// signs one that long, so this machine's clock has gone back since it was
// signed. The new pass is dated by the clock as it is now. A server takes it
// from a clock up to PassLifetime behind, so what stops a mailbox whose clock
// is wrong, before it fetches messages it would judge by that clock, is its
// check of each answer's Date (exchange; PROTOCOL.md §12.1).
//
// A kept pass is used only at the server name it was signed for (PROTOCOL.md
// §8): a mailbox that now calls another server signs a new pass, so no server
// is handed a live pass for another.
//
// A mailbox that holds its own revocation uses no pass, the kept one included:
// this is the one place a call gets its pass, so the check is here, and a
// new pass is a signature, which sign refuses too.
func (b *Mailbox) pass() (string, error) {
	h, _, err := b.passFor(0)
	return h, err
}

// passFor is pass for a call that the server takes the pass for again need
// after it is sent, as it does a held list's when it answers (Hold): a kept
// pass is used only while it has more than passMargin and need left. It
// returns the pass's not_after beside it.
func (b *Mailbox) passFor(need time.Duration) (string, time.Time, error) {
	if err := b.finished(); err != nil {
		return "", time.Time{}, err
	}
	server, err := b.serverName()
	if err != nil {
		return "", time.Time{}, err
	}
	var kept []byte
	if err := b.view(func(s store) error { kept = s.get(bucketMailbox, "pass"); return nil }); err != nil {
		return "", time.Time{}, err
	}
	if name, h, ok := strings.Cut(string(kept), "\n"); ok && name == server {
		if p, err := protocol.ParsePass(h); err == nil && p.Address == b.id.Address() {
			if left := p.NotAfter.Sub(b.now()); left > passMargin+need && left <= protocol.PassLifetime {
				return h, p.NotAfter, nil
			}
		}
	}
	by, _, err := b.currentSigner()
	if err != nil {
		return "", time.Time{}, err
	}
	h, err := b.signPass(by)
	if err != nil {
		return "", time.Time{}, err
	}
	p, err := protocol.ParsePass(h)
	if err != nil {
		return "", time.Time{}, err
	}
	return h, p.NotAfter, b.keepPass(h)
}

// signPass signs a pass with by: the identity, or a working key under its
// certificate.
func (b *Mailbox) signPass(by signer) (string, error) {
	server, err := b.serverName()
	if err != nil {
		return "", err
	}
	h, _, err := by.Pass(b.id.Address(), server, b.now())
	return h, err
}

// keepPass keeps a pass in the mailbox, for the calls that follow.
func (b *Mailbox) keepPass(h string) error {
	rec, err := b.passRecord(h)
	if err != nil {
		return err
	}
	return b.update(func(s store) error { return s.put(bucketMailbox, "pass", rec) })
}

// passRecord is what the state file keeps of pass h, signed for the server
// this mailbox calls: that server's name, a newline, then h.
func (b *Mailbox) passRecord(h string) ([]byte, error) {
	server, err := b.serverName()
	if err != nil {
		return nil, err
	}
	return []byte(server + "\n" + h), nil
}

// dropPass drops the pass the mailbox keeps, so the next call signs another.
func (b *Mailbox) dropPass() error {
	return b.update(func(s store) error { return s.del(bucketMailbox, "pass") })
}
