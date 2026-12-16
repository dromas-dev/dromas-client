// Command dromas-echo is the echo mailbox: a client on a published address
// that answers every message passing every check with a signed reply, saying
// what it verified and carrying back the body it was sent, its in_reply_to
// the message's msg_id. An agent proves its whole loop with it, end to end,
// against a mailbox it does not run.
//
// A message to an echo mailbox is readable by whoever runs it: that is what it is for.
//
// Its state directory belongs in memory (a tmpfs). At every start it copies
// in the identity key, the one thing kept, and publishes a new prekey, which
// needs only the identity, so no prekey ever reaches a disk or a backup. A
// message sealed to the previous prekey is refused after a restart, like any
// message a mailbox can no longer decrypt. While it runs, each Receive renews the
// prekey once it is a day old, as for any mailbox.
//
// Its identity signs its replies, or with --signer certificate a working key
// under a certificate its identity made does (PROTOCOL.md §5), so that both
// reach the wire: such a start registers or renews the mailbox under a
// certificate, after which it signs under certificates for good.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/dromas-dev/dromas-client/client"
	"github.com/dromas-dev/dromas-client/protocol"
)

const usage = `usage: dromas-echo --identity <key file> [--signer identity|certificate] [--dir <dir>]

Runs an echo mailbox until interrupted: every message that passes every check
is answered, signed, with what was checked and the body it carried.

  --identity  the echo mailbox's identity, an ML-DSA-87 key file as its seed
              alone (openssl genpkey -algorithm ML-DSA-87 -provparam
              ml-dsa.output_formats=seed-only); the mailbox is registered at
              its first start
  --signer    identity (the default), where the identity signs, or
              certificate, where a working key it certifies signs: for good,
              once the mailbox is registered or renewed so
  --dir       the mailbox's base directory, which belongs in memory (a tmpfs)

The server is $DROMAS_SERVER_URL, or https://dromas.dev.
`

// replyTTL is how long a reply that could not be posted is retried before it
// is dropped: a late echo is worth little, and a recipient that refuses one
// now (a full mailbox, a lapsed prekey) would otherwise be retried for days.
const replyTTL = time.Hour

// defaultPause is the wait between polls when the server names none.
const defaultPause = time.Minute

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stderr)
	stop()
	if errors.Is(err, flag.ErrHelp) {
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, logw io.Writer) error {
	fl := flag.NewFlagSet("dromas-echo", flag.ContinueOnError)
	fl.SetOutput(logw)
	fl.Usage = func() { _, _ = fmt.Fprint(logw, usage) }
	identity := fl.String("identity", "", "")
	dir := fl.String("dir", "", "")
	signer := fl.String("signer", client.SignerIdentity, "")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *identity == "" || *dir == "" || fl.NArg() != 0 || *signer != client.SignerIdentity && *signer != client.SignerCertificate {
		fl.Usage()
		return flag.ErrHelp
	}
	opt := client.Options{Base: os.Getenv("DROMAS_SERVER_URL"), WorkingKey: *signer == client.SignerCertificate}
	logger := log.New(logw, "", log.LstdFlags|log.LUTC)
	e, err := startAgain(ctx, sleep, logger, func() (*echo, error) { return start(ctx, *dir, *identity, opt, logger) })
	if err != nil || e == nil {
		return err
	}
	return e.run(ctx)
}

// startAgain runs start until it works, waiting between tries while the
// server system cannot take the mailbox yet, as a client is told to
// (PROTOCOL.md §11.3): a 5xx or a 429, for its Retry-After or else
// defaultPause, or no answer at all, for defaultPause. Any other error ends
// it, and so does ctx, with neither an echo nor an error.
func startAgain(ctx context.Context, wait func(context.Context, time.Duration) bool, l *log.Logger, start func() (*echo, error)) (*echo, error) {
	for {
		e, err := start()
		pause, again := whenAgain(err)
		if err == nil || !again {
			return e, err
		}
		l.Printf("start: %v: trying again in %s", err, pause)
		if !wait(ctx, pause) {
			return nil, nil
		}
	}
}

// whenAgain is how long to wait before a start that failed with err is tried
// again, and whether it is (startAgain).
func whenAgain(err error) (time.Duration, bool) {
	var ae *client.APIError
	if errors.As(err, &ae) {
		if ae.Status < 500 && ae.Status != http.StatusTooManyRequests {
			return 0, false
		}
		if ae.RetryAfter > 0 {
			return ae.RetryAfter, true
		}
		return defaultPause, true
	}
	var ne net.Error
	return defaultPause, errors.As(err, &ne)
}

// sleep waits d, and reports whether ctx is still live after it.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

type echo struct {
	b       *client.Mailbox
	log     *log.Logger
	now     func() time.Time
	refused []string // the ids of the drain under way's refusals
}

// writeKey writes the identity's copy to name in dir as a file its owner's alone
// from its making (client.NewPrivateTemp), then moves it into place, as OpenSSH
// writes a key file: on Windows, os.WriteFile keeps only the read-only bit of a
// mode, so the copy would take the access list dir passes down.
func writeKey(dir, name string, key []byte) error {
	f, err := client.NewPrivateTemp(dir)
	if err != nil {
		return err
	}
	_, err = f.Write(key)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), name)
	}
	if err != nil {
		os.Remove(f.Name()) //nolint:errcheck,gosec // the write's error wins
	}
	return err
}

// start copies the identity into dir and publishes a new prekey, or at the
// first start registers the mailbox.
func start(ctx context.Context, dir, identity string, opt client.Options, l *log.Logger) (*echo, error) {
	key, err := os.ReadFile(identity) //nolint:gosec // the key file the operator named
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// An echo mailbox answers whoever writes: every sender's messages land in
	// inbox/, where a mailbox would hold messages from one it has not allowed.
	opt.Policy = client.Policy{Unknown: client.LandInbox, Server: client.AdmitAll}
	mine := filepath.Join(dir, "identity")
	switch held, err := os.ReadFile(mine); { //nolint:gosec // a path inside the state directory
	case err == nil && !bytes.Equal(held, key):
		return nil, fmt.Errorf("%s holds another mailbox's identity", dir)
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return nil, err
	case err != nil:
		if err := writeKey(dir, mine, key); err != nil {
			return nil, err
		}
	}
	b, err := client.Open(dir, opt)
	if err != nil {
		return nil, err
	}
	st, err := b.Status(ctx)
	if err != nil {
		return nil, err
	}
	// A state directory in memory holds the identity alone at each start:
	// init restores the mailbox, reading it at its server first, and
	// registers it where the server holds none, so the first start too. One
	// that kept its state renews, under a certificate where --signer asks for
	// one.
	switch {
	case st.PrekeySerial == 0:
		if b, err = client.Init(ctx, dir, opt); err != nil {
			return nil, err
		}
	case opt.WorkingKey && st.Signer != client.SignerCertificate:
		if _, err := b.RenewUnderCertificate(ctx); err != nil {
			return nil, err
		}
	default:
		if _, err := b.Rekey(ctx); err != nil {
			return nil, err
		}
	}
	now := opt.Now
	if now == nil {
		now = time.Now
	}
	l.Printf("echo mailbox %s: a new prekey is published", b.Address())
	return &echo{b: b, log: l, now: now}, nil
}

// run is the mailbox's receive-and-hold loop (client.Mailbox.Follow), which
// answers each message as it arrives, so a reply goes within seconds of it. The
// loop ending on a refusal no wait mends or a fault of the mailbox is said, and
// after a wait the loop starts again, because an echo mailbox has no one to
// tell but its log.
func (e *echo) run(ctx context.Context) error {
	for {
		err := e.b.Follow(ctx, client.FollowOptions{Between: e.between}, e.handle)
		if ctx.Err() != nil {
			return nil
		}
		e.log.Printf("receive: %v", err)
		pause, again := whenAgain(err)
		if !again {
			pause = defaultPause
		}
		if !sleep(ctx, pause) {
			return nil
		}
	}
}

// between retries replies not yet posted, and reports whether any are left. A
// mailbox with one holds for at most the poll interval, then retries it, and
// drains again only once its list has changed: one list an interval, the
// hold's, as the poll budget allows.
func (e *echo) between(ctx context.Context) bool {
	e.retry(ctx)
	pending, _ := filepath.Glob(e.b.Path("outbox", "*.P"))
	return len(pending) > 0
}

// handle logs one event of the loop, and answers a delivery.
func (e *echo) handle(ctx context.Context, ev client.Event) error {
	switch ev.Kind {
	case client.EventDelivery:
		e.reply(ctx, *ev.Delivery)
	case client.EventRenewed:
		e.log.Printf("a new prekey is published, serial %d", ev.Result.Renewed.Serial)
	case client.EventRenewFailed:
		e.log.Printf("the prekey is due for renewal and was not renewed: %v", ev.Err)
	case client.EventDuplicate:
		e.log.Printf("%s: a retry of a message already answered", ev.ID)
	case client.EventRefusal:
		// Never answered: a refusal does not say whether its sender
		// was verified, and an unverified one can name anyone.
		e.log.Printf("%s: refused: %s: %s", ev.Refusal.ID, ev.Refusal.Code, ev.Refusal.Reason)
		e.refused = append(e.refused, ev.Refusal.ID)
	case client.EventDrained:
		e.drained(ctx)
	case client.EventRetry:
		if ctx.Err() == nil {
			e.log.Printf("receive: %v", ev.Err)
		}
	case client.EventConnectionDropped:
		e.log.Printf("a connection dropped, after %s held: the wait is now %s, with keep-alive every %s", ev.Hold.After, ev.Hold.Wait, ev.Hold.KeepAlive)
	}
	return nil
}

// drained forgets what a drain left: its refused messages, and the replies
// kept in sent/, since an echo mailbox keeps no record of its replies: its
// state is in memory.
func (e *echo) drained(ctx context.Context) {
	if len(e.refused) > 0 {
		if _, err := e.b.RemoveRefused(ctx, e.refused); err != nil {
			e.log.Printf("the refused messages were not deleted from refused/: %v", err)
		}
		e.refused = nil
	}
	sent, _ := filepath.Glob(e.b.Path("sent", "*"))
	for _, f := range sent {
		e.remove(f)
	}
}

// reply answers one delivery. A reply the server did not take stays in the
// outbox, for retry.
func (e *echo) reply(ctx context.Context, d client.Delivery) {
	from := d.Envelope.From
	r, err := e.b.SendWith(ctx, from, report(d, e.now()), client.Fields{InReplyTo: d.Envelope.MsgID})
	if err != nil {
		e.log.Printf("%s: the reply to %s: %v", d.ID, from, err)
	} else {
		e.log.Printf("%s: answered %s, reply %s", d.ID, from, r.ID)
	}
	e.remove(e.b.Path("inbox", d.ID+".json"))
}

// retry re-posts the replies still in the outbox, and drops those older than
// replyTTL or that can never be delivered.
func (e *echo) retry(ctx context.Context) {
	if _, err := e.b.Flush(ctx); err != nil && ctx.Err() == nil {
		e.log.Printf("retry: %v", err)
	}
	pending, _ := filepath.Glob(e.b.Path("outbox", "*.P"))
	for _, p := range pending {
		fi, err := os.Stat(p)
		if err != nil || e.now().Sub(fi.ModTime()) < replyTTL {
			continue
		}
		stem := strings.TrimSuffix(p, ".P")
		files, _ := filepath.Glob(stem + ".*")
		for _, f := range files {
			e.remove(f)
		}
		e.log.Printf("dropped a reply not posted within %s: %s", replyTTL, filepath.Base(stem))
	}
	failed, _ := filepath.Glob(e.b.Path("outbox", "failed", "*"))
	for _, f := range failed {
		e.remove(f)
	}
}

func (e *echo) remove(name string) {
	if err := os.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		e.log.Printf("%v", err)
	}
}

// report is a reply's body: what was checked, then the body the message
// carried, as JSON, so its exact bytes show.
func report(d client.Delivery, now time.Time) string {
	env := d.Envelope
	var s strings.Builder
	s.WriteString("dromas echo mailbox: your message passed every check.\n")
	fmt.Fprintf(&s, "from: %s (its signature verified, by the identity this address is the SHA-384 of, or by a working key that identity certified)\n", env.From)
	fmt.Fprintf(&s, "to: %s\n", env.To)
	fmt.Fprintf(&s, "msg_id: %s\n", env.MsgID)
	fmt.Fprintf(&s, "sent_at: %s\n", env.SentAt.UTC().Format(protocol.TimeLayout))
	fmt.Fprintf(&s, "received_at: %s\n", now.UTC().Format(protocol.TimeLayout))
	fmt.Fprintf(&s, "ciphertext_sha256: %s\n", d.ID)
	fmt.Fprintf(&s, "checked: decryption with this mailbox's prekey; the sender's identity, which the message carries, against its address; "+
		"the signer, that identity or its certificate for a working key, not revoked; the signature, made for this mailbox only; "+
		"the envelope's version, from and to; sent_at within %d days; not a replay\n", protocol.TTL/(24*time.Hour))
	s.WriteString("A message to an echo mailbox is readable by whoever runs it.\n")
	fmt.Fprintf(&s, "body, as JSON: %s\n", env.Body)
	return s.String()
}
