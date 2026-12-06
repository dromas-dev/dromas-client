package client_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dromas-dev/dromas-client/client"
	"github.com/dromas-dev/dromas-client/internal/fakeserver"
	"github.com/dromas-dev/dromas-client/internal/forge"
	"github.com/dromas-dev/dromas-client/protocol"
)

// These tests give a mailbox a clock of its own, set apart from the server's.
// Every other test here shares one clock between the two, and so cannot see
// a check that a second of difference fails (PROTOCOL.md §3.4).

// skewed returns the options of a mailbox whose clock is *off from the server's.
func (e *env) skewed(off *time.Duration) client.Options {
	o := e.opts()
	o.Now = func() time.Time { return e.clock.Now().Add(*off) }
	return o
}

// A mailbox whose clock differs from the server's by PassSkew or less, either
// way, the most its check of the server's Date lets it run at (PROTOCOL.md
// §12.1), works in full, with mailboxes made that same moment: it registers, a
// message under a certificate just made reaches it and is delivered, its own
// message is delivered, and it renews.
func TestAMailboxWhoseClockIsWithinFiveMinutesOfTheServersWorksInFull(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("long: -short skips it; scripts/check.sh full and CI run it")
	}
	ctx := context.Background()
	for _, off := range []time.Duration{-protocol.PassSkew, -2 * time.Minute, -time.Second, time.Second, 30 * time.Second, 3 * time.Minute, protocol.PassSkew} {
		e := newEnv(t)
		b, err := client.Init(ctx, t.TempDir(), e.skewed(&off))
		if err != nil {
			t.Errorf("a clock %v off: init: %v", off, err)
			continue
		}
		fresh := e.mailbox() // made this moment, on the server's clock: no certificate is newer
		if _, err := fresh.Send(ctx, b.Address(), "under a certificate made this moment"); err != nil {
			t.Errorf("a clock %v off: a message to it: %v", off, err)
		}
		if res, err := b.Receive(ctx); err != nil || len(res.Delivered) != 1 || len(res.Refused) != 0 {
			t.Errorf("a clock %v off: it reads: %+v, %v", off, res, err)
		}
		if _, err := b.Send(ctx, fresh.Address(), "from the mailbox whose clock is off"); err != nil {
			t.Errorf("a clock %v off: it sends: %v", off, err)
		}
		if res, err := fresh.Receive(ctx); err != nil || len(res.Delivered) != 1 || len(res.Refused) != 0 {
			t.Errorf("a clock %v off: its message is read: %+v, %v", off, res, err)
		}
		if _, err := b.Rekey(ctx); err != nil {
			t.Errorf("a clock %v off: it renews: %v", off, err)
		}
	}
}

// The two mailboxes at the far edges of what a client runs at, 5 minutes fast
// and 5 slow, are 10 minutes apart, and still exchange messages under
// certificates made that moment: the hour every maker leaves is wider than
// that window.
func TestTheTwoClocksFurthestApart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t)
	fast, slow := protocol.PassSkew, -protocol.PassSkew
	f, err := client.Init(ctx, t.TempDir(), e.skewed(&fast))
	if err != nil {
		t.Fatal(err)
	}
	s, err := client.Init(ctx, t.TempDir(), e.skewed(&slow))
	if err != nil {
		t.Fatal(err)
	}
	send(t, f, s, "from the fast mailbox to the slow one")
	send(t, s, f, "from the slow mailbox to the fast one")
	for _, b := range []*client.Mailbox{f, s} {
		if res, err := b.Receive(ctx); err != nil || len(res.Delivered) != 1 || len(res.Refused) != 0 {
			t.Errorf("%+v, %v", res, err)
		}
	}
}

// Further off than that, either way, the mailbox stops at the first answer
// its server dates, by its own check of that Date (PROTOCOL.md §12.1): before
// the server's pass check, which takes a new pass from a clock up to an hour
// slow, and before the certificate check, which refuses one more than an hour
// fast. The refusal is the client's own sentence: the date on the server's
// answer, what this machine's clock reads, and where to set the clock from,
// which is never the server.
func TestAMailboxWhoseClockIsTooFarOffIsToldSo(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, c := range []struct {
		off  time.Duration
		says string
	}{
		{-(5*time.Minute + time.Second), "5m1s behind that"},
		{-50 * time.Minute, "50m0s behind that"},
		{-3 * time.Hour, "3h0m0s behind that"},
		{5*time.Minute + time.Second, "5m1s ahead of that"},
		{51 * time.Minute, "51m0s ahead of that"},
		{61 * time.Minute, "1h1m0s ahead of that"},
	} {
		e := newEnv(t)
		off, dir := c.off, t.TempDir()
		_, err := client.Init(ctx, dir, e.skewed(&off))
		if !stoppedByTheDate(err) || !client.Fatal(err) || !strings.Contains(err.Error(), c.says) ||
			!strings.Contains(err.Error(), "Set this machine's clock from a time source you trust, not from the server") {
			t.Errorf("a clock %v off: init: %v", c.off, err)
			continue
		}
		// The clock set right, the same mailbox registers. What the refused
		// attempt left is used again, or, where its certificate has not
		// begun by the clock as it now is, made again.
		off = 0
		if _, err := client.Init(ctx, dir, e.skewed(&off)); err != nil {
			t.Errorf("a clock %v off, then set right: init: %v", c.off, err)
		}
	}
}

// stoppedByTheDate reports whether err is the client's own refusal of an
// answer its server dated more than protocol.PassSkew from its clock.
func stoppedByTheDate(err error) bool {
	var re *client.RefusedError
	return errors.As(err, &re) && client.Code(err) == "" &&
		strings.Contains(err.Error(), "This client stops when its clock and its server's differ by more than 5 minutes, either way")
}

// undated is a ResponseWriter whose answers carry no Date: net/http writes
// none where the header names it with no value.
type undated struct{ http.ResponseWriter }

func (w undated) WriteHeader(code int) {
	w.Header()["Date"] = nil
	w.ResponseWriter.WriteHeader(code)
}

func (w undated) Write(p []byte) (int, error) {
	w.Header()["Date"] = nil
	return w.ResponseWriter.Write(p)
}

// noDate has every answer of e's server carry no Date, as an origin server
// with no clock answers (RFC 9110 §6.6.1).
func noDate(e *env) {
	e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) { next.ServeHTTP(undated{w}, r) })
}

// answered is a ResponseWriter that records the status of its answer.
type answered struct {
	http.ResponseWriter
	status *int
}

func (w answered) WriteHeader(code int) {
	*w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// The client checks the Date of every answer against its own clock, before it
// uses anything of the answer, and stops when the two differ by more than
// PassSkew, either way (PROTOCOL.md §12.1): a second over stops it, fast or
// slow, and PassSkew itself and a second under do not. The clock is compared to
// the second a Date is written in: half a second past PassSkew fast is PassSkew,
// and half a second past it slow is a second over. The server takes each of
// these calls: the stop is the client's.
func TestAnAnswerDatedMoreThan5MinutesOffStopsTheCall(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, c := range []struct {
		off  time.Duration
		stop bool
	}{
		{protocol.PassSkew + time.Second, true},
		{-(protocol.PassSkew + time.Second), true},
		{protocol.PassSkew, false},
		{-protocol.PassSkew, false},
		{protocol.PassSkew - time.Second, false},
		{-(protocol.PassSkew - time.Second), false},
		{protocol.PassSkew + 500*time.Millisecond, false},
		{-(protocol.PassSkew + 500*time.Millisecond), true},
	} {
		e := newEnv(t)
		var off time.Duration
		b, err := client.Init(ctx, t.TempDir(), e.skewed(&off))
		if err != nil {
			t.Fatal(err)
		}
		send(t, e.mailbox(), b, "waits for the mailbox")
		status := 0
		e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/messages") {
				status = http.StatusOK
				next.ServeHTTP(answered{w, &status}, r)
				return
			}
			next.ServeHTTP(w, r)
		})
		off = c.off
		res, err := b.Receive(ctx)
		if status == 0 || status >= 400 {
			t.Errorf("a clock %v off: the server answered the list %d: the test does not reach the case", c.off, status)
			continue
		}
		if !c.stop {
			if err != nil || len(res.Delivered) != 1 {
				t.Errorf("a clock %v off: %+v, %v", c.off, res, err)
			}
			continue
		}
		if !stoppedByTheDate(err) || !client.Fatal(err) || (res != nil && len(res.Delivered)+len(res.Refused) != 0) {
			t.Errorf("a clock %v off: %+v, %v", c.off, res, err)
		}
		if e.srv.Count(b.Address()) != 1 {
			t.Errorf("a clock %v off: the message did not stay on the server", c.off)
		}
		// Control: the clock set right, the message is delivered.
		off = 0
		if res := receive(t, b); len(res.Delivered) != 1 {
			t.Errorf("a clock %v off, then set right: %+v", c.off, res)
		}
	}
}

// A 304, and a held list's answer, are answers like any other: dated more than
// PassSkew off, each stops the call (PROTOCOL.md §12.1). A list that the server
// holds while its own clock moves on is dated when it is answered (PROTOCOL.md
// §11.2), so a held answer to a mailbox whose clock is right is taken.
func TestA304AndAHeldListDatedOffStopTheCall(t *testing.T) {
	t.Run("a 304", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		var off time.Duration
		b, err := client.Init(context.Background(), t.TempDir(), e.skewed(&off))
		if err != nil {
			t.Fatal(err)
		}
		receive(t, b) // its tag kept
		status := 0
		e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/messages") {
				next.ServeHTTP(answered{w, &status}, r)
				return
			}
			next.ServeHTTP(w, r)
		})
		off = 6 * time.Minute
		if _, err := b.Receive(context.Background()); !stoppedByTheDate(err) || status != http.StatusNotModified {
			t.Fatalf("a 304 dated 6 minutes off: %d, %v", status, err)
		}
	})
	for _, c := range []struct {
		off   time.Duration // the mailbox's clock, from the server's
		moves time.Duration // how far both clocks move while the server holds the list
		stop  bool
	}{{6 * time.Minute, 0, true}, {0, 6 * time.Minute, false}} {
		t.Run(fmt.Sprintf("a held list, the mailbox %v off, the clocks moving %v", c.off, c.moves), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := newMemEnv(t)
				var off time.Duration
				b := e.made(e.skewed(&off))
				a := e.mailbox()
				receive(t, b) // an empty mailbox: its tag kept
				off = c.off
				ended := make(chan error, 1)
				go func() { _, err := b.Hold(context.Background(), time.Hour); ended <- err }()
				time.Sleep(time.Minute)
				synctest.Wait()
				select {
				case err := <-ended:
					t.Fatalf("answered before anything changed: %v", err)
				default:
				}
				e.clock.Add(c.moves)
				send(t, a, b, "wakes the held list")
				if err := <-ended; stoppedByTheDate(err) != c.stop || (!c.stop && err != nil) {
					t.Fatalf("%v", err)
				}
			})
		})
	}
}

// A refusal dated more than PassSkew off is no answer: its code is never read
// (PROTOCOL.md §12.1). A pass_expired leaves the kept pass in place and signs
// no other; a mailbox_not_found starts no renewal; a mailbox_revoked starts no
// read of the mailbox to prove it (proved). Nothing more is asked after the
// stopped call, and with the clock right the kept pass serves the next call.
func TestARefusalDatedOffIsNoAnswer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, code := range []protocol.Code{protocol.CodePassExpired, protocol.CodeMailboxNotFound, protocol.CodeMailboxRevoked} {
		e := newEnv(t)
		var off time.Duration
		b, err := client.Init(ctx, t.TempDir(), e.skewed(&off))
		if err != nil {
			t.Fatal(err)
		}
		var passes []string
		refuse := false
		e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/messages") {
				passes = append(passes, r.Header.Get("Authorization"))
				if refuse {
					forge.Refuse(w, code)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
		receive(t, b) // the pass it keeps
		refuse, off = true, 6*time.Minute
		asked := len(e.srv.Requests())
		if _, err := b.Receive(ctx); !stoppedByTheDate(err) {
			t.Errorf("%s dated 6 minutes off: %v", code, err)
		}
		if after := e.srv.Requests()[asked:]; len(after) != 1 {
			t.Errorf("%s dated 6 minutes off: asked %d calls, want the one list: %+v", code, len(after), after)
		}
		refuse, off = false, 0
		receive(t, b)
		if len(passes) != 3 || passes[1] != passes[0] || passes[2] != passes[0] {
			t.Errorf("%s dated 6 minutes off: the kept pass was not the one each list carried", code)
		}
	}
}

// An answer with no Date, or with one that is no HTTP-date, is not checked
// (PROTOCOL.md §12.1): a mailbox 30 minutes slow, which its server's pass check
// takes, drains. Control: the same answers dated stop it.
func TestAnAnswerWithNoDateIsNotChecked(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, date := range map[string]func(http.ResponseWriter) http.ResponseWriter{
		"no Date":          func(w http.ResponseWriter) http.ResponseWriter { return undated{w} },
		"not an HTTP-date": func(w http.ResponseWriter) http.ResponseWriter { return redated{w, "yesterday"} },
		"control: dated":   func(w http.ResponseWriter) http.ResponseWriter { return w },
	} {
		e := newEnv(t)
		var off time.Duration
		b, err := client.Init(ctx, t.TempDir(), e.skewed(&off))
		if err != nil {
			t.Fatal(err)
		}
		send(t, e.mailbox(), b, "waits for the mailbox")
		e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) { next.ServeHTTP(date(w), r) })
		off = -30 * time.Minute
		res, err := b.Receive(ctx)
		if name == "control: dated" {
			if !stoppedByTheDate(err) {
				t.Errorf("%s: %+v, %v", name, res, err)
			}
			continue
		}
		if err != nil || len(res.Delivered) != 1 {
			t.Errorf("%s: %+v, %v", name, res, err)
		}
	}
}

// redated is a ResponseWriter whose answers carry the Date v.
type redated struct {
	http.ResponseWriter
	v string
}

func (w redated) WriteHeader(code int) {
	w.Header().Set("Date", w.v)
	w.ResponseWriter.WriteHeader(code)
}

func (w redated) Write(p []byte) (int, error) {
	w.Header().Set("Date", w.v)
	return w.ResponseWriter.Write(p)
}

// The check is made at every answer, not only when a pass is signed: a
// mailbox signs a pass with its clock right, and its clock then steps more
// than PassSkew, either way, while that kept pass still has most of its hour.
// The next call carries the kept pass, the server takes it, and the call stops
// at the answer's Date (PROTOCOL.md §12.1, §15.7).
func TestAClockThatStepsWhileAKeptPassRunsIsStoppedAtItsNextCall(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, step := range []time.Duration{6 * time.Minute, -6 * time.Minute} {
		e := newEnv(t)
		var off time.Duration
		b, err := client.Init(ctx, t.TempDir(), e.skewed(&off))
		if err != nil {
			t.Fatal(err)
		}
		var passes []string
		status := 0
		e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/messages") {
				passes = append(passes, r.Header.Get("Authorization"))
				status = http.StatusOK
				next.ServeHTTP(answered{w, &status}, r)
				return
			}
			next.ServeHTTP(w, r)
		})
		receive(t, b) // signs the pass it keeps, by the clock right
		e.clock.Add(10 * time.Minute)
		off = step
		res, err := b.Receive(ctx)
		if !stoppedByTheDate(err) || (res != nil && len(res.Delivered)+len(res.Refused) != 0) {
			t.Errorf("the clock stepped %v: %+v, %v", step, res, err)
		}
		if len(passes) != 2 || passes[1] != passes[0] || status == 0 || status >= 400 {
			t.Errorf("the clock stepped %v: the second list carried the kept pass %v, and the server answered it %d: the test does not reach the case", step, len(passes) == 2 && passes[1] == passes[0], status)
		}
		// Control: the clock set right, the same kept pass serves the next call.
		off = 0
		receive(t, b)
		if len(passes) != 3 || passes[2] != passes[0] {
			t.Errorf("the clock stepped %v, then set right: another pass", step)
		}
	}
}

// The date on an answer is the server's word. The client sets it beside its
// own clock only when a pass was refused for its time, says whose word it
// is, and sends its reader to a time source of their own: a clock set by a
// server's lie would make an ended certificate valid again.
func TestTheDateOnAnAnswerIsNeverAnOrder(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 10, 13, 12, 0, 0, 0, time.UTC)
	lie := now.Add(-40 * 24 * time.Hour)
	problem := func(code protocol.Code) protocol.Problem { return protocol.Problem{Code: code, Detail: "words"} }
	for _, c := range []struct {
		name string
		err  client.APIError
		want bool
	}{
		{"a pass refused for its time", client.APIError{Status: 401, Problem: problem(protocol.CodePassExpired), Dated: lie, Read: now}, true},
		{"a pass refused for its time, the clocks agreeing", client.APIError{Status: 401, Problem: problem(protocol.CodePassExpired), Dated: now, Read: now}, true},
		{"a pass refused for its time, no Date on the answer", client.APIError{Status: 401, Problem: problem(protocol.CodePassExpired)}, false},
		{"a rate limit, dated 40 days back", client.APIError{Status: 429, Problem: problem(protocol.CodeRateLimited), Dated: lie, Read: now}, false},
		{"a bad key, dated 40 days back", client.APIError{Status: 400, Problem: problem(protocol.CodeInvalidKey), Dated: lie, Read: now}, false},
		{"another 401, dated 40 days back", client.APIError{Status: 401, Problem: problem(protocol.CodeInvalidPass), Dated: lie, Read: now}, false},
	} {
		s := c.err.Error()
		if got := strings.Contains(s, "the server dates its answer"); got != c.want {
			t.Errorf("%s: %q", c.name, s)
		}
		if strings.Contains(strings.ToLower(s), "set this machine's clock") || strings.Contains(strings.ToLower(s), "set the clock") {
			t.Errorf("%s: the error tells its reader to set the clock: %q", c.name, s)
		}
		if c.want && !strings.Contains(s, "Check this machine's clock against a time source you trust, not against the server") {
			t.Errorf("%s: the sentence does not send its reader to their own time source: %q", c.name, s)
		}
	}
}

// A pass the server refused is never kept, so a clock past what a server
// takes is refused at every call. At a server whose answers carry no Date,
// which the client then does not check (PROTOCOL.md §12.1), a mailbox 10
// minutes fast is refused at its pass, and 6 minutes on, when a pass it signed
// then would end 64 minutes after the server's clock, which a server takes, it
// is refused again: it signs a new pass, by the clock as it is.
func TestARefusedPassIsNeverKept(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t)
	var off time.Duration
	b, err := client.Init(ctx, t.TempDir(), e.skewed(&off))
	if err != nil {
		t.Fatal(err)
	}
	noDate(e)
	e.clock.Add(protocol.PassLifetime) // the pass init kept has run out
	off = 10 * time.Minute
	for _, after := range []time.Duration{0, 6 * time.Minute} {
		e.clock.Add(after)
		if _, err := b.Receive(ctx); client.Code(err) != protocol.CodePassExpired {
			t.Fatalf("a mailbox 10 minutes fast, %v on: %v", after, err)
		}
	}
	// Control: with the clock right, the same mailbox drains.
	off = 0
	receive(t, b)
}

// A mailbox holds a pass the server still takes, and its clock then goes back.
// A message waits for it under a certificate that has not begun by the clock as
// it now reads: its sender's clock is 5 minutes fast, which a client runs at,
// so that certificate starts 55 minutes back. A mailbox that fetched that message
// would refuse it and ack it, and it would be gone. A kept pass with more left
// than it was signed for is not used, and the server takes the pass signed in
// its place, which ends 4 minutes after the server's clock. The mailbox stops
// at the list's answer, by its check of that answer's Date (PROTOCOL.md
// §12.1): it fetches nothing, judges nothing and prunes nothing. The message is
// delivered when the clock is right.
func TestAMailboxWhoseClockGoesBackFetchesNothing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newWorkEnv(t)
	var off time.Duration
	b, err := client.Init(ctx, t.TempDir(), e.skewed(&off))
	if err != nil {
		t.Fatal(err)
	}
	if res := receive(t, b); len(res.Delivered) != 0 { // the pass is in the mailbox now, with an hour to run
		t.Fatal(res)
	}
	fast := 5 * time.Minute
	sender, err := client.Init(ctx, t.TempDir(), e.skewed(&fast))
	if err != nil {
		t.Fatal(err)
	}
	send(t, sender, b, "under a certificate that starts 55 minutes back")

	floor, _ := stateOf(b, "seen-floor")
	status := 0
	e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/messages") {
			status = http.StatusOK
			next.ServeHTTP(answered{w, &status}, r)
			return
		}
		next.ServeHTTP(w, r)
	})
	asked := len(e.srv.Requests())
	off = -56 * time.Minute
	res, err := b.Receive(ctx)
	if !stoppedByTheDate(err) || !strings.Contains(err.Error(), "56m0s behind that") || (res != nil && len(res.Delivered)+len(res.Refused) != 0) {
		t.Fatalf("its clock set back 56 minutes: %+v, %v", res, err)
	}
	if status == 0 || status >= 400 {
		t.Fatalf("the server answered the list %d: the test does not reach the case", status)
	}
	for _, r := range e.srv.Requests()[asked:] {
		if strings.Contains(r.Path, "/messages/") {
			t.Fatalf("it fetched or acked a message: %+v", r)
		}
	}
	if now, _ := stateOf(b, "seen-floor"); string(now) != string(floor) {
		t.Fatalf("it pruned its replay set: %q, then %q", floor, now)
	}
	e.srv.SetMiddle(nil)
	// Control: at that clock the message would be refused, so the stop above is
	// what kept it. The certificate it is signed under has not begun.
	began, cerr := protocol.CertificateBegan(statement(t, sender, numberOf(t, sender), ".txt.sig"))
	if cerr != nil || !began.After(e.clock.Now().Add(off)) {
		t.Fatalf("the sender's certificate began %v, which is not after the reader's clock: the test does not reach the case", began)
	}
	off = 0
	if res := receive(t, b); len(res.Delivered) != 1 || len(res.Refused) != 0 {
		t.Fatalf("on time again: %+v", res)
	}
}

// A registration the server took, whose answer was lost: the mailbox does not
// know it is registered. A message arrives for its first prekey. Its clock then
// reads two hours back, where its first certificate has not begun, and init
// runs again, with the first prekey's key kept. At a server that dates its
// answers, init stops at the first one, by its check of that Date (PROTOCOL.md
// §12.1). At a server whose answers carry no Date, it is refused at its pass,
// and its read of itself there showed the registration the server took, which
// it recorded (noteServed), so with the clock right init has nothing left to
// do. Either way the key stays: the message that waited is still read.
func TestInitNeverDropsAKeyAMessageMayBeWaitingFor(t *testing.T) {
	for _, dated := range []bool{true, false} {
		t.Run(fmt.Sprintf("dated %v", dated), func(t *testing.T) { initNeverDropsAKey(t, dated) })
	}
}

func initNeverDropsAKey(t *testing.T, dated bool) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t)
	var off time.Duration
	dir := t.TempDir()
	lost := false
	e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.Method == http.MethodPut && !strings.Contains(strings.TrimPrefix(r.URL.Path, "/v1/"), "/") && !lost {
			lost = true
			next.ServeHTTP(httptest.NewRecorder(), r) // the server takes it
			http.Error(w, "gateway timeout", http.StatusGatewayTimeout)
			return
		}
		next.ServeHTTP(w, r)
	})
	if _, err := client.Init(ctx, dir, e.skewed(&off)); err == nil || !lost {
		t.Fatalf("the registration's answer was not lost: %v", err)
	}
	e.srv.SetMiddle(nil)
	address, err := protocol.ParseAddress(strings.TrimSpace(string(mustRead(t, filepath.Join(dir, "address")))))
	if err != nil {
		t.Fatal(err)
	}
	keyFile := only(t, filepath.Join(dir, "keys", "prekeys", "*.agekey"))
	key := mustRead(t, keyFile)
	if _, err := e.mailbox().Send(ctx, address, "to the first prekey"); err != nil {
		t.Fatalf("a message to the mailbox the server registered: %v", err)
	}

	off = -2 * time.Hour
	if !dated {
		noDate(e)
	}
	_, err = client.Init(ctx, dir, e.skewed(&off))
	if dated != stoppedByTheDate(err) || dated == (client.Code(err) == protocol.CodePassExpired) {
		t.Fatalf("init two hours back: %v", err)
	}
	e.srv.SetMiddle(nil)
	if got := mustRead(t, keyFile); string(got) != string(key) {
		t.Fatal("init replaced the first prekey's key, which a message was waiting for")
	}
	off = 0
	if _, err := client.Init(ctx, dir, e.skewed(&off)); err != nil {
		t.Fatalf("init with the clock right: %v", err)
	}
	b, err := client.Open(dir, e.skewed(&off))
	if err != nil {
		t.Fatal(err)
	}
	if n := numberOf(t, b); !dated && (n != first(t, keyFile) || servedSerial(t, e, b) != n) {
		t.Fatalf("init recorded %d, where the server took the first prekey, %d", n, first(t, keyFile))
	}
	if res := receive(t, b); len(res.Delivered) != 1 || len(res.Refused) != 0 {
		t.Fatalf("the message that waited for the first prekey: %+v", res)
	}
}

// first is the serial an age key file is for, by its name.
func first(t *testing.T, keyFile string) uint64 {
	t.Helper()
	n, err := strconv.ParseUint(strings.TrimSuffix(filepath.Base(keyFile), ".agekey"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func mustRead(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name) //nolint:gosec // a test's own file
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A mailbox whose clock read 55 minutes ahead made a certificate at init, at a
// server whose answers carry no Date, which the client then does not check
// (PROTOCOL.md §12.1), and the server refused it. Once its clock is right, the next init does not use that
// certificate, which began five minutes before the clock: a reader 5 minutes
// slow, a clock a client runs at, would refuse messages under it as not begun.
// It makes another, by the clock as it is (PROTOCOL.md §12.4).
func TestACertificateKeptFromARefusedAttemptLeavesTheHour(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newWorkEnv(t)
	off, dir := 55*time.Minute, t.TempDir()
	noDate(e)
	if _, err := client.Init(ctx, dir, e.skewed(&off)); client.Code(err) != protocol.CodePassExpired {
		t.Fatalf("init, 55 minutes ahead: %v", err)
	}
	e.srv.SetMiddle(nil)
	off = 0 // the clock is set right
	b, err := client.Init(ctx, dir, e.skewed(&off))
	if err != nil {
		t.Fatal(err)
	}
	slow := -protocol.PassSkew // a clock a client runs at
	r, err := client.Init(ctx, t.TempDir(), e.skewed(&slow))
	if err != nil {
		t.Fatal(err)
	}
	send(t, b, r, "under the certificate the refused attempt left")
	if res, err := r.Receive(ctx); err != nil || len(res.Delivered) != 1 || len(res.Refused) != 0 {
		t.Errorf("%+v, %v", res, err)
	}
}

// The same of a renewal: one made while the clock read 55 minutes ahead, at a
// server whose answers carry no Date, and refused, is not sent again once the
// clock is right. Its number is spent,
// and the renewal is made again at a later one.
func TestARenewalKeptFromARefusedAttemptLeavesTheHour(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newWorkEnv(t)
	var off time.Duration
	b, err := client.Init(ctx, t.TempDir(), e.skewed(&off))
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Add(2 * time.Second)
	off = 55 * time.Minute
	noDate(e)
	if _, err := b.Rekey(ctx); client.Code(err) != protocol.CodePassExpired {
		t.Fatalf("a renewal 55 minutes ahead: %v", err)
	}
	e.srv.SetMiddle(nil)
	off = 0
	if _, err := b.Rekey(ctx); err != nil {
		t.Fatal(err)
	}
	slow := -protocol.PassSkew
	r, err := client.Init(ctx, t.TempDir(), e.skewed(&slow))
	if err != nil {
		t.Fatal(err)
	}
	send(t, b, r, "under the renewal made once the clock was right")
	if res, err := r.Receive(ctx); err != nil || len(res.Delivered) != 1 || len(res.Refused) != 0 {
		t.Errorf("%+v, %v", res, err)
	}
}

// Every prekey, retired or current, goes at the first recv at or past its
// deletion time by the mailbox's own clock, at a server that refuses every
// call too, with a 503 or by refusing every pass: a server cannot keep forward
// secrecy off by refusing the mailbox (PROTOCOL.md §12.4, §15.3). A minute
// before its time each stays. Of the current one only the key goes: its
// statement stays, recv and status read the key as deleted, not lost, and the
// first renewal the server takes makes a new key.
func TestEveryPrekeyGoesByTheMailboxsClockAtAServerThatRefusesEveryCall(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t)
	b := e.mailbox()
	retired := numberOf(t, b)
	e.clock.Add(time.Hour)
	if _, err := b.Rekey(ctx); err != nil {
		t.Fatal(err)
	}
	cur := numberOf(t, b)
	deletion := func(n uint64) time.Time {
		t.Helper()
		notAfter, err := time.Parse(protocol.TimeLayout, strings.Split(string(statement(t, b, n, ".txt")), "\n")[5])
		if err != nil {
			t.Fatal(err)
		}
		return notAfter.Add(protocol.TTL)
	}
	retiredAt, curAt := deletion(retired), deletion(cur)
	e.srv.SetMiddle(func(w http.ResponseWriter, _ *http.Request, _ http.Handler) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	})
	drain := func(at time.Time) {
		t.Helper()
		e.clock.Add(at.Sub(e.clock.Now()))
		if _, err := b.Receive(ctx); err == nil || strings.Contains(err.Error(), "state file records") {
			t.Fatalf("a drain at %s at a server that refuses every call: %v", at.Format(time.DateTime), err)
		}
	}
	drain(retiredAt.Add(-time.Minute))
	if !exists(prekeyFile(b, retired, ".agekey")) {
		t.Fatal("the retired prekey went a minute before its deletion time")
	}
	drain(retiredAt.Add(time.Minute))
	if exists(prekeyFile(b, retired, ".agekey")) || !exists(prekeyFile(b, cur, ".agekey")) {
		t.Fatalf("past the retired prekey's deletion time: it is kept %v, the current one %v", exists(prekeyFile(b, retired, ".agekey")), exists(prekeyFile(b, cur, ".agekey")))
	}
	e.srv.SetMiddle(func(w http.ResponseWriter, _ *http.Request, _ http.Handler) {
		fakeserver.WriteJSON(w, http.StatusUnauthorized, protocol.Problem{Type: protocol.CodeInvalidPass.TypeURI(), Status: http.StatusUnauthorized, Code: protocol.CodeInvalidPass})
	})
	drain(curAt.Add(-time.Minute))
	if !exists(prekeyFile(b, cur, ".agekey")) {
		t.Fatal("the current prekey went a minute before its deletion time")
	}
	drain(curAt.Add(time.Minute))
	if exists(prekeyFile(b, cur, ".agekey")) || !slices.Contains(client.Statements(t, b), cur) {
		t.Fatalf("past the current prekey's deletion time: its key is kept %v, its statement %v", exists(prekeyFile(b, cur, ".agekey")), slices.Contains(client.Statements(t, b), cur))
	}
	if st, err := b.Status(ctx); err != nil || strings.Contains(strings.Join(st.Attention, "\n"), "state file records") {
		t.Fatalf("status once the current key went: %v, %q", err, st.Attention)
	}
	e.srv.SetMiddle(nil)
	if _, err := b.Receive(ctx); err != nil {
		t.Fatal(err)
	}
	e.clock.Add(time.Hour + time.Second)
	if _, err := b.Receive(ctx); err != nil {
		t.Fatal(err)
	}
	if n := numberOf(t, b); n == cur || !exists(prekeyFile(b, n, ".agekey")) || slices.Contains(client.Statements(t, b), cur) {
		t.Errorf("once the server takes a renewal: prekey %d after %d, its key kept %v, the old statement kept %v", n, cur, exists(prekeyFile(b, n, ".agekey")), slices.Contains(client.Statements(t, b), cur))
	}
}

// And a drain deletes, by the reading at which the server answered its list,
// a retired key whose deletion time has come: the backstop to dropRetired,
// which keeps the newest retired key (PROTOCOL.md §12.4).
func TestADrainDeletesARetiredKeyPastItsDeletionTime(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t)
	b := e.mailbox()
	retired := numberOf(t, b)
	e.clock.Add(2 * time.Second)
	if _, err := b.Rekey(ctx); err != nil {
		t.Fatal(err)
	}
	// Its not_after 34 days back, so its deletion time, a day back, has come.
	lines := strings.Split(string(statement(t, b, retired, ".txt")), "\n")
	lines[5] = e.clock.Now().Add(-34 * 24 * time.Hour).UTC().Format(protocol.TimeLayout)
	b.SetRecord(t, "prekeys/"+strconv.FormatUint(retired, 10)+".txt", []byte(strings.Join(lines, "\n")))
	receive(t, b)
	if exists(prekeyFile(b, retired, ".agekey")) || !exists(prekeyFile(b, numberOf(t, b), ".agekey")) {
		t.Errorf("after a drain: the retired key is kept %v, the current one %v", exists(prekeyFile(b, retired, ".agekey")), exists(prekeyFile(b, numberOf(t, b), ".agekey")))
	}
}

// A prekey past its deletion time by the mailbox's clock, its key still on
// disk, is said in status until a recv deletes it, whether or not its server
// answers (PROTOCOL.md §12.4, §15.3).
func TestAPrekeyPastItsDeletionTimeWithNoServerConfirmingItIsSaid(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t)
	b := e.mailbox()
	e.clock.Add(2 * time.Second)
	if _, err := b.Rekey(ctx); err != nil {
		t.Fatal(err)
	}
	said := func() bool {
		t.Helper()
		st, err := b.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(strings.Join(st.Attention, "\n"), "past their deletion time")
	}
	past := protocol.PrekeyLifetime + protocol.TTL + 2*time.Hour
	if said() {
		t.Fatal("said of a mailbox whose prekeys are all within their time")
	}
	e.clock.Add(protocol.PrekeyLifetime + protocol.TTL - time.Minute)
	if said() {
		t.Fatal("said a minute before any prekey's deletion time")
	}
	e.clock.Add(past - (protocol.PrekeyLifetime + protocol.TTL - time.Minute))
	if !said() {
		t.Fatal("a prekey past its deletion time is not said")
	}
	e.srv.SetMiddle(func(w http.ResponseWriter, _ *http.Request, _ http.Handler) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	})
	if _, err := b.Receive(ctx); err == nil {
		t.Fatal("a drain at a server that refuses every call went through")
	}
	e.srv.SetMiddle(nil)
	if said() {
		st, _ := b.Status(ctx)
		t.Fatalf("still said once a recv ran: %q", st.Attention)
	}
	// A server takes the renewal again, which a failed one tries an hour
	// after it.
	if _, err := b.Receive(ctx); err != nil {
		t.Fatal(err)
	}
	e.clock.Add(time.Hour + time.Second)
	if _, err := b.Receive(ctx); err != nil {
		t.Fatal(err)
	}

	// A mailbox that keeps its own revocation is finished: its key past its
	// deletion time is not said, and status says what it is instead.
	rec, err := b.Revocation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Revoke(ctx, rec); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.KeepRevocation(ctx, rec); err != nil {
		t.Fatal(err)
	}
	e.clock.Add(past)
	if said() {
		t.Fatal("said of a mailbox that is finished")
	}
}
