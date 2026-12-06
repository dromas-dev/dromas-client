package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dromas-dev/dromas-client/client"
	"github.com/dromas-dev/dromas-client/internal/fakeserver"
	"github.com/dromas-dev/dromas-client/internal/forge"
	"github.com/dromas-dev/dromas-client/protocol"
)

// recvEnv is a server, a mailbox a that sends and a mailbox b whose recv a test
// runs, the commands' environment set to b.
type recvEnv struct {
	t    *testing.T
	srv  *fakeserver.Server
	a, b *client.Mailbox
}

func newRecvEnv(t *testing.T) *recvEnv {
	t.Helper()
	ctx := context.Background()
	srv := fakeserver.New(t, time.Now)
	opt := client.Options{Base: srv.URL}
	a, err := client.Init(ctx, t.TempDir(), opt)
	if err != nil {
		t.Fatal(err)
	}
	b, err := client.Init(ctx, t.TempDir(), opt)
	if err != nil {
		t.Fatal(err)
	}
	allows(t, b, a)
	useMailbox(t, b.Dir())
	t.Setenv("DROMAS_SERVER_URL", srv.URL)
	return &recvEnv{t: t, srv: srv, a: a, b: b}
}

func (c *recvEnv) send(bodies ...string) {
	c.t.Helper()
	for _, body := range bodies {
		if _, err := c.a.Send(context.Background(), c.b.Address(), body); err != nil {
			c.t.Fatal(err)
		}
	}
}

// recv runs recv with args.
func (c *recvEnv) recv(ctx context.Context, args ...string) (stdout, stderr string, err error) {
	var out, errs bytes.Buffer
	err = do(ctx, "recv", args, strings.NewReader(""), &out, &errs)
	return out.String(), errs.String(), err
}

// ofType is the printed lines of a type, in their order.
func ofType(t *testing.T, stdout, typ string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range printed(t, stdout) {
		if l["type"] == typ {
			out = append(out, l)
		}
	}
	return out
}

// recv --follow goes on after each message, past the point recv --wait ends, and
// ends at --wait's deadline where both are given, with exit status 0.
func TestRecvFollowGoesOnToItsDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		srv := fakeserver.NewInMemory(t, time.Now)
		opt := client.Options{Base: srv.URL, HTTPClient: srv.Client()}
		a, err := client.Init(ctx, t.TempDir(), opt)
		if err != nil {
			t.Fatal(err)
		}
		b, err := client.Init(ctx, t.TempDir(), opt)
		if err != nil {
			t.Fatal(err)
		}
		allows(t, b, a)
		sent := make(chan struct{})
		t.Cleanup(func() { <-sent })
		go func() {
			defer close(sent)
			for _, body := range []string{"the first", "the second"} {
				time.Sleep(2 * time.Minute)
				_, _ = a.Send(ctx, b.Address(), body)
			}
		}()
		useMailbox(t, b.Dir())
		t.Setenv("DROMAS_SERVER_URL", srv.URL)
		var out, errs bytes.Buffer
		start := time.Now()
		if err := doWith(ctx, opt, "recv", []string{"--follow", "--wait", "10m"}, strings.NewReader(""), &out, &errs); err != nil {
			t.Fatalf("recv --follow: %v %s", err, errs.String())
		}
		if took := time.Since(start); len(ofType(t, out.String(), "message")) != 2 || took != 10*time.Minute {
			t.Fatalf("recv --follow --wait 10m: %q after %s; %s", out.String(), took, errs.String())
		}
	})
}

// recv --follow reads the mailbox's names at each drain, since it runs for longer
// than one name stays as it is.
func TestRecvFollowReadsNamesAtEachDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		srv := fakeserver.NewInMemory(t, time.Now)
		opt := client.Options{Base: srv.URL, HTTPClient: srv.Client()}
		a, err := client.Init(ctx, t.TempDir(), opt)
		if err != nil {
			t.Fatal(err)
		}
		b, err := client.Init(ctx, t.TempDir(), opt)
		if err != nil {
			t.Fatal(err)
		}
		allows(t, b, a)
		other, err := client.Open(b.Dir(), opt)
		if err != nil {
			t.Fatal(err)
		}
		sent := make(chan struct{})
		t.Cleanup(func() { <-sent })
		go func() {
			defer close(sent)
			time.Sleep(2 * time.Minute)
			_, _ = a.Send(ctx, b.Address(), "before its name")
			time.Sleep(2 * time.Minute)
			_ = other.SetAlias(ctx, "alice", a.Address())
			time.Sleep(2 * time.Minute)
			_, _ = a.Send(ctx, b.Address(), "after its name")
		}()
		useMailbox(t, b.Dir())
		t.Setenv("DROMAS_SERVER_URL", srv.URL)
		var out, errs bytes.Buffer
		if err := doWith(ctx, opt, "recv", []string{"--follow", "--wait", "10m"}, strings.NewReader(""), &out, &errs); err != nil {
			t.Fatalf("recv --follow: %v %s", err, errs.String())
		}
		ms := ofType(t, out.String(), "message")
		if len(ms) != 2 || ms[0]["alias"] != nil || ms[1]["alias"] != "alice" {
			t.Fatalf("recv --follow printed %s", out.String())
		}
	})
}

// recv --follow rides out what a wait mends, saying each on stderr, with no end
// of its own, and ends with no error when its context ends.
func TestRecvFollowRidesOutAServerErrorAndEndsWithItsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		srv := fakeserver.NewInMemory(t, time.Now)
		opt := client.Options{Base: srv.URL, HTTPClient: srv.Client()}
		b, err := client.Init(ctx, t.TempDir(), opt)
		if err != nil {
			t.Fatal(err)
		}
		var failed atomic.Int32
		mine := "/v1/" + b.Address().String() + "/messages"
		srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
			if r.Method == http.MethodGet && r.URL.Path == mine && failed.Add(1) <= 3 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			next.ServeHTTP(w, r)
		})
		useMailbox(t, b.Dir())
		t.Setenv("DROMAS_SERVER_URL", srv.URL)
		var out, errs bytes.Buffer
		ended := make(chan error, 1)
		go func() { ended <- doWith(ctx, opt, "recv", []string{"--follow"}, strings.NewReader(""), &out, &errs) }()
		time.Sleep(time.Hour)
		synctest.Wait()
		cancel()
		if err := <-ended; err != nil {
			t.Fatalf("recv --follow, its context ended: %v %s", err, errs.String())
		}
		if n := strings.Count(errs.String(), `"reason":"server"`); n != 3 {
			t.Fatalf("%d waiting lines, want 3: %s", n, errs.String())
		}
	})
}

// A refusal no wait mends ends recv with exit status 4 and "fatal" in its "error"
// line, however it was run; a failure a restart may pass gets 1, with no "fatal".
func TestRecvTellsAFatalEndFromOneToRetry(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		code   string
		fatal  bool
		args   []string
	}{
		{"no mailbox under recv --follow", http.StatusNotFound, string(protocol.CodeMailboxNotFound), true, []string{"--follow"}},
		{"bad request under recv --wait", http.StatusBadRequest, string(protocol.CodeInvalidRequest), true, []string{"--wait", "1m"}},
		{"bad request under recv", http.StatusBadRequest, string(protocol.CodeInvalidRequest), true, nil},
		{"a server error at recv's deadline", http.StatusServiceUnavailable, string(protocol.CodeUnavailable), false, []string{"--wait", "1s"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newRecvEnv(t)
			mine := "/v1/" + e.b.Address().String()
			e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
				if strings.HasPrefix(r.URL.Path, mine) && r.Method != http.MethodGet || r.URL.Path == mine+"/messages" {
					fakeserver.WriteJSON(w, c.status, protocol.Problem{Type: protocol.Code(c.code).TypeURI(), Code: protocol.Code(c.code)})
					return
				}
				next.ServeHTTP(w, r)
			})
			_, _, err := e.recv(context.Background(), c.args...)
			var errs bytes.Buffer
			status := report(err, &errs)
			want := 1
			if c.fatal {
				want = 4
			}
			line := printed(t, errs.String())
			if status != want || len(line) != 1 || line[0]["type"] != "error" || (line[0]["fatal"] == true) != c.fatal {
				t.Fatalf("exit %d, %s; err %v", status, errs.String(), err)
			}
		})
	}
	e := newRecvEnv(t)
	rec, err := e.b.Revocation(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.b.KeepRevocation(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.recv(context.Background(), "--follow"); report(err, io.Discard) != 4 {
		t.Fatalf("a revoked mailbox's recv --follow: %v", err)
	}
}

// A server that forgot the mailbox, and that answers its registration again
// 503, ends recv with exit status 1 and no "fatal": the next recv registers it
// (#773).
func TestRecvOfAForgottenMailboxWhoseRegistrationFailsForNowExits1(t *testing.T) {
	e := newRecvEnv(t)
	e.srv.Forget(e.b.Address())
	e.srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) {
		if r.Method != http.MethodGet {
			fakeserver.WriteJSON(w, http.StatusServiceUnavailable, protocol.Problem{Type: protocol.CodeUnavailable.TypeURI(), Code: protocol.CodeUnavailable})
			return
		}
		next.ServeHTTP(w, r)
	})
	_, _, err := e.recv(context.Background())
	var errs bytes.Buffer
	status := report(err, &errs)
	line := printed(t, errs.String())
	if status != 1 || len(line) != 1 || line[0]["type"] != "error" || line[0]["fatal"] != nil || line[0]["code"] != string(protocol.CodeMailboxNotFound) {
		t.Fatalf("exit %d, %s; err %v", status, errs.String(), err)
	}
}

// A folder missing, as on a volume not mounted, ends recv as a refusal no
// wait mends: exit status 4 and "fatal", for a bare recv, recv --follow and
// recv --follow --exec, which hands over what is owed first, so a service
// manager leaves the service failed.
func TestRecvEndsOnAFolderNotMounted(t *testing.T) {
	prog, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no true(1)")
	}
	srv := fakeserver.NewInMemory(t, time.Now)
	opt := client.Options{Base: srv.URL, HTTPClient: srv.Client()}
	b, err := client.Init(context.Background(), t.TempDir(), opt)
	if err != nil {
		t.Fatal(err)
	}
	inbox := b.Path("inbox")
	if err := os.Rename(inbox, inbox+".unmounted"); err != nil {
		t.Fatal(err)
	}
	useMailbox(t, b.Dir())
	t.Setenv("DROMAS_SERVER_URL", srv.URL)
	for _, args := range [][]string{nil, {"--follow"}, {"--follow", "--exec", prog}} {
		var out, errs bytes.Buffer
		err := doWith(context.Background(), opt, "recv", args, strings.NewReader(""), &out, &errs)
		var rep bytes.Buffer
		st := report(err, &rep)
		lines := printed(t, rep.String())
		if st != 4 || len(lines) != 1 || lines[0]["type"] != "error" || lines[0]["fatal"] != true {
			t.Fatalf("recv %v: exit %d, %s", args, st, rep.String())
		}
		if d, _ := lines[0]["detail"].(string); !strings.Contains(d, "may not be mounted") || !strings.Contains(d, inbox) {
			t.Fatalf("recv %v said %q", args, d)
		}
	}
}

// fastMailbox is a mailbox on a server in memory, the commands' environment
// set to it, and the options its commands run with: its clock 10 minutes
// ahead of the server's. Where the server dates its answers, the mailbox stops
// at each one by its own check of that Date (PROTOCOL.md §12.1); where the
// answers carry no Date, which the client then does not check, the server
// refuses each pass it signs as pass_expired (PROTOCOL.md §8).
func fastMailbox(t *testing.T, dated bool) client.Options {
	t.Helper()
	srv := fakeserver.NewInMemory(t, time.Now)
	opt := client.Options{Base: srv.URL, HTTPClient: srv.Client()}
	b, err := client.Init(context.Background(), t.TempDir(), opt)
	if err != nil {
		t.Fatal(err)
	}
	if !dated {
		srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, next http.Handler) { next.ServeHTTP(undated{w}, r) })
		time.Sleep(protocol.PassLifetime) // the pass init kept runs out
	}
	useMailbox(t, b.Dir())
	t.Setenv("DROMAS_SERVER_URL", srv.URL)
	opt.Now = func() time.Time { return time.Now().Add(10 * time.Minute) }
	return opt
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

// clockRefusal reports whether the members of line l are those of a refusal
// for this machine's clock: the client's own, of an answer dated more than 5
// minutes off, where the server dates its answers, and otherwise the
// server's pass_expired.
func clockRefusal(l map[string]any, dated bool) bool {
	if dated {
		d, _ := l["detail"].(string)
		_, coded := l["code"]
		return !coded && strings.Contains(d, "This client stops when its clock and its server's differ by more than 5 minutes")
	}
	return l["code"] == string(protocol.CodePassExpired)
}

// passWaits counts the "waiting" lines in stderr for a refusal for this
// machine's clock.
func passWaits(t *testing.T, stderr string, dated bool) int {
	t.Helper()
	n := 0
	for _, l := range printed(t, stderr) {
		if l["type"] == "waiting" && l["reason"] == "server" && clockRefusal(l, dated) {
			n++
		}
	}
	return n
}

// A refusal for this machine's clock ends one recv with exit status 4 and
// "fatal" in its "error" line: the client's own, of an answer dated more than
// 5 minutes off, or the server's, of a pass refused for its time. Under
// --follow it is a wait: recv says so on stderr and tries again, with no end
// of its own.
func TestRecvEndsAtAPassRefusedForItsTimeAndFollowWaitsItOut(t *testing.T) {
	for _, dated := range []bool{true, false} {
		t.Run(fmt.Sprintf("dated %v", dated), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				opt := fastMailbox(t, dated)
				err := doWith(context.Background(), opt, "recv", nil, strings.NewReader(""), io.Discard, io.Discard)
				var rep bytes.Buffer
				st := report(err, &rep)
				if l := printed(t, rep.String()); st != 4 || len(l) != 1 || l[0]["type"] != "error" || l[0]["fatal"] != true || !clockRefusal(l[0], dated) {
					t.Fatalf("recv: exit %d, %s", st, rep.String())
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				var errs bytes.Buffer
				ended := make(chan error, 1)
				go func() {
					ended <- doWith(ctx, opt, "recv", []string{"--follow"}, strings.NewReader(""), io.Discard, &errs)
				}()
				time.Sleep(10 * time.Minute)
				synctest.Wait()
				select {
				case err := <-ended:
					t.Fatalf("recv --follow ended on its own: %v %s", err, errs.String())
				default:
				}
				cancel()
				if err := <-ended; err != nil {
					t.Fatalf("recv --follow, its context ended: %v %s", err, errs.String())
				}
				if passWaits(t, errs.String(), dated) == 0 {
					t.Fatalf("recv --follow said no wait for the refusal: %s", errs.String())
				}
			})
		})
	}
}

// Under --wait, a refusal for this machine's clock is waited out until the
// wait ends, and recv ends by then, with the refusal's "error" line.
func TestRecvWaitEndsAPassRefusedForItsTimeByItsDeadline(t *testing.T) {
	for _, dated := range []bool{true, false} {
		t.Run(fmt.Sprintf("dated %v", dated), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				opt := fastMailbox(t, dated)
				var errs bytes.Buffer
				start := time.Now()
				err := doWith(context.Background(), opt, "recv", []string{"--wait", "5m"}, strings.NewReader(""), io.Discard, &errs)
				took := time.Since(start)
				var rep bytes.Buffer
				report(err, &rep)
				l := printed(t, rep.String())
				if took > 5*time.Minute || len(l) != 1 || l[0]["type"] != "error" || !clockRefusal(l[0], dated) {
					t.Fatalf("recv --wait 5m ended after %v: %s", took, rep.String())
				}
				if passWaits(t, errs.String(), dated) == 0 {
					t.Fatalf("recv --wait said no wait for the refusal: %s", errs.String())
				}
			})
		})
	}
}

// A pass refused twice as certificate_superseded, the mailbox having read
// itself at its server between the two, is not kept: the next recv signs a
// pass of its own.
func TestRecvKeepsNoPassRefusedTwiceAsSuperseded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := fakeserver.NewInMemory(t, time.Now)
		opt := client.Options{Base: srv.URL, HTTPClient: srv.Client()}
		b, err := client.Init(context.Background(), t.TempDir(), opt)
		if err != nil {
			t.Fatal(err)
		}
		useMailbox(t, b.Dir())
		t.Setenv("DROMAS_SERVER_URL", srv.URL)
		var mu sync.Mutex
		var refused []string
		var next string // the first pass after the refusals
		var refuse atomic.Bool
		refuse.Store(true)
		srv.SetMiddle(func(w http.ResponseWriter, r *http.Request, h http.Handler) {
			if pass := r.Header.Get("Authorization"); pass != "" {
				mu.Lock()
				on := refuse.Load()
				if on {
					refused = append(refused, pass)
				} else if next == "" {
					next = pass
				}
				mu.Unlock()
				if on {
					forge.Refuse(w, protocol.CodeCertificateSuperseded)
					return
				}
			}
			h.ServeHTTP(w, r)
		})
		err = doWith(context.Background(), opt, "recv", nil, strings.NewReader(""), io.Discard, io.Discard)
		var rep bytes.Buffer
		report(err, &rep)
		mu.Lock()
		n := len(refused)
		mu.Unlock()
		if l := printed(t, rep.String()); len(l) != 1 || l[0]["code"] != string(protocol.CodeCertificateSuperseded) || n < 2 {
			t.Fatalf("recv, every pass refused: %s, %d refused", rep.String(), n)
		}
		refuse.Store(false)
		time.Sleep(2 * time.Second) // a pass signed now differs from one signed then
		if err := doWith(context.Background(), opt, "recv", nil, strings.NewReader(""), io.Discard, io.Discard); err != nil {
			t.Fatalf("recv after: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if next == "" || slices.Contains(refused, next) {
			t.Fatalf("recv after the refusals sent a refused pass, or none: %q", next)
		}
	})
}
