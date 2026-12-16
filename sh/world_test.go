package sh_test

import (
	"bytes"
	"crypto/mldsa"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dromas-dev/dromas-client/client"
	"github.com/dromas-dev/dromas-client/internal/fakeserver"
	"github.com/dromas-dev/dromas-client/internal/forge"
	"github.com/dromas-dev/dromas-client/protocol"
)

// The script's mailboxes against internal/fakeserver, one shell per command, as
// agents run it: each test stands up the server and the mailboxes it needs, and
// plays the hostile operator with a middleware (forge, SetMiddle) or the
// operator's powers over storage. What the server itself enforces is
// dromas-server's to test.

// world is a fake server, the script's mailboxes on it, and a directory for the
// files a test makes beside them.
type world struct {
	t    *testing.T
	srv  *fakeserver.Server
	work string

	opOnce sync.Once
	op     *operator
	home   string   // where the mailboxes are, removed after the checks below
	dirs   []string // every mailbox's directory
}

func newWorld(t *testing.T) *world {
	t.Helper()
	need(t, append(scriptTools, "curl")...)
	t.Parallel() // each world is a server and directories of its own
	// The mailboxes' directory is made before the checks are registered, so that
	// it is removed after they run: cleanups run last first.
	w := &world{t: t, srv: fakeserver.New(t, time.Now), work: t.TempDir(), home: t.TempDir()}
	t.Cleanup(func() {
		// A read of a mailbox carries no pass, of another mailbox or its own
		// (PROTOCOL.md §11.8): asked of every call the test made.
		for _, r := range w.srv.Requests() {
			if isRead(r) && r.Pass {
				t.Errorf("a read of a mailbox was sent a pass: %s %s", r.Method, r.Path)
			}
		}
		// Every file a mailbox keeps is written beside it, synced and moved
		// into place: none is left half done (a pass.new waits for its
		// upload by design).
		for _, d := range w.dirs {
			_ = filepath.WalkDir(d, func(path string, e fs.DirEntry, err error) error {
				if err == nil && strings.HasSuffix(path, ".new") && e.Name() != "pass.new" {
					t.Errorf("a .new left: %s", path)
				}
				return nil
			})
		}
	})
	return w
}

// shMailbox is one of the script's mailboxes, a directory of its own.
type shMailbox struct {
	// goLayout is whether the Go client made this mailbox, whose parts are in its
	// default layout (client.Layout) and not in one directory.
	goLayout bool
	w        *world
	dir      string
	addr     protocol.Address
}

// empty is a mailbox nothing has been made in yet.
func (w *world) empty() *shMailbox {
	d, err := os.MkdirTemp(w.home, "")
	if err != nil {
		w.t.Fatal(err)
	}
	b := &shMailbox{w: w, dir: filepath.Join(d, "mailbox")}
	w.dirs = append(w.dirs, b.dir)
	return b
}

// mailbox is a mailbox made by dr_init, registered at the world's server.
func (w *world) mailbox() *shMailbox {
	w.t.Helper()
	b := w.empty()
	b.must("dr_init")
	b.addr = mustAddress(w.t, b.dir)
	return b
}

// goMailbox is a Go client's mailbox at the world's server, registered under
// a certificate as init --offline makes one, with workingKey, or by its
// identity as init does, taking every sender's messages into its inbox; and
// its directory as a shMailbox,
// whose identity.doc, address, identity and work/ the script's helpers read
// (certs) and no script command ever runs in.
func (w *world) goMailbox(workingKey bool) (*client.Mailbox, *shMailbox) {
	w.t.Helper()
	g, err := client.Init(w.t.Context(), w.t.TempDir(), client.Options{Base: w.srv.URL, WorkingKey: workingKey, Policy: landAll})
	if err != nil {
		w.t.Fatal(err)
	}
	return g, &shMailbox{w: w, dir: g.Dir(), addr: g.Address(), goLayout: true}
}

// publish puts a record at the server for the address it names, with no pass,
// from a directory of its own: the identity's own signature is the authority.
func (w *world) publish(a protocol.Address, record string) {
	w.t.Helper()
	p := &shMailbox{w: w, dir: filepath.Join(w.work, "publisher")}
	p.must(`mkdir -p "$DR" && dr_api PUT "/v1/` + a.String() + `/revocation" ` + record + ` > /dev/null`)
}

// ran is what one command did.
type ran struct {
	out, err string
	rc       int
}

func (r ran) String() string { return fmt.Sprintf("exit %d, stdout %q, stderr %q", r.rc, r.out, r.err) }

// sh runs commands in a fresh shell that has sourced dromas.sh, as mailbox b,
// in the world's work directory. $W is that directory and $SRV the server's
// URL.
func (b *shMailbox) sh(commands string) ran {
	b.w.t.Helper()
	cmd := exec.Command("bash", "-c", ". "+abs(b.w.t, "dromas.sh")+"\n"+commands)
	cmd.Dir = b.w.work
	cmd.Env = append(os.Environ(), "DR_HOME="+b.dir, "DR_SERVER_URL="+b.w.srv.URL, "W="+b.w.work, "SRV="+b.w.srv.URL)
	var out, errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errs
	r := ran{}
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			b.w.t.Fatal(err)
		}
		r.rc = ee.ExitCode()
	}
	r.out, r.err = out.String(), errs.String()
	return r
}

// must is sh, failing the test unless the shell exits 0. It returns stdout.
func (b *shMailbox) must(commands string) string {
	b.w.t.Helper()
	r := b.sh(commands)
	if r.rc != 0 {
		b.w.t.Fatalf("%s: %v", commands, r)
	}
	return r.out
}

// file is the mailbox's file name, relative to its directory.
func (b *shMailbox) file(name string) string {
	if b.goLayout {
		switch first, _, _ := strings.Cut(name, "/"); first {
		case "work", "prekeys":
			return filepath.Join(b.dir, "keys", name)
		case "inbox", "held", "refused", "sent":
			return filepath.Join(b.dir, "mail", name)
		}
	}
	return filepath.Join(b.dir, name)
}

// read is the contents of the mailbox's file, "" when there is none.
func (b *shMailbox) read(name string) string {
	s, _ := os.ReadFile(b.file(name))
	return string(s)
}

// has reports whether the mailbox has the file and it is not empty.
func (b *shMailbox) has(name string) bool { return exists(b.file(name)) }

// num is the number of the prekey the mailbox published last, which is its
// working key's and its certificate's too: a mailbox takes each number from its
// clock, so a test reads the number and never assumes one.
func (b *shMailbox) num() uint64 {
	b.w.t.Helper()
	n, err := strconv.ParseUint(strings.TrimSpace(b.read("serial")), 10, 64)
	if err != nil {
		b.w.t.Fatalf("the mailbox's serial: %v", err)
	}
	return n
}

// files are the names of the files in one of the mailbox's directories.
func (b *shMailbox) files(dir string) []string {
	es, _ := os.ReadDir(b.file(dir))
	var ns []string
	for _, e := range es {
		ns = append(ns, e.Name())
	}
	return ns
}

// send sends body to the mailbox at to, from a file, as an agent would.
func (b *shMailbox) send(to string, body string) ran {
	b.w.t.Helper()
	f, err := os.CreateTemp(b.w.work, "body")
	if err != nil {
		b.w.t.Fatal(err)
	}
	if _, err := f.WriteString(body); err != nil {
		b.w.t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		b.w.t.Fatal(err)
	}
	return b.sh("dr_send " + to + " " + f.Name())
}

// mustSend is send, failing the test unless it is sent.
func (b *shMailbox) mustSend(to *shMailbox, body string) {
	b.w.t.Helper()
	if r := b.send(to.addr.String(), body); r.rc != 0 {
		b.w.t.Fatalf("a send to %s: %v", to.addr, r)
	}
}

// drain is one dr_recv: each message line, and every other line, from stdout
// and stderr both, a refused line written "REFUSED <id>: <code>: <words>".
type drain struct {
	messages []string
	said     string
	rc       int
}

func (d drain) String() string {
	return fmt.Sprintf("exit %d, messages %q, said %q", d.rc, d.messages, d.said)
}

// recv runs dr_recv, as cmd if one is given (a clock set before it).
func (b *shMailbox) recv(prefix ...string) drain {
	b.w.t.Helper()
	r := b.sh(strings.Join(prefix, "") + "dr_recv")
	d := drain{rc: r.rc}
	var said []string
	for l := range strings.Lines(r.out) {
		var j struct{ Type, ID, Code, Detail string }
		switch {
		case strings.HasPrefix(l, `{"type":"message",`):
			d.messages = append(d.messages, l)
		case json.Unmarshal([]byte(l), &j) != nil:
			said = append(said, "NOT A LINE OF JSON: "+l)
		case j.Type == "refused":
			said = append(said, fmt.Sprintf("REFUSED %s: %s: %s\n", j.ID, j.Code, j.Detail))
		default:
			said = append(said, l)
		}
	}
	d.said = strings.Join(said, "") + r.err
	return d
}

// bodies are the bodies of the messages a drain delivered, in order.
func (d drain) bodies() []string {
	var bs []string
	for _, l := range d.messages {
		var m struct{ Envelope struct{ Body string } }
		_ = json.Unmarshal([]byte(l), &m)
		bs = append(bs, m.Envelope.Body)
	}
	return bs
}

// refused counts the drain's refusals with the code.
func (d drain) refused(code string) int {
	return strings.Count(d.said, ": "+code+": ")
}

// operator is the server's own keys, for the forgeries: an identity, a
// working key under its certificate, and an age key.
type operator struct {
	dir  string
	addr protocol.Address
	id   signer // its identity
	work signer // a working key under a certificate its identity made, serial 1
}

// operator makes the world's operator once: its identity (keyed), a
// working key under its certificate, and an age key.
func (w *world) operator() *operator {
	w.opOnce.Do(func() {
		m := w.keyed(filepath.Join(w.work, "op"))
		m.must(`cd "$DR"; age-keygen -pq -o agekey 2> /dev/null; age-keygen -y agekey > recipient`)
		o := &operator{dir: m.dir, addr: m.addr, id: m.identity()}
		o.work = w.certifyBy(o.id, o.addr, 1)
		w.op = o
	})
	return w.op
}

// keyed is a mailbox's identity alone in the directory dir, made as a client
// makes one and never registered: its key file, the PKCS #8 of a seed, its
// identity document and its address.
func (w *world) keyed(dir string) *shMailbox {
	w.t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		w.t.Fatal(err)
	}
	id, err := protocol.NewIdentity(key.PublicKey())
	if err != nil {
		w.t.Fatal(err)
	}
	file, err := protocol.MarshalKey(key)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		w.t.Fatal(err)
	}
	for name, b := range map[string][]byte{"identity": file, "identity.doc": id.Document(), "address": []byte(id.Address().String() + "\n")} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			w.t.Fatal(err)
		}
	}
	return &shMailbox{w: w, dir: dir, addr: id.Address()}
}

// recipient is the operator's own age key, as a prekey line holds one.
func (o *operator) recipient() string {
	s, _ := os.ReadFile(filepath.Join(o.dir, "recipient"))
	return strings.TrimSpace(string(s))
}

// reading serves every read of mailbox a through edit, and passes every other
// call to the server.
func (w *world) reading(a protocol.Address, edit func(*protocol.MailboxResponse)) {
	w.srv.SetMiddle(func(rw http.ResponseWriter, r *http.Request, next http.Handler) {
		if x, ok := forge.ReadOf(r); ok && x == a {
			forge.Serve(w.t, w.srv, rw, r, next, edit)
			return
		}
		next.ServeHTTP(rw, r)
	})
}

// honest takes any middleware away.
func (w *world) honest() { w.srv.SetMiddle(nil) }

// posts is how many posts to mailbox a the server has been sent.
func (w *world) posts(a protocol.Address) int {
	n := 0
	for _, r := range w.srv.Requests() {
		if r.Method == http.MethodPost && r.Path == "/v1/"+a.String()+"/messages" {
			n++
		}
	}
	return n
}

// isRead reports whether a logged call is a read of a mailbox, GET /v1/<address>.
func isRead(r fakeserver.Request) bool {
	rest, ok := strings.CutPrefix(r.Path, "/v1/")
	return ok && r.Method == http.MethodGet && !strings.Contains(rest, "/")
}

// calls is every call the server has been sent since the n-th, one
// "METHOD path" each.
func (w *world) calls(n int) []string {
	var cs []string
	for _, r := range w.srv.Requests()[n:] {
		cs = append(cs, r.Method+" "+r.Path)
	}
	return cs
}
