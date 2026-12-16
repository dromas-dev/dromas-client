package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"

	"github.com/dromas-dev/dromas-client/client"
	"golang.org/x/term"
)

// The identity's key is in its key file, which a mailbox whose identity
// signs reads as it is. Only an identity kept apart from a mailbox under
// certificates may be wrapped with a passphrase, as age -p wraps a file, and
// that passphrase is asked at the terminal when its owner runs a command that
// certifies.

// resolveIdentityKey reads whether a terminal is asked for the passphrase of
// a wrapped identity key file: the flag, then environment, then file, then
// default.
func (cfg *config) resolveIdentityKey(g *globals, fc *fileConfig) error {
	from := "default"
	cfg.noPrompt = false
	switch e := os.Getenv("DROMAS_NO_PROMPT"); {
	case g.noPromptSet:
		cfg.noPrompt, from = g.noPrompt, "flag"
	case e != "":
		b, err := strconv.ParseBool(e)
		if err != nil {
			return &configError{file: cfg.file, key: "no-prompt", msg: fmt.Sprintf("$DROMAS_NO_PROMPT is true or false, and %.40q is not", e)}
		}
		cfg.noPrompt, from = b, "environment"
	case fc.NoPrompt != nil:
		cfg.noPrompt, from = *fc.NoPrompt, "file"
	}
	cfg.values["no-prompt"] = setting{strconv.FormatBool(cfg.noPrompt), from}
	return nil
}

// passphrase has the passphrase of an identity key file age -p wrapped, for
// client.Options: at the terminal, after a "waiting" line (askTerminal), as
// age -d asks for one. It asks the terminal
// only where stdin is one, as a person's shell gives it and a program's call
// does not, so a model that runs dromas through a tool fails as identity_locked
// at once rather than waiting on a prompt nobody sees; and never under
// no-prompt, for a call through a terminal of its own. stdout is not looked
// at: what a command prints is the same everywhere.
func (e *cli) passphrase(file string) ([]byte, error) {
	prompt := fmt.Sprintf("Enter passphrase for %s: ", file)
	if !e.mayPrompt() {
		return nil, client.ErrNoPassphrase
	}
	// An interrupt already: no prompt, which nothing would restore.
	if err := e.ctx.Err(); err != nil {
		return nil, err
	}
	in, out, err := openTerminal()
	if err != nil {
		return nil, client.ErrNoPassphrase
	}
	fd := int(in.Fd()) //nolint:gosec // a file descriptor
	// Raw before the read starts, so an interrupt's restore comes after it.
	state, err := term.MakeRaw(fd)
	if err != nil {
		closeTerminal(in, out)
		return nil, client.ErrNoPassphrase
	}
	e.say(line("waiting", "reason", "passphrase", "identity_file", file, "detail",
		"waiting for the identity key's passphrase at the terminal: its key file is wrapped by age -p"))
	pass, err := askTerminal(e.ctx, e.interrupt,
		func() ([]byte, error) { return readPassphrase(in, out, fd, state, prompt) },
		func() error {
			rerr := term.Restore(fd, state)
			_, _ = io.WriteString(out, "\n")
			return rerr
		})
	// A read an interrupt left blocked keeps the terminal open until the
	// process ends: on macOS, close(2) of a terminal waits for a read of it.
	if e.ctx.Err() == nil {
		closeTerminal(in, out)
	}
	return pass, err
}

// errInterrupted is a ^C at the passphrase's prompt, which a terminal in raw
// mode passes as a key rather than as an interrupt.
var errInterrupted = errors.New("interrupted at the passphrase's prompt")

// readPassphrase reads a passphrase at the terminal, in and out, whose
// descriptor is fd, already in raw mode, as ssh's readpassphrase(3) reads one:
// the prompt goes to the terminal, the line is read with echo off, and the
// terminal's settings, state, are restored after. term.Terminal reads it, in
// raw mode, where ^D on an empty line is the end of input and ^C a key, which
// it reads as errInterrupted.
func readPassphrase(in io.Reader, out io.Writer, fd int, state *term.State, prompt string) ([]byte, error) {
	keys := &keysRead{r: in}
	t := term.NewTerminal(struct {
		io.Reader
		io.Writer
	}{keys, out}, "")
	// term.Terminal wraps the prompt at 80 columns unless told the width.
	if w, h, err := term.GetSize(fd); err == nil && w > 0 && h > 0 {
		_ = t.SetSize(w, h)
	}
	pass, err := t.ReadPassword(prompt)
	rerr := term.Restore(fd, state)
	if err != nil {
		// term.Terminal ends the line itself only on Enter.
		_, _ = io.WriteString(out, "\n")
		if keys.interrupted {
			return nil, errInterrupted
		}
		return nil, err
	}
	if rerr != nil {
		return nil, rerr
	}
	return []byte(pass), nil
}

// keysRead is a terminal in raw mode as term.Terminal reads it: it notes a ^C,
// which term.Terminal reads as the end of input, as ^D.
type keysRead struct {
	r           io.Reader
	interrupted bool
}

func (k *keysRead) Read(p []byte) (int, error) {
	n, err := k.r.Read(p)
	if bytes.IndexByte(p[:n], 3) >= 0 {
		k.interrupted = true
	}
	return n, err
}

// askTerminal is the terminal's prompt, read reading the line (readPassphrase):
// an end of input, ^D, or an empty line is no passphrase, as ssh takes one, and
// a ^C at the prompt is an interrupt, which ends the command's context as one
// from a signal does. An interrupt from a signal, which ends ctx, restores the
// terminal's settings, echo among them, and ends the read at once, read left
// blocked until the process ends with the command.
func askTerminal(ctx context.Context, interrupt func(), read func() ([]byte, error), restore func() error) ([]byte, error) {
	type answer struct {
		pass []byte
		err  error
	}
	got := make(chan answer, 1)
	go func() {
		pass, err := read()
		got <- answer{pass, err}
	}()
	select {
	case a := <-got:
		switch {
		case errors.Is(a.err, errInterrupted):
			interrupt()
			return nil, ctx.Err()
		case errors.Is(a.err, io.EOF), a.err == nil && len(a.pass) == 0:
			return nil, client.ErrNoPassphrase
		case a.err != nil:
			return nil, fmt.Errorf("the passphrase was not read from the terminal: %w", a.err)
		}
		return a.pass, nil
	case <-ctx.Done():
		if err := restore(); err != nil {
			return nil, fmt.Errorf("the terminal's settings were not restored: %w", errors.Join(ctx.Err(), err))
		}
		return nil, ctx.Err()
	}
}

// mayPrompt reports whether a passphrase may be asked at the terminal: stdin is
// one, and no-prompt is not set.
func (e *cli) mayPrompt() bool {
	return !e.cfg.noPrompt && isTerminal(e.stdin)
}

// isTerminal reports whether r is a terminal. A test that needs a terminal on
// stdin, which go test does not give, sets it (TestAWrappedIdentityIsAskedOnlyAtATerminal).
var isTerminal = func(r io.Reader) bool {
	f, ok := r.(*os.File)
	return ok && term.IsTerminal(int(f.Fd())) //nolint:gosec // a file descriptor
}

// openTerminal is the process's controlling terminal, which ssh asks for a
// passphrase on, apart from stdin and stdout: what it reads, and where its
// prompt goes. On Windows they are the console's input and output.
func openTerminal() (in, out *os.File, err error) {
	if runtime.GOOS != "windows" {
		tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		return tty, tty, err
	}
	if in, err = os.OpenFile("CONIN$", os.O_RDWR, 0); err != nil {
		return nil, nil, err
	}
	if out, err = os.OpenFile("CONOUT$", os.O_RDWR, 0); err != nil {
		_ = in.Close()
		return nil, nil, err
	}
	return in, out, nil
}

// closeTerminal closes what openTerminal opened.
func closeTerminal(in, out *os.File) {
	_ = in.Close()
	if out != in {
		_ = out.Close()
	}
}

