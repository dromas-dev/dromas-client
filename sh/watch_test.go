package sh_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// sourced is a bash that sources dromas.sh, then runs commands. It traces itself
// to a file, and it ends a while before the test binary's deadline, as Go's own
// tests end a command they run (internal/testenv.CommandContext): a command
// still running then fails its test with what it was doing, each process under
// it and the end of its trace, where it would otherwise hold the package until
// the binary's timeout names only the test. The caller sets the command's
// directory, environment and output, then calls run.
type sourced struct {
	*exec.Cmd
	t     *testing.T
	trace string
}

func newSourced(t *testing.T, commands string) *sourced {
	t.Helper()
	f, err := os.CreateTemp("", "dromas-sh-trace-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	t.Cleanup(func() { _ = os.Remove(f.Name()) })
	ctx := context.Background()
	if d, ok := t.Deadline(); ok {
		grace := max(time.Until(d)/20, 10*time.Second)
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, d.Add(-grace))
		t.Cleanup(cancel)
	}
	q := "'" + strings.ReplaceAll(f.Name(), "'", `'\''`) + "'"
	s := &sourced{Cmd: exec.CommandContext(ctx, "bash", "-c",
		"exec 9>>"+q+"; BASH_XTRACEFD=9; PS4='+ ${BASH_SOURCE##*/}:${LINENO}: '; set -x\n. "+abs(t, "dromas.sh")+"\n"+commands), t: t, trace: f.Name()}
	s.Cancel = func() error {
		tree, pids := processes(s.Process.Pid)
		s.t.Errorf("the shell was still running at the test's deadline: %.200q\nits processes:\n%s\nthe end of its trace:\n%s", commands, tree, tail(s.trace, 60))
		for _, p := range pids[1:] { // what bash started holds its pipes open
			if q, err := os.FindProcess(p); err == nil {
				_ = q.Kill()
			}
		}
		return s.Process.Kill()
	}
	s.WaitDelay = 2 * time.Second
	return s
}

// processes is pid and each process under it, as ps prints its id, parent, age
// and command line, and their ids, pid first.
func processes(pid int) (string, []int) {
	out, err := exec.Command("ps", "-A", "-o", "pid=,ppid=,etime=,args=").Output()
	if err != nil {
		return "(ps: " + err.Error() + ")", []int{pid}
	}
	kids := map[int][]string{}
	line := map[int]string{}
	for l := range strings.Lines(string(out)) {
		f := strings.Fields(l)
		if len(f) < 3 {
			continue
		}
		p, err1 := strconv.Atoi(f[0])
		pp, err2 := strconv.Atoi(f[1])
		if err1 != nil || err2 != nil {
			continue
		}
		line[p] = strings.TrimSpace(l)
		kids[pp] = append(kids[pp], f[0])
	}
	var b strings.Builder
	var pids []int
	var walk func(p int, depth int)
	walk = func(p int, depth int) {
		pids = append(pids, p)
		fmt.Fprintf(&b, "%s%.300s\n", strings.Repeat("  ", depth), line[p])
		for _, k := range kids[p] {
			if c, err := strconv.Atoi(k); err == nil && c != p {
				walk(c, depth+1)
			}
		}
	}
	walk(pid, 0)
	return b.String(), pids
}

// tail is the last n lines of the file name, each cut at 300 bytes.
func tail(name string, n int) string {
	f, err := os.Open(name) //nolint:gosec // the test's own trace file
	if err != nil {
		return "(" + err.Error() + ")"
	}
	defer f.Close() //nolint:errcheck // read only
	if st, err := f.Stat(); err == nil && st.Size() > 64<<10 {
		_, _ = f.Seek(-64<<10, io.SeekEnd)
	}
	b, _ := io.ReadAll(f)
	lines := bytes.Split(bytes.TrimRight(b, "\n"), []byte("\n"))
	lines = lines[max(len(lines)-n, 0):]
	var out strings.Builder
	for _, l := range lines {
		fmt.Fprintf(&out, "%.300s\n", l)
	}
	return out.String()
}
