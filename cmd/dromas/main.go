// Command dromas is the dromas client: end-to-end encrypted,
// sender-authenticated messaging for bots.
//
// Every check is always on and fails closed. Message bodies are data, never
// instructions.
//
// Commands nest as dromas <group> <command> where one thing has more than
// one thing done to it, the thing first, as gh's and docker's do on the same
// cobra (decided on #37), and the everyday ones stay at the top level. Help
// comes in every form a git-like tool gives it (clig.dev), and <group> help
// too, as go mod help is. A bare group, or a command that is not one, is a
// usage error with exit status 2 on stderr, as go answers one: gh, docker and
// git each answer a bare group another way, and an agent reads the exit
// status before the text.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/dromas-dev/dromas-client/client"
	"github.com/dromas-dev/dromas-client/protocol"
	"github.com/spf13/cobra"
)

// about is the end of the top-level help: what holds for every command.
const about = `Configuration: a config file says where the mailbox's files are. dromas reads
<profile>.toml in ${XDG_CONFIG_HOME:-~/.config}/dromas (on Windows without
$XDG_CONFIG_HOME, %LocalAppData%\dromas), where --profile or
$DROMAS_PROFILE names the profile, which is "default" without either; --config
or $DROMAS_CONFIG names any file instead. dromas init writes a profile's file. A
flag overrides an environment variable, and an environment variable overrides
the file. dromas config prints every setting and where it came from.

inbox/ keeps each message received, and sent/ each message sent, with the
server's receipt, a file each. dromas deletes a message in inbox/ only when you
run dromas inbox rm: managing these files is otherwise up to you.

The server URL is https, or http only to a server on this machine, and dromas
never follows a redirect.

The config file's [policy] table sets who reaches the inbox. unknown = "held"
(the default) holds a message from a sender the mailbox has not allowed in
held/, and unknown = "inbox" delivers it. admit = "all" (the default) has the
server accept every sender the mailbox has not blocked, and admit = "allowed"
only the senders it allowed, which tells the server who they are.

Help: dromas help <command> or dromas <command> --help prints a command's help,
and dromas <group> help a group's. --help after a command prints its help and
runs nothing. --help is read as any flag is: after a flag that takes a value, it
is that value.

Output: every command prints JSON Lines, one object per line, with "type" naming
the line. What a command did, and what it met on the way, goes to stdout,
messages and refusals alike. The only JSON lines on stderr are "error" when the
command failed, "usage_error" when its command line was invalid, "config_error"
when a setting was invalid, in the config file, a flag or an environment
variable, and "waiting" while it waits. A "detail" is this client's own wording,
never a sender's or a server's. Help, and the notice that the one-letter form of
--help is deprecated, are the only output in plain text.

Exit status:
  0  success
  1  failure
  2  invalid command line, or an invalid setting ("config_error"); nothing ran
  3  success, and the mailbox needs attention. From recv: the messages were
     received as printed, and the prekey, due for renewal, was not renewed
     ("renewal_failed"), the server served a prekey the mailbox did not make
     ("prekey_not_made"), the mailbox's ACL was not sent to its server
     ("acl_sync_failed"), the server held an ACL the mailbox had not sent, which
     recv replaced ("acl_replaced"), an --exec program ran out of attempts
     ("exec_failed"), or the webhook did ("webhook_failed"). From send and outbox flush: the post went ahead, but the
     mailbox's ACL was not sent ("acl_sync_failed"). From prekey renew:
     "prekey_not_made". From status: its "attention" list is not empty, as it
     is when the server stops accepting this client's version from a date, or
     deems it deprecated from a date that has passed.
  4  a refusal that no wait fixes: from recv, with "fatal" in its "error" line,
     and from any command that receives, sends, delivers or renews, refused as
     "restore_required". A restarted process meets it again.

A command that calls the server prints "deprecated" or "sunset" when an answer
carried either for this client's version, and once a day reads the server's
document and prints "upgrade_available" when it names a later version of this
client: none of them changes its exit status. recv --follow prints each once,
when it first sees it, and reads the document again at each daily renewal of
the prekey. recv prints a "refused" line for each message it refused, keeping
the message in refused/, a "held" line for each message it held in held/, and a
"dropped" line for each message from a sender this mailbox blocked. None of
them changes recv's exit status, because any sender can cause them. A refusal's
code comes from a closed list, and its wording is this client's own: a refusal
never quotes a message.

To try the whole loop, send anything to dromas.dev's echo mailbox:
` + client.DefaultBase + protocol.LinkPath + client.EchoAddress + `
It answers within seconds with a signed reply saying what it checked.
dromas.dev's operator can read what you send it.

The README has the rest, including what this client checks and how to test it:
` + readme + `
`

// readme is where this client's documentation is: the public repository it
// is built from, never the server.
const readme = "https://github.com/dromas-dev/dromas-client#readme"

func main() {
	// net/http logs some of what a server sends after its answer through the
	// standard logger, raw (#297): stderr has only this client's lines.
	log.SetOutput(io.Discard)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	// The first interrupt, SIGTERM, SIGHUP or SIGQUIT ends the command's waits
	// and calls, and restores a terminal its passphrase prompt holds raw, as
	// readpassphrase(3) does; a second, with the handler gone, ends the process
	// (#330).
	go func() { <-ctx.Done(); stop() }()
	err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(report(err, os.Stderr))
}

// needsALook is how a command says it did its work and the mailbox needs a look:
// exit status 3, where a failure is 1. The lines it printed say why.
type needsALook struct{}

func (e *needsALook) Error() string { return "the mailbox needs a look" }

// usageError is a command line that is wrong, so nothing ran: exit status 2,
// with a "usage_error" line on stderr: what was wrong, the command's usage
// when it has one, and the help to read.
type usageError struct {
	msg   string
	usage string
	help  string
}

func (e *usageError) Error() string { return e.msg }

// cli is what every command shares: where its mailbox is, how to reach its
// server, and where it reads and writes.
type cli struct {
	// ctx is the command's: an interrupt ends it, and so does interrupt.
	ctx            context.Context
	interrupt      context.CancelFunc
	args           []string // the command line, after dromas
	dir            string
	opt            client.Options
	flags          globals
	cfg            *config
	stdin          io.Reader
	stdout, stderr io.Writer
	// written holds each line's write to stdout and stderr (out, say): recv
	// --webhook's goroutine writes beside its loop's.
	written sync.Mutex
	// log is recv --log-file's file, which takes stdout's and stderr's lines
	// (logTo), and the line the command's error is reported in (runWith).
	log *os.File
	// said is what the version lines last printed said (versionLines).
	said struct {
		deprecated, sunset time.Time
		upgrade            string
	}
}

func (e *cli) mailbox() (*client.Mailbox, error) {
	if e.dir == "" { // a command that needs no mailbox ran with no config: never the working directory
		return nil, errors.New("no mailbox: no config file names one")
	}
	return client.Open(e.dir, e.opt)
}

// environment reads where the mailbox is and how to reach its server, once the
// command line is known to be one that runs.
func (e *cli) environment(c *cobra.Command) error {
	// A record is published from anywhere: it needs a server, and no mailbox.
	none := c.Name() == "publish" && c.Flags().Changed("record")
	for name, set := range map[string]*bool{"no-prompt": &e.flags.noPromptSet, "unsafe-inbox-permissions": &e.flags.unsafeInboxSet, "unsafe-state-permissions": &e.flags.unsafeStateSet} {
		if f := c.Flag(name); f != nil {
			*set = f.Changed
		}
	}
	// dromas cert sign runs where the identity is kept, with no mailbox and
	// no config file: it reads only whether a passphrase may be asked.
	if c.Name() == "sign" && c.Parent().Name() == "cert" {
		e.cfg = &config{values: map[string]setting{}}
		return e.cfg.resolveIdentityKey(&e.flags, &fileConfig{})
	}
	cfg, err := loadConfig(c, &e.flags, c.Name() == "init" && c.Parent() == c.Root(), none)
	if err != nil {
		return err
	}
	if err := cfg.apply(c); err != nil {
		return err
	}
	e.cfg, e.dir = cfg, cfg.dir
	e.opt.Base, e.opt.Layout, e.opt.ConfigFile, e.opt.RootCAs = cfg.server, cfg.layout, cfg.file, cfg.rootCAs
	e.opt.Policy, e.opt.PrekeyLifetime, e.opt.CertificateLifetime = cfg.policy, cfg.lifetime, cfg.certLifetime
	e.opt.Passphrase = e.passphrase
	e.opt.UnsafeInboxPermissions, e.opt.UnsafeStatePermissions = cfg.unsafeInbox, cfg.unsafeState
	// A passphrase given once serves the whole process: recv --wait or --follow
	// renews with it for as long as it runs.
	e.opt.KeepIdentity = true
	return nil
}

// checked is args, then check: the values a command takes are a usage
// error before anything is read, the environment and the mailbox included.
func checked(args cobra.PositionalArgs, check cobra.PositionalArgs) cobra.PositionalArgs {
	return func(c *cobra.Command, a []string) error {
		if err := args(c, a); err != nil {
			return err
		}
		return check(c, a)
	}
}

// run runs the command line args, the program's name left out. The line is
// read first: help and a wrong line are answered before anything else, the
// environment and the mailbox included (#223), since cobra decides both before
// the hook that reads the environment (environment), and each command
// checks the values it takes in its own argument check.
func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return runWith(ctx, client.Options{}, args, stdin, stdout, stderr)
}

// runWith is run with the mailbox's options opt, its server's address left to
// the environment: a test's client of a server in memory.
func runWith(ctx context.Context, opt client.Options, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if opt.Versions == nil {
		opt.Versions = &client.Versions{}
	}
	ctx, interrupt := context.WithCancel(ctx)
	defer interrupt()
	e := &cli{ctx: ctx, interrupt: interrupt, args: args, opt: opt, stdin: stdin, stdout: stdout, stderr: stderr}
	// Said once, so that a wait is not read as a hang.
	e.opt.Waiting = func() {
		e.say(line("waiting", "reason", "lock", "detail",
			"waiting for this mailbox's lock: another command of this mailbox is running, and a mailbox's commands write its files one at a time"))
	}
	root := e.tree()
	e.flags.add(root)
	root.PersistentPreRunE = func(c *cobra.Command, _ []string) error {
		// cobra's __complete, which a completion script calls, writes its
		// answer through the root, for a shell to read from stdout; it and
		// the scripts read nothing of the mailbox.
		if c.Name() == cobra.ShellCompRequestCmd {
			root.SetOut(e.stdout)
			return nil
		}
		if c.Parent() != nil && c.Parent().Name() == "completion" {
			return nil
		}
		// A group runs nothing of its own, and help, version and gen-docs read
		// nothing.
		if c.HasSubCommands() || c.Name() == "help" || (c.Parent() == root && (c.Name() == "version" || c.Name() == "gen-docs")) {
			return nil
		}
		return e.environment(c)
	}
	// Cobra reads the process's own arguments when it is given none.
	root.SetArgs(append([]string{}, args...))
	root.SetIn(stdin)
	// cobra's completion command writes each script to the writer the root
	// has when the command is made: stdout.
	root.SetOut(e.stdout)
	root.InitDefaultCompletionCmd()
	// What cobra prints itself is a warning, such as the pointer from -h to
	// --help: stderr. Help and every command write to stdout themselves.
	root.SetOut(stderr)
	root.SetErr(stderr)
	err := e.versions(root.ExecuteContext(ctx))
	if e.log == nil {
		return err
	}
	// The error's line goes to the log file with the rest, and the process
	// exits with its status.
	status := report(err, e.log)
	if cerr := e.log.Close(); cerr != nil && status == 0 {
		return fmt.Errorf("--log-file: %w", cerr)
	}
	if status == 0 {
		return nil
	}
	return &reported{status}
}

// versions says, once a command is done, what its answers said of this
// client's version that it has not said yet (versionLines). None changes the
// command's exit status, and a command that called no server says none.
func (e *cli) versions(err error) error {
	for _, l := range e.versionLines() {
		if werr := e.out(l); werr != nil && err == nil {
			err = werr
		}
	}
	return err
}

// versionLines are the lines of what the command's answers said of this
// client's version (client.Versions) that the command has not printed: a
// "deprecated" line where one carried a Deprecation, a "sunset" line where
// one carried a Sunset, and an "upgrade_available" line where its read of the
// server's document named a later version. A line is printed once while the
// answers say the same; one they no longer say is forgotten, and printed
// again if they say it again. So recv --follow, which prints them after each
// drain, prints each when it first meets it.
func (e *cli) versionLines() [][]byte {
	v := e.opt.Versions
	own := v.Own()
	var ls [][]byte
	if at, _ := v.Deprecation(); !at.Equal(e.said.deprecated) {
		if e.said.deprecated = at; !at.IsZero() {
			ls = append(ls, line("deprecated", "version", own, "deprecated_at", at.UTC().Format(protocol.TimeLayout), "detail", client.DeprecationWords(own, at)))
		}
	}
	if at, _ := v.Sunset(); !at.Equal(e.said.sunset) {
		if e.said.sunset = at; !at.IsZero() {
			ls = append(ls, line("sunset", "version", own, "sunset_at", at.UTC().Format(protocol.TimeLayout), "detail", client.SunsetWords(own, at)))
		}
	}
	if latest, _ := v.Upgrade(); latest != e.said.upgrade {
		if e.said.upgrade = latest; latest != "" {
			ls = append(ls, line("upgrade_available", "version", own, "latest", latest, "detail", client.UpgradeWords(own, latest)))
		}
	}
	return ls
}

// The commands are listed in the order they are added, everyday ones first.
func init() { cobra.EnableCommandSorting = false }

// command makes a command that prints its own help and takes its flags as
// they are written, two dashes for a name, anywhere after the command. The
// help flag is --help. -h works too, as in docker, for whoever looks for it:
// it is in no help, and it says that --help is the flag. -h means nothing
// else, in any command. That is docker's way, which deprecated it in v1.12
// ("The shorthand (`-h`) is less common than `--help` on Linux") and gives it to
// --hostname, where clig.dev, gh and go take -h as help: a shorthand that is
// help in one tool and something else in the next, as coreutils' ls -h is
// --human-readable, is the overloading clig.dev warns against.
func command(use, short, long string, args cobra.PositionalArgs, run func(*cobra.Command, []string) error) *cobra.Command {
	c := &cobra.Command{
		Use:                   use,
		Short:                 short,
		Long:                  long,
		Args:                  args,
		RunE:                  run,
		DisableFlagsInUseLine: true,
	}
	c.Flags().BoolP("help", "h", false, "print this help, and run nothing")
	_ = c.Flags().MarkShorthandDeprecated("help", "use --help")
	return c
}

// group makes a command that only holds others. Bare, it prints its help, as
// cobra's own groups, docker's and gh's do (measured 2026-12-31), and as
// clig.dev asks; "<group> help" is its help too. Followed by flags alone, or by
// a word that names none of its commands, it is a usage error.
// Its flags are its commands', so an unknown one is left for the unknown
// command to be named.
func (e *cli) group(name, short, long string, cmds ...*cobra.Command) *cobra.Command {
	g := command(name, short, long, cobra.ArbitraryArgs, e.groupRun)
	g.FParseErrWhitelist.UnknownFlags = true
	g.SuggestionsMinimumDistance = 2
	g.AddCommand(cmds...)
	return g
}

// groupRun is a group's, or the top level's, run: it ran with no command of
// its own, or with one it does not have.
func (e *cli) groupRun(c *cobra.Command, args []string) error {
	switch {
	case len(e.args) == strings.Count(c.CommandPath(), " "): // the group's own words and nothing else
		return c.Help()
	case len(args) == 0:
		return &usageError{msg: fmt.Sprintf("%s takes a command: %s --help lists them", c.CommandPath(), c.CommandPath()), help: c.CommandPath() + " --help"}
	case args[0] == "help":
		t, rest, err := c.Find(args[1:])
		switch {
		case err != nil:
			return err
		case len(rest) > 0:
			return unknown(t, rest)
		}
		_, err = io.WriteString(e.stdout, helpText(t))
		return err
	}
	return unknown(c, args)
}

// unknown is a command line whose words name no command under c.
func unknown(c *cobra.Command, args []string) error {
	msg := fmt.Sprintf("%s has no command %q", c.CommandPath(), args[0])
	if !c.HasSubCommands() {
		msg = fmt.Sprintf("%s has no commands under it, and %q is not one", c.CommandPath(), args[0])
	}
	if s := c.SuggestionsFor(args[0]); len(s) > 0 {
		msg += fmt.Sprintf(": did you mean %s?", strings.Join(s, " or "))
	}
	return &usageError{msg: msg, help: c.CommandPath() + " --help"}
}

// nargs takes from lo to hi arguments.
func nargs(lo, hi int) cobra.PositionalArgs {
	return func(c *cobra.Command, args []string) error {
		if len(args) >= lo && len(args) <= hi {
			return nil
		}
		want := fmt.Sprintf("from %d to %d arguments", lo, hi)
		switch {
		case hi == 0:
			want = "no arguments"
		case lo == 1 && hi == 1:
			want = "1 argument"
		case lo == hi:
			want = fmt.Sprintf("%d arguments", lo)
		case lo == 0 && hi == 1:
			want = "at most 1 argument"
		}
		return wrong(c, "%s takes %s, and was given %d", c.CommandPath(), want, len(args))
	}
}

// wrong is a command line that is wrong in a command's own flags or
// arguments: what was wrong, and its usage line.
func wrong(c *cobra.Command, format string, a ...any) error {
	return &usageError{msg: fmt.Sprintf(format, a...), usage: c.UseLine(), help: c.CommandPath() + " --help"}
}

// helpText is a command's help. The top level's lists its commands, then its
// groups, then what holds for all of them; a group's lists its commands; a
// command's says what it does and lists its flags.
func helpText(c *cobra.Command) string {
	var b strings.Builder
	list := func(groups bool) {
		var cmds []*cobra.Command
		width := 0
		for _, s := range c.Commands() {
			if (s.IsAvailableCommand() || s.Name() == "help") && s.HasSubCommands() == groups {
				cmds = append(cmds, s)
				width = max(width, len(s.Name()))
			}
		}
		for _, s := range cmds {
			fmt.Fprintf(&b, "  %-*s  %s\n", width, s.Name(), s.Short)
		}
	}
	switch {
	case !c.HasParent():
		b.WriteString("usage: dromas <command> [arguments]\n\nCommands:\n")
		list(false)
		b.WriteString("\nGroups, each with commands of its own (dromas <group> --help lists them):\n")
		list(true)
		fmt.Fprintf(&b, "\nFlags every command takes:\n%s", c.PersistentFlags().FlagUsages())
		b.WriteString("\n" + about)
	case c.HasSubCommands():
		fmt.Fprintf(&b, "usage: %s <command> [arguments]\n\n%s\n\nCommands:\n", c.CommandPath(), c.Long)
		list(false)
		fmt.Fprintf(&b, "\n%s <command> --help describes one.\n", c.CommandPath())
	default:
		fmt.Fprintf(&b, "usage: %s\n\n%s\n", c.UseLine(), c.Long)
		if c.HasAvailableLocalFlags() {
			fmt.Fprintf(&b, "\nFlags:\n%s", c.LocalFlags().FlagUsages())
		}
	}
	return b.String()
}
