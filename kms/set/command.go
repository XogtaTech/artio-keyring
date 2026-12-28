package set

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xogtatech/artio-keyring/kms/open"
)

// Command is the command line for a vault's key sets. Each vault's program has it as a
// subcommand, so that one binary on the vault host, and any of them on an approver's
// machine, is all there is to install.
type Command struct {
	Program string   // how it is called, for the messages
	Kinds   []string // the kinds of key the vault has
	// Plain are the keys as the vault has them before its first set, and its id. It is
	// called for init alone.
	Plain func(ctx context.Context) (vault string, keys Keys, err error)
	// New makes a key of a kind.
	New func(kind string) ([]byte, error)
	// Needed asks the vault's database whether a row still needs a key.
	Needed Needed
	// The rest is for a vault whose database keeps its own record of the versions there
	// were; each may be nil.
	//
	// Highest is the highest version of a kind that the database knows of, or zero. A new
	// key gets a number above it, though the set may be an older one that was put back.
	Highest func(ctx context.Context, kind string) (int, error)
	// Disposable is whether a version was never in use, so that it may be removed though
	// it is the newest.
	Disposable func(ctx context.Context, n Key) (bool, error)
	// Activating is called before the link moves, with the keys that are new to the vault
	// and the names of those that go. An error leaves the vault as it is. It may be called
	// again for the same keys: a kill can come between it and the link.
	Activating func(ctx context.Context, vault string, added Keys, removed []Key) error
	// PlainIs names what else has the vault's keys, outside any KMS, until "forgotten" is
	// recorded. Until then no move to another KMS is taken up: that copy needs no approver.
	PlainIs string
	// PlainThere is an error if such a copy can be seen from here, and "forgotten" then
	// records nothing. That there is none anywhere, nobody can see.
	PlainThere func() error
	// Flags adds the program's own, and Before runs once they are read.
	Flags  func(*flag.FlagSet)
	Before func() error

	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Log            *slog.Logger
}

const usage = `usage: %[1]s <command>

On an approver's machine, with -kms, -kms-key and -identity of the approver:
  approver-new      make an approver's key in -approver-key; prints what the vault takes
  approver-prove    print that again
  approve           show -request, and sign it when the answer is yes; prints the approval

On the vault host, with -base:
  init              the first set, of the keys the vault has now
  request-switch    print the request for an approval to move to another KMS
  switch            prepare that move with -approval
  request-retire    print the request to give up the previous KMS
  retire            prepare that with -approval
  back              prepare the way back to the previous KMS
  add               prepare one new key each of -kind, a rotation
  rewrap            prepare every key wrapped again, by the KMS keys' current versions
  remove            prepare the sets without each -key, <kind>.<version>, that no row needs
  identity          prepare a renewed -identity, for the previous KMS with -previous
  activate          put -prepared in use, once it opens to the same keys as the set in use
  forgotten         record that the keys' other copy, outside any KMS, was destroyed, with every
                    backup of it. You state that: no command can see it
  tidy              remove what changes left behind; after the vault was restarted. A set that was
                    in use goes only when all its keys are in the present one
  check             open every key, or those of each -kind, through the previous KMS as well
  status            what there is, without asking a KMS
  digest            one line that changes with any file of the active sets

A set whose KMS does not answer cannot be compared: activate then changes nothing, and tidy keeps
it, and both name it. If its KMS is lost for good, state that with -kms-lost and that name. It counts
for that one set, and nothing can check it.

What prepares prints a directory. The vault uses it after activate and a restart.
`

// Run is the command. It returns an error to print, and exits nowhere.
func (c Command) Run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Fprintf(c.Stderr, usage, c.Program)
		return errors.New("which command?")
	}
	var (
		fs   = flag.NewFlagSet(c.Program+" "+args[0], flag.ContinueOnError)
		base = fs.String("base", "", "the vault's key directory")
		to   = Target{Keys: map[string]string{}}

		approverKey  = fs.String("approver-key", "", "the file with the approver's wrapped key")
		request      = fs.String("request", "", "the file with a request")
		approval     = fs.String("approval", "", "the file with an approval")
		prepared     = fs.String("prepared", "", "the directory a command printed")
		previousCust = fs.String("previous-custodian", "", "the previous KMS's identity that may wrap, a directory")
		valid        = fs.Duration("valid", 24*time.Hour, "how long an approval may be used")
		ofPrevious   = fs.Bool("previous", false, "with identity: the one for the previous KMS")
		lost         = fs.String("kms-lost", "", "with activate or tidy, the directory of a key set that does not open, set-...: you state that its KMS is gone for good")
		kinds        []string
		remove       []Key
	)
	fs.SetOutput(c.Stderr)
	fs.StringVar(&to.KMS, "kms", "", "the KMS: "+open.Names())
	fs.Func("kms-key", "<kind>=<KMS key>, for each kind of key; for an approver the KMS key alone", func(v string) error {
		kind, name, ok := strings.Cut(v, "=")
		if !ok {
			kind, name = ApproverKind, v
		}
		to.Keys[kind] = name
		return nil
	})
	fs.StringVar(&to.Identity, "identity", "", "the identity that opens, a directory with "+settingsFile)
	fs.StringVar(&to.Custodian, "custodian", "", "the identity that wraps, a directory with "+settingsFile)
	fs.StringVar(&to.Approver, "approver", "", "what approver-new printed for this KMS")
	fs.Func("kind", "the kind of a new key; may be given again", func(v string) error { kinds = append(kinds, v); return nil })
	if c.Flags != nil {
		c.Flags(fs)
	}
	fs.Func("key", "a key to remove, <kind>.<version>; may be given again", func(v string) error {
		m := keyFile.FindStringSubmatch(v)
		if m == nil {
			return errors.New("not <kind>.<version>")
		}
		n, err := strconv.Atoi(m[2])
		remove = append(remove, Key{m[1], n})
		return err
	})
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected %q", fs.Arg(0))
	}
	if c.Before != nil {
		if err := c.Before(); err != nil {
			return err
		}
	}
	prepare := func(dir string, err error) error {
		if err == nil {
			_, err = fmt.Fprintln(c.Stdout, dir)
		}
		return err
	}
	target := func() error {
		if !slices.Equal(slices.Sorted(maps.Keys(to.Keys)), slices.Sorted(slices.Values(c.Kinds))) {
			return fmt.Errorf("-kms-key is needed once for each of %s", strings.Join(c.Kinds, ", "))
		}
		return nil
	}

	if strings.HasPrefix(args[0], "approve") {
		return c.approver(ctx, args[0], to, *approverKey, *request)
	}
	if *base == "" {
		return errors.New("-base is needed")
	}
	if err := vet(*base, to.Identity, to.Custodian, *previousCust); err != nil {
		return err
	}
	switch args[0] {
	case "init":
		if err := target(); err != nil {
			return err
		}
		vault, keys, err := c.Plain(ctx)
		if err != nil {
			return err
		}
		defer keys.Clear()
		return prepare(Init(ctx, c.Log, *base, vault, keys, to))
	case "forgotten":
		if c.PlainThere != nil {
			if err := c.PlainThere(); err != nil {
				return fmt.Errorf("nothing was recorded: %w", err)
			}
		}
		return Forgotten(*base)
	case "request-switch":
		if err := target(); err != nil {
			return err
		}
		if err := c.forgotten(*base); err != nil {
			return err
		}
		return c.show(Request(ctx, c.Log, *base, Switch, to, *valid))
	case "request-retire":
		return c.show(Request(ctx, c.Log, *base, Retire, Target{}, *valid))
	case "switch", "retire":
		b, err := os.ReadFile(*approval)
		if err != nil {
			return fmt.Errorf("-approval: %w", err)
		}
		if args[0] == "retire" {
			return prepare(PrepareRetire(ctx, c.Log, *base, string(b)))
		}
		if err := target(); err != nil {
			return err
		}
		if err := c.forgotten(*base); err != nil {
			return err
		}
		return prepare(PrepareSwitch(ctx, c.Log, *base, to, string(b)))
	case "back":
		return prepare(PrepareBack(ctx, c.Log, *base))
	case "add":
		add, err := c.fresh(ctx, *base, kinds)
		if err != nil {
			return err
		}
		defer add.Clear()
		return prepare(PrepareAdd(ctx, c.Log, *base, add, to.Custodian, *previousCust))
	case "rewrap":
		return prepare(PrepareRewrap(ctx, c.Log, *base, to.Custodian, *previousCust))
	case "remove":
		if len(remove) == 0 {
			return errors.New("-key is needed")
		}
		if err := prepare(prepareRemove(ctx, c.Log, *base, remove, c.Needed, c.Disposable)); err != nil {
			return err
		}
		fmt.Fprintln(c.Stderr, "Restart the vault after activate and before tidy: until then it writes rows under the version that goes. "+
			"A backup, a dump or a data directory that was set aside can still need it.")
		return nil
	case "identity":
		return prepare(PrepareIdentity(ctx, c.Log, *base, to.Identity, *ofPrevious))
	case "activate":
		return activate(ctx, c.Log, *base, *prepared, c.Activating, *lost)
	case "tidy":
		unlock, err := lock(*base)
		if err != nil {
			return err
		}
		defer unlock()
		return tidy(ctx, c.Log, *base, c.Needed, *lost)
	case "check":
		return Check(ctx, c.Log, *base, c.Stdout, kinds...)
	case "status":
		return Status(c.Log, *base, c.Stdout)
	case "digest":
		d, err := Digest(*base)
		if err == nil {
			_, err = fmt.Fprintln(c.Stdout, d)
		}
		return err
	}
	fmt.Fprintf(c.Stderr, usage, c.Program)
	return fmt.Errorf("there is no command %q", args[0])
}

// forgotten refuses a move while the keys may have a copy that needs no approver.
func (c Command) forgotten(base string) error {
	if _, err := os.Stat(filepath.Join(base, forgottenFile)); err != nil && c.PlainIs != "" {
		return fmt.Errorf("the vault's keys may still be in %s, where no approver is asked for them. Destroy that copy, record it with "+
			"%s forgotten, and then move", c.PlainIs, c.Program)
	}
	return nil
}

func (c Command) show(raw []byte, err error) error {
	if err != nil {
		return err
	}
	words, err := Words(raw)
	if err != nil {
		return err
	}
	fmt.Fprint(c.Stderr, words)
	_, err = c.Stdout.Write(raw)
	return err
}

// approver has the approver's three commands. None of them touches a vault.
func (c Command) approver(ctx context.Context, what string, to Target, keyFile, request string) error {
	if to.KMS == "" || to.Keys[ApproverKind] == "" || to.Identity == "" || keyFile == "" {
		return errors.New("-kms, -kms-key, -identity and -approver-key are needed")
	}
	k, err := Meta{KMS: to.KMS, Keys: to.Keys}.keeper(to.Identity, c.Log)
	if err != nil {
		return err
	}
	defer k.Close(ctx)
	if what == "approver-new" {
		form, approver, err := NewApprover(ctx, k)
		if err != nil {
			return err
		}
		if err := writeFile(keyFile, []byte(form+"\n")); err != nil {
			return err
		}
		if err := syncDir(filepath.Dir(keyFile)); err != nil {
			return err
		}
		return c.pin(approver)
	}
	form, err := os.ReadFile(keyFile) // #nosec G304 -- the file the approver names
	if err != nil {
		return err
	}
	if what == "approver-prove" {
		approver, err := ProveApprover(ctx, k, string(form))
		if err != nil {
			return err
		}
		return c.pin(approver)
	}
	if what != "approve" {
		return fmt.Errorf("there is no command %q", what)
	}
	raw, err := os.ReadFile(request) // #nosec G304 -- as above
	if err != nil {
		return fmt.Errorf("-request: %w", err)
	}
	words, err := Words(raw)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stderr, "%s\nType 'yes' to sign this: ", words)
	answer, _ := bufio.NewReader(c.Stdin).ReadString('\n')
	if strings.TrimSpace(answer) != "yes" {
		return errors.New("not signed")
	}
	signed, err := Approve(ctx, k, string(form), raw)
	if err != nil {
		return err
	}
	_, err = io.WriteString(c.Stdout, signed)
	return err
}

func (c Command) pin(approver string) error {
	pin, err := PinOf(approver)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Stderr, "approver %s\n", Fingerprint(pin))
	_, err = fmt.Fprintln(c.Stdout, approver)
	return err
}

// fresh makes the next version of each kind: above every one that the set has, had, or
// that the vault's database knows of. A number that was used once names one key for ever.
func (c Command) fresh(ctx context.Context, base string, kinds []string) (Keys, error) {
	cur, err := Load(filepath.Join(base, link, "current"))
	if err != nil {
		return nil, err
	}
	if len(kinds) == 0 {
		return nil, errors.New("-kind is needed")
	}
	gone, err := cur.lines(removedFile)
	if err != nil {
		return nil, err
	}
	add := Keys{}
	for _, kind := range kinds {
		names, err := cur.Names(kind)
		if err != nil {
			return nil, err
		}
		if len(names) == 0 {
			return nil, fmt.Errorf("the vault has no %s key", kind)
		}
		highest := names[len(names)-1].Version
		for _, name := range gone {
			if m := keyFile.FindStringSubmatch(name); m != nil && m[1] == kind {
				n, err := strconv.Atoi(m[2])
				if err != nil {
					return nil, err
				}
				highest = max(highest, n)
			}
		}
		if c.Highest != nil {
			known, err := c.Highest(ctx, kind)
			if err != nil {
				return nil, fmt.Errorf("no key was made: the vault's database did not say which versions of %s there were: %w", kind, err)
			}
			highest = max(highest, known)
		}
		k, err := c.New(kind)
		if err != nil {
			return nil, err
		}
		add[Key{kind, highest + 1}] = k
	}
	return add, nil
}

// OpenCurrent opens the keys in use, of the kinds given, for a start. It needs the KMS
// in use and nothing of the previous one; about that it warns.
//
// The link is followed once: a set that is put in use meanwhile is the next start's.
func OpenCurrent(ctx context.Context, log *slog.Logger, dir string, kinds ...string) (vault string, keys Keys, err error) {
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return "", nil, fmt.Errorf("the key set: %w", err)
	}
	s, err := Load(dir)
	if err != nil {
		return "", nil, err
	}
	keys, pins, err := s.Open(ctx, log, kinds...)
	if err != nil {
		if _, serr := os.Stat(filepath.Join(filepath.Dir(dir), "previous")); serr == nil {
			err = fmt.Errorf("%w. The previous KMS is kept: the vault can go back to it (key-custody back)", err)
		}
		return "", nil, err
	}
	if kept, err := s.keepsPrevious(pins); err != nil {
		log.Warn("the previous KMS", "error", err.Error())
	} else if kept {
		if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "previous", metaFile)); err != nil {
			log.Warn("the previous KMS was not retired and its key set is not here; no key can be rotated until it is restored or retired", "error", err.Error())
		}
	}
	return s.Vault, keys, nil
}

// Current is where the set in use is, below a base.
func Current(base string) string { return filepath.Join(base, link, "current") }

// Check opens every key through both KMSs and compares them. A previous KMS that does
// not answer is said, and is no error: the vault does not need it now. With kinds it
// opens those alone, so that where services have a kind each, no process has them all.
func Check(ctx context.Context, log *slog.Logger, base string, out io.Writer, kinds ...string) error {
	cur, err := Load(Current(base))
	if err != nil {
		return err
	}
	keys, pins, err := cur.Open(ctx, log, kinds...)
	if err != nil {
		return err
	}
	defer keys.Clear()
	fmt.Fprintf(out, "current: %s opens %s; its approver is %s\n", cur.KMS, strings.Join(keys.names(), " "), Fingerprint(pins.Approver))
	cur.sayCA("current", log, out)
	kept, err := cur.keepsPrevious(pins)
	switch {
	case err != nil:
		return err
	case pins.Previous == "":
		fmt.Fprintln(out, "previous: none")
	case !kept:
		fmt.Fprintf(out, "previous: retired by its approver %s\n", Fingerprint(pins.Previous))
	default:
		if err := holds(ctx, log, filepath.Join(base, link, "previous"), keys, kinds...); err != nil {
			fmt.Fprintf(out, "previous: WARNING, not retired and it does not open the vault's keys: %v. No key can be rotated and there is no way back until it does. "+
				"Retire it if it is to go (approver %s)\n", err, Fingerprint(pins.Previous))
		} else {
			fmt.Fprintf(out, "previous: opens the same keys; its approver is %s\n", Fingerprint(pins.Previous))
			if prev, err := Load(filepath.Join(base, link, "previous")); err == nil {
				prev.sayCA("previous", log, out)
			}
		}
	}
	return nil
}

// caWarning is how long before a KMS's CA ends that check and status say so. The vault
// runs on after it and cannot start, and another CA needs the approver.
const caWarning = 90 * 24 * time.Hour

func (s *Set) sayCA(what string, log *slog.Logger, out io.Writer) {
	for _, kind := range slices.Sorted(maps.Keys(s.Meta.Keys)) {
		k, err := s.keeper(identityFor(filepath.Join(s.Dir, identityDir), kind), log)
		if err != nil {
			fmt.Fprintf(out, "%s: WARNING, the settings of its KMS: %v\n", what, err)
			return
		}
		_, until, err := s.where(k.Provider, s.Meta.Keys[kind])
		if err == nil && until.IsZero() {
			fmt.Fprintf(out, "%s: its settings name no CA file, so its KMS is verified with what this process takes for the system's roots, which SSL_CERT_FILE changes. "+
				"That is usual for a cloud's KMS. For one on your own network, name the file with its CA\n", what)
			return
		}
		if err == nil && !until.IsZero() && time.Until(until) < caWarning {
			fmt.Fprintf(out, "%s: WARNING, the last CA certificate that its KMS is verified with ends on %s. After that the vault cannot start. "+
				"Move to the same KMS with a CA file that has the next one as well, which its approver signs\n", what, until.Format(time.DateOnly))
			return
		}
	}
}

// Status says what is on disk.
func Status(log *slog.Logger, base string, out io.Writer) error {
	a, err := LoadActive(base)
	if a == nil || a.Current == nil {
		return err
	}
	said, serr := a.Current.said()
	if serr != nil {
		return serr
	}
	pins := said.Pins
	fmt.Fprintf(out, "vault %s on %s, approver %s\n", a.Current.Vault, a.Current.KMS, Fingerprint(pins.Approver))
	a.Current.sayCA("current", log, out)
	kept, kerr := a.Current.keepsPrevious(pins)
	switch {
	case kerr != nil:
		fmt.Fprintf(out, "previous: %v\n", kerr)
	case pins.Previous == "":
		fmt.Fprintln(out, "previous: none")
	case !kept:
		fmt.Fprintln(out, "previous: retired")
	case err != nil || a.Previous == nil:
		fmt.Fprintln(out, "previous: WARNING, not retired and its key set is not here")
	default:
		fmt.Fprintf(out, "previous: %s, kept; approver %s\n", a.Previous.KMS, Fingerprint(pins.Previous))
		a.Previous.sayCA("previous", log, out)
	}
	return nil
}

// Digest is of the active sets, so that a copy elsewhere can be compared.
func Digest(base string) (string, error) {
	a, err := LoadActive(base)
	if err != nil {
		return "", err
	}
	return a.digest()
}
