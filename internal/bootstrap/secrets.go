package bootstrap

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/SignalGate/signalgate/internal/cli/redact"
	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/core/credential"
	"github.com/SignalGate/signalgate/internal/envelope"
	"github.com/SignalGate/signalgate/internal/fsperm"
)

// Dirs are the three directories bootstrap secrets writes.
type Dirs struct {
	// DB holds pg_password, ch_password, valkey_password and valkey.conf.
	DB string
	// App holds admin_token (and later init's credentials.json).
	App string
	// Keyring holds the RSA keyring, one <kid hex>.pem per key.
	Keyring string
}

// Targets maps each variable that may supply a secret to the file the step
// writes it to (config.SecretTargets).
func (d Dirs) Targets() config.SecretTargets {
	return config.SecretTargets{
		config.EnvDBPassword:    filepath.Join(d.DB, PGPasswordFile),
		config.EnvCHPassword:    filepath.Join(d.DB, CHPasswordFile),
		config.EnvRedisPassword: filepath.Join(d.DB, ValkeyPasswordFile),
		config.EnvAdminToken:    filepath.Join(d.App, AdminTokenFile),
	}
}

// The modes bootstrap secrets gives its directories and files. The db
// files are world-readable because the databases read them as their own
// users (the Postgres entrypoint reads its password file again as uid 70);
// the app and keyring files are for the image's user only.
const (
	DBDirMode   fs.FileMode = 0o755
	DBFileMode  fs.FileMode = 0o444
	AppDirMode  fs.FileMode = 0o700
	AppFileMode fs.FileMode = 0o400
)

// PasswordBytes is the entropy of a generated database or Valkey password:
// 32 bytes from crypto/rand, written as 43 unpadded base64url characters.
const PasswordBytes = 32

// passwordPattern is what a supplied database or Valkey password must
// match: long enough not to be a placeholder, and made of characters that
// need no quoting in valkey.conf (the Postgres URL escapes any character,
// config.PostgresDSN).
var passwordPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{16,256}$`)

// The valkey.conf directives besides requirepass: Valkey holds only the
// replay guard's nonces, each with a TTL, so it saves nothing to disk and,
// when memory runs short, evicts the nonces closest to expiry. 160 MiB
// (Valkey's mb) holds the nonces of about 3,500 requests a second; compose
// gives the container 256 MiB, room for the process and its fragmentation.
const valkeyConfTail = "save \"\"\nmaxmemory 160mb\nmaxmemory-policy volatile-ttl\n"

// valkeyConf is the valkey.conf for password.
func valkeyConf(password string) []byte {
	return []byte("# Written by signalgate bootstrap secrets from valkey_password.\n" +
		"requirepass " + password + "\n" + valkeyConfTail)
}

// requirepass returns the password of a valkey.conf (its last requirepass
// directive, double quotes removed) and whether it has one.
func requirepass(conf string) (string, bool) {
	var pw string
	found := false
	for _, line := range strings.Split(conf, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && strings.EqualFold(f[0], "requirepass") {
			pw, found = f[1], true
			if len(pw) >= 2 && strings.HasPrefix(pw, `"`) && strings.HasSuffix(pw, `"`) {
				pw = pw[1 : len(pw)-1]
			}
		}
	}
	return pw, found
}

// SecretsOptions is one run of bootstrap secrets.
type SecretsOptions struct {
	Dirs Dirs
	// Supplied holds the values the operator gave (config.LoadBootstrapSecrets).
	Supplied config.BootstrapSecrets
	// RotateAdminToken replaces the admin token with a fresh one.
	RotateAdminToken bool
}

// Action is what a run did to one file.
type Action string

// The actions of a run.
const (
	ActionGenerated Action = "generated" // a fresh value was written
	ActionWritten   Action = "written"   // a supplied value was written
	ActionKept      Action = "kept"      // the file was there and stays as it is
	ActionRotated   Action = "rotated"   // the admin token was replaced
)

// FileResult is one file of a run.
type FileResult struct {
	Path   string
	Action Action
	// From names the variable a written value came from.
	From string
	// Note says more, for the keyring.
	Note string
}

// SecretsResult is what a run did.
type SecretsResult struct {
	Files []FileResult
	// Chowned reports that the run ran as root and gave the files their
	// owners (root for the db files, AppUID for the app and keyring files).
	Chowned bool
}

// secretsEnv is what a run uses from the outside world; tests replace it.
type secretsEnv struct {
	random      io.Reader
	generateKey func() (*rsa.PrivateKey, error)
	chown       func(path string, uid, gid int) error
	euid        func() int
}

var defaultSecretsEnv = secretsEnv{
	random:      rand.Reader,
	generateKey: envelope.GenerateKey,
	chown:       os.Lchown,
	euid:        os.Geteuid,
}

// WriteSecrets runs bootstrap secrets: it writes every secret file that is
// missing, keeps every one that exists, and replaces the admin token only
// with opts.RotateAdminToken. Every supplied value and every existing file
// is checked before anything is written, so a refused run writes nothing.
func WriteSecrets(opts SecretsOptions) (*SecretsResult, error) {
	return defaultSecretsEnv.write(opts)
}

// owner is the owner a root run gives one path.
type owner struct {
	path     string
	uid, gid int
}

// plannedFile is one secret file of a run: the value it holds afterwards,
// and whether the run writes it.
type plannedFile struct {
	path     string
	mode     fs.FileMode
	uid, gid int
	value    string
	write    bool
	action   Action
	from     string
}

func (e secretsEnv) write(opts SecretsOptions) (*SecretsResult, error) {
	d, sup := opts.Dirs, opts.Supplied
	if d.DB == "" || d.App == "" || d.Keyring == "" {
		return nil, errors.New("the db, app and keyring directories must all be set")
	}
	for _, dir := range []string{d.DB, d.App, d.Keyring} {
		if err := checkDir(dir); err != nil {
			return nil, err
		}
	}

	// 1. The supplied values.
	for _, s := range []config.Supplied{sup.DBPassword, sup.CHPassword, sup.RedisPassword} {
		if s.Value != "" && !passwordPattern.MatchString(s.Value) {
			return nil, fmt.Errorf("%s must be 16 to 256 characters of A-Z, a-z, 0-9, '.', '_', '~' and '-' (unset it to have a %d-character one generated)",
				s.From, base64.RawURLEncoding.EncodedLen(PasswordBytes))
		}
	}
	if s := sup.AdminToken; s.Value != "" {
		if opts.RotateAdminToken {
			return nil, fmt.Errorf("--rotate-admin-token draws a fresh admin token, so %s must not be set (to install a token of your choice, remove %s and run bootstrap secrets with it)",
				s.From, filepath.Join(d.App, AdminTokenFile))
		}
		if err := credential.Check(credential.AdminToken, s.Value); err != nil {
			return nil, fmt.Errorf("%s is not a usable admin token: %w (signalgate token new --admin prints one)", s.From, err)
		}
	}

	// 2. The plan, from the files that are there.
	var plans []*plannedFile
	for _, f := range []struct {
		name string
		sup  config.Supplied
	}{
		{PGPasswordFile, sup.DBPassword},
		{CHPasswordFile, sup.CHPassword},
		{ValkeyPasswordFile, sup.RedisPassword},
	} {
		p, err := e.plan(filepath.Join(d.DB, f.name), f.sup, DBFileMode, 0, 0, e.newPassword)
		if err != nil {
			return nil, err
		}
		plans = append(plans, p)
	}
	valkeyPassword := plans[2].value

	confPath := filepath.Join(d.DB, ValkeyConfFile)
	conf := &plannedFile{path: confPath, mode: DBFileMode}
	existing, present, err := readSecret(confPath)
	if err != nil {
		return nil, err
	}
	if present {
		if pw, ok := requirepass(existing); !ok || pw != valkeyPassword {
			return nil, fmt.Errorf("%s does not require the password in %s: remove %s and run bootstrap secrets again to have it written from %s",
				confPath, filepath.Join(d.DB, ValkeyPasswordFile), ValkeyConfFile, ValkeyPasswordFile)
		}
		conf.action = ActionKept
	} else {
		conf.value, conf.write, conf.action = string(valkeyConf(valkeyPassword)), true, ActionGenerated
	}
	plans = append(plans, conf)

	token, err := e.planAdminToken(filepath.Join(d.App, AdminTokenFile), sup.AdminToken, opts.RotateAdminToken)
	if err != nil {
		return nil, err
	}
	plans = append(plans, token)

	keys, err := scanKeyring(d.Keyring)
	if err != nil {
		return nil, err
	}

	// 3. The writes.
	root := e.euid() == 0
	res := &SecretsResult{Chowned: root}
	for _, dir := range []struct {
		path string
		mode fs.FileMode
	}{{d.DB, DBDirMode}, {d.App, AppDirMode}, {d.Keyring, AppDirMode}} {
		if err := ensureDir(dir.path, dir.mode); err != nil {
			return nil, err
		}
		if err := os.Chmod(dir.path, dir.mode); err != nil {
			return nil, err
		}
	}
	for _, p := range plans {
		if p.write {
			data := []byte(p.value)
			if err := writeAtomic(p.path, data, p.mode); err != nil {
				return nil, err
			}
		} else if err := keepPrivate(p.path, p.mode); err != nil {
			return nil, err
		}
		res.Files = append(res.Files, FileResult{Path: p.path, Action: p.action, From: p.from})
	}

	keyFiles := make([]string, 0, len(keys)+1)
	if len(keys) == 0 {
		priv, err := e.generateKey()
		if err != nil {
			return nil, fmt.Errorf("generate the first RSA key: %w", err)
		}
		k, err := envelope.WriteKeyFile(d.Keyring, priv)
		if err != nil {
			return nil, err
		}
		keyFiles = append(keyFiles, k.File)
		res.Files = append(res.Files, FileResult{Path: k.File, Action: ActionGenerated, Note: "the first RSA key, kid " + k.KID.String()})
	} else {
		for _, k := range keys {
			if err := keepPrivate(k.Path, AppFileMode); err != nil {
				return nil, err
			}
			keyFiles = append(keyFiles, k.Path)
		}
		res.Files = append(res.Files, FileResult{Path: d.Keyring, Action: ActionKept,
			Note: fmt.Sprintf("%d %s, newest %s", len(keys), plural(len(keys), "key", "keys"), keys[0].Key.KID)})
	}

	if root {
		owned := []owner{{d.DB, 0, 0}, {d.App, AppUID, AppGID}, {d.Keyring, AppUID, AppGID}}
		for _, p := range plans {
			owned = append(owned, owner{p.path, p.uid, p.gid})
		}
		for _, f := range keyFiles {
			owned = append(owned, owner{f, AppUID, AppGID})
		}
		for _, o := range owned {
			if err := e.chown(o.path, o.uid, o.gid); err != nil {
				return nil, fmt.Errorf("chown %s: %w", o.path, err)
			}
		}
	}
	return res, nil
}

// keepPrivate gives a file the run keeps its mode and, on Windows, an
// access list that lets no broad group read it (fsperm.RestrictFile).
func keepPrivate(path string, mode fs.FileMode) error {
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	return fsperm.RestrictFile(path)
}

// plan decides what happens to one password file: an existing value stays
// (a supplied one must equal it), else the supplied value or a generated
// one is written.
func (e secretsEnv) plan(path string, sup config.Supplied, mode fs.FileMode, uid, gid int, generate func() (string, error)) (*plannedFile, error) {
	existing, present, err := readSecret(path)
	if err != nil {
		return nil, err
	}
	p := &plannedFile{path: path, mode: mode, uid: uid, gid: gid}
	switch {
	case present && sup.Value != "" && sup.Value != existing:
		return nil, fmt.Errorf("%s differs from the existing %s, which is kept: bootstrap secrets never replaces a secret (supply the value the file holds, or remove the file first; a database that was initialised with it keeps it)",
			sup.From, path)
	case present:
		p.value, p.action = existing, ActionKept
	case sup.Value != "":
		p.value, p.write, p.action, p.from = sup.Value, true, ActionWritten, sup.From
	default:
		v, err := generate()
		if err != nil {
			return nil, err
		}
		p.value, p.write, p.action = v, true, ActionGenerated
	}
	return p, nil
}

// planAdminToken decides what happens to admin_token: rotate draws a fresh
// token whatever is there, a file saved as UTF-16 included; otherwise an
// existing token stays (it must be a usable one, and a supplied one must
// equal it), else the supplied token or a fresh one is written. A token
// file that is refused names --rotate-admin-token, the way out.
func (e secretsEnv) planAdminToken(path string, sup config.Supplied, rotate bool) (*plannedFile, error) {
	if !rotate {
		p, err := e.plan(path, sup, AppFileMode, AppUID, AppGID, e.newAdminToken)
		if errors.Is(err, config.ErrUTF16) {
			return nil, fmt.Errorf("%w, or run bootstrap secrets --rotate-admin-token to replace it", err)
		}
		if err != nil {
			return nil, err
		}
		if p.action == ActionKept {
			if err := credential.Check(credential.AdminToken, p.value); err != nil {
				return nil, fmt.Errorf("%s does not hold a usable admin token (%w): run bootstrap secrets --rotate-admin-token to replace it", path, err)
			}
		}
		return p, nil
	}
	_, present, err := readSecret(path)
	if errors.Is(err, config.ErrUTF16) {
		present, err = true, nil // the rotation replaces it
	}
	if err != nil {
		return nil, err
	}
	v, err := e.newAdminToken()
	if err != nil {
		return nil, err
	}
	p := &plannedFile{path: path, mode: AppFileMode, uid: AppUID, gid: AppGID, value: v, write: true, action: ActionGenerated}
	if present {
		p.action = ActionRotated
	}
	return p, nil
}

// newPassword draws a database or Valkey password.
func (e secretsEnv) newPassword() (string, error) {
	b := make([]byte, PasswordBytes)
	if _, err := io.ReadFull(e.random, b); err != nil {
		return "", fmt.Errorf("generate a password: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// newAdminToken draws an admin token.
func (e secretsEnv) newAdminToken() (string, error) {
	return credential.NewFrom(credential.AdminToken, e.random)
}

// scanKeyring returns the keys of the keyring directory (none when it does
// not exist), newest first, refusing a directory serve would refuse: a .pem
// file that is not a keyring key, or the test-only key.
func scanKeyring(dir string) ([]envelope.KeyFile, error) {
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	files, err := envelope.ScanDir(dir)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		if f.Err != nil {
			return nil, fmt.Errorf("the keyring %s: %w (serve would refuse it; fix or remove the file)", dir, f.Err)
		}
		if f.TestOnly() {
			return nil, fmt.Errorf("the keyring %s: %w", dir, envelope.ErrTestOnlyKey)
		}
	}
	return files, nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// secretsCommand is `signalgate bootstrap secrets`.
func secretsCommand(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("signalgate bootstrap secrets", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	rotate := flags.Bool("rotate-admin-token", false, "replace the admin token")
	dbDir := flags.String("db-dir", config.DefaultDBSecretsDir, "the db secrets directory")
	appDir := flags.String("app-dir", config.DefaultAppSecretsDir, "the app secrets directory")
	keyringDir := flags.String("keyring-dir", "", "the keyring directory")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, Usage)
			return 0
		}
		fmt.Fprintf(stderr, "signalgate bootstrap secrets: %v\n\n%s", redact.FlagError(err), Usage)
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintf(stderr, "signalgate bootstrap secrets: unexpected arguments %s\n\n%s", redact.Quotes(flags.Args()), Usage)
		return 2
	}
	if *keyringDir == "" {
		*keyringDir = config.BootstrapKeyringDir()
	}
	// A directory may be a key or a URL typed in the wrong place: the
	// report's paths and every message print it as <redacted> then, and
	// a file error naming a parent of it (MkdirAll) goes through
	// redact.Error.
	stdout = redact.Writer(stdout, *dbDir, *appDir, *keyringDir)
	stderr = redact.Writer(stderr, *dbDir, *appDir, *keyringDir)
	dirs := Dirs{DB: *dbDir, App: *appDir, Keyring: *keyringDir}
	supplied, err := config.LoadBootstrapSecrets(dirs.Targets())
	if err != nil {
		fmt.Fprintf(stderr, "signalgate bootstrap secrets: %v\n", redact.Error(err))
		return 1
	}
	res, err := WriteSecrets(SecretsOptions{Dirs: dirs, Supplied: supplied, RotateAdminToken: *rotate})
	if err != nil {
		fmt.Fprintf(stderr, "signalgate bootstrap secrets: %v\n", redact.Error(err))
		return 1
	}
	writeSecretsReport(stdout, res)
	return 0
}

// writeSecretsReport prints one line per file and what to do next. It
// never prints a secret.
func writeSecretsReport(w io.Writer, res *SecretsResult) {
	rotated := false
	for _, f := range res.Files {
		line := fmt.Sprintf("%-9s %s", f.Action, f.Path)
		switch {
		case f.From != "":
			line += " (from " + f.From + ")"
		case f.Note != "":
			line += " (" + f.Note + ")"
		}
		fmt.Fprintln(w, line)
		rotated = rotated || f.Action == ActionRotated
	}
	if !res.Chowned {
		fmt.Fprintf(w, "not running as root: the files keep your user as their owner (in the container image this step runs as root and gives the app and keyring files to uid %d)\n", AppUID)
	}
	if rotated {
		fmt.Fprintln(w, "the admin token changed: restart the server so it reads the new one (docker compose restart server); the old token stops working then")
	}
}
