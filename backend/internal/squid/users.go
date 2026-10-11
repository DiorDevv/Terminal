package squid

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
)

// UserManager manages Squid proxy users: an htpasswd-format credentials
// file, plus the squid.conf directives (auth_param + ACL) that make Squid
// require and check that authentication.
type UserManager struct {
	PasswdPath  string
	ACLName     string
	HelperPath  string
	HtpasswdBin string
	// CredentialsTTL is how long squid remembers a successful login
	// ("auth_param basic credentialsttl"). It is also how long a deleted
	// account or a replaced password keeps working, because squid does not ask
	// the helper again until the cached login expires and a reload does not clear
	// it. Empty means DefaultCredentialsTTL.
	CredentialsTTL string
	confMgr        *Manager

	// mu serialises htpasswd runs, which rewrite the whole passwd file.
	mu sync.Mutex
}

func NewUserManager(passwdPath, aclName, helperPath, htpasswdBin string, confMgr *Manager) *UserManager {
	return &UserManager{
		PasswdPath:  passwdPath,
		ACLName:     aclName,
		HelperPath:  helperPath,
		HtpasswdBin: htpasswdBin,
		confMgr:     confMgr,
	}
}

// DefaultCredentialsTTL bounds how long a deleted account or an old password
// still works. Squid's own default is 2 hours, which is far too long for that.
const DefaultCredentialsTTL = "1 minute"

// legacyCredentialsTTLLine is what earlier versions of the panel wrote.
const legacyCredentialsTTLLine = "auth_param basic credentialsttl 2 hours"

// authBlockMarker opens the panel's proxy-authentication block in squid.conf.
const authBlockMarker = "# --- squidadmin: proxy authentication ---"

var credentialsTTLPattern = regexp.MustCompile(`^[1-9][0-9]{0,5} (second|seconds|minute|minutes|hour|hours)$`)

// ValidCredentialsTTL reports whether s is a value squid accepts and the panel
// is willing to write ("30 seconds", "1 minute", "2 hours").
func ValidCredentialsTTL(s string) bool { return credentialsTTLPattern.MatchString(s) }

func (u *UserManager) credentialsTTLLine() string {
	ttl := u.CredentialsTTL
	if !ValidCredentialsTTL(ttl) {
		ttl = DefaultCredentialsTTL
	}
	return "auth_param basic credentialsttl " + ttl
}

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9_.-]{3,32}$`)

func validateUsername(username string) error {
	if !usernamePattern.MatchString(username) {
		return fmt.Errorf("invalid username: only letters, digits, '.', '_', '-' allowed, 3-32 chars")
	}
	return nil
}

func (u *UserManager) ListUsers() ([]string, error) {
	f, err := os.Open(u.PasswdPath)
	if os.IsNotExist(err) {
		return []string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open passwd file: %w", err)
	}
	defer f.Close()

	var users []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if name, _, ok := strings.Cut(line, ":"); ok {
			users = append(users, name)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read passwd file: %w", err)
	}

	return users, nil
}

// AddUser creates or updates a proxy user's password via htpasswd, which
// owns the file's hashing format so we never handle raw password hashing
// ourselves.
func (u *UserManager) AddUser(username, password string) error {
	if err := validateUsername(username); err != nil {
		return err
	}
	if len(password) < 4 {
		return fmt.Errorf("password must be at least 4 characters")
	}

	u.mu.Lock()
	defer u.mu.Unlock()

	// -i reads the password from stdin, so it never appears in the process
	// list (unlike -b, which takes it as a command-line argument).
	args := []string{"-i"}
	if _, err := os.Stat(u.PasswdPath); os.IsNotExist(err) {
		args = append(args, "-c")
	}
	args = append(args, u.PasswdPath, username)

	cmd := exec.Command(u.HtpasswdBin, args...)
	cmd.Stdin = strings.NewReader(password + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("htpasswd failed: %s", string(out))
	}

	return nil
}

func (u *UserManager) RemoveUser(username string) error {
	if err := validateUsername(username); err != nil {
		return err
	}

	u.mu.Lock()
	defer u.mu.Unlock()

	if _, err := os.Stat(u.PasswdPath); os.IsNotExist(err) {
		return nil
	}

	cmd := exec.Command(u.HtpasswdBin, "-D", u.PasswdPath, username)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("htpasswd failed: %s", string(out))
	}

	return nil
}

// ErrForeignAuth means squid.conf already logs users in some other way (AD /
// Kerberos, NTLM, LDAP, another password file). Adding the panel's own basic
// login next to it would make browsers ask everyone for a password, so proxy
// accounts are refused instead.
var ErrForeignAuth = errors.New("proxy login is already set up outside the panel")

// ForeignAuth reports the login schemes squid.conf configures that are not the
// panel's own (empty when there are none). Lines inside the panel's blocks are
// its own; a basic login on the panel's helper and password file is too.
func (u *UserManager) ForeignAuth() (string, error) {
	content, err := u.confMgr.ReadConfig()
	if err != nil {
		return "", err
	}
	return foreignAuthIn(content, u.HelperPath, u.PasswdPath), nil
}

func foreignAuthIn(content, helper, passwd string) string {
	var found []string
	inPanel := false
	for _, l := range strings.Split(content, "\n") {
		t := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(t, managedBlockEndPrefix):
			inPanel = false
			continue
		case strings.HasPrefix(t, managedBlockPrefix):
			inPanel = true
			continue
		}
		f := strings.Fields(t)
		if inPanel || len(f) < 4 || f[0] != "auth_param" || f[2] != "program" {
			continue
		}
		if f[1] == "basic" && len(f) == 5 && f[3] == helper && f[4] == passwd {
			continue
		}
		found = append(found, f[1]+" ("+f[3]+")")
	}
	return strings.Join(found, ", ")
}

// EnsureAuthDirectives makes sure squid.conf requires proxy authentication
// for any traffic that isn't already allowed by an earlier rule (e.g. the
// existing "allow localhost" rules keep working unauthenticated). It's
// idempotent and best-effort, like BlacklistManager.EnsureDirectives.
func (u *UserManager) EnsureAuthDirectives() error {
	return u.confMgr.Update("proxy authentication enabled", u.ensureAuthIn)
}

// ensureAuthIn is EnsureAuthDirectives as a pure edit of the config text.
func (u *UserManager) ensureAuthIn(content string) (string, error) {
	if strings.Contains(content, authBlockMarker) {
		return content, nil
	}
	block := []string{
		authBlockMarker,
		fmt.Sprintf("auth_param basic program %s %s", u.HelperPath, u.PasswdPath),
		"auth_param basic realm Squid Proxy",
		u.credentialsTTLLine(),
		fmt.Sprintf("acl %s proxy_auth REQUIRED", u.ACLName),
		fmt.Sprintf("http_access allow %s", u.ACLName),
		"# --- end squidadmin ---",
	}
	lines := strings.Split(content, "\n")
	lines = insertAt(lines, beforeFinalDenyAll(lines), block)
	return strings.Join(lines, "\n"), nil
}

// MigrateAuthDirectives replaces the credentials cache time earlier versions
// wrote (2 hours) with the configured one, inside the panel's own
// authentication block only. A value someone set by hand is left alone, and
// nothing is added when proxy authentication was never enabled. It reports
// whether squid.conf changed, so the caller can reload.
func (u *UserManager) MigrateAuthDirectives() (changed bool, err error) {
	err = u.confMgr.Update("proxy authentication: credentials cache 2 hours -> "+u.credentialsTTLLine()[len("auth_param basic credentialsttl "):],
		func(content string) (string, error) {
			lines := strings.Split(content, "\n")
			in := false
			for i, l := range lines {
				switch t := strings.TrimSpace(l); {
				case t == authBlockMarker:
					in = true
				case strings.HasPrefix(t, "# --- end squidadmin"):
					in = false
				case in && t == legacyCredentialsTTLLine:
					lines[i] = u.credentialsTTLLine()
					changed = true
				}
			}
			if !changed {
				return content, nil
			}
			return strings.Join(lines, "\n"), nil
		})
	return changed && err == nil, err
}
