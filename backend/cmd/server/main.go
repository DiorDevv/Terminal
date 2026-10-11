package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/joho/godotenv"

	"squidadmin/backend/internal/api"
	"squidadmin/backend/internal/api/handlers"
	"squidadmin/backend/internal/api/origin"
	"squidadmin/backend/internal/audit"
	"squidadmin/backend/internal/auth"
	"squidadmin/backend/internal/backup"
	"squidadmin/backend/internal/config"
	"squidadmin/backend/internal/db"
	"squidadmin/backend/internal/doctor"
	"squidadmin/backend/internal/monitor"
	"squidadmin/backend/internal/preflight"
	"squidadmin/backend/internal/secret"
	"squidadmin/backend/internal/squid"
	"squidadmin/backend/internal/tlsserve"
	"squidadmin/backend/internal/web"
	"squidadmin/backend/internal/ws"
)

// legacyDefaultPassword is what earlier versions shipped as the built-in
// admin password. Any account still using it is forced to pick a new one.
const legacyDefaultPassword = "admin123"

// version is stamped at build time (scripts/build.sh: -X main.version=...).
var version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "preflight" {
		os.Exit(runPreflight(os.Args[2:]))
	}
	if err := godotenv.Load(); err != nil {
		log.Println("no .env file found, using environment/defaults")
	}

	cfg := config.Load()

	// Gin's debug mode prints every route at start-up, burying the lines that
	// matter (the first admin password, the certificate fingerprint) in the
	// service log. GIN_MODE=debug brings it back.
	if os.Getenv("GIN_MODE") == "" {
		gin.SetMode(gin.ReleaseMode)
	}

	conn, err := db.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("db: %v", err)
	}
	defer conn.Close()

	// Secrets kept in the database (two-factor keys, alert channel tokens) are
	// sealed with a key in a separate file next to it.
	keyFile := cfg.SecretKeyFile
	if keyFile == "" {
		keyFile = filepath.Join(filepath.Dir(cfg.DBPath), "secret.key")
	}
	box, err := secret.LoadOrCreate(keyFile)
	if err != nil {
		log.Fatalf("secret key: %v", err)
	}

	authSvc := auth.NewService(conn)
	authSvc.SetBox(box)
	bootstrapAdmin(authSvc, cfg)

	auditStore := audit.NewStore(conn)
	go pruneAuditLog(auditStore)

	squidMgr := squid.NewManager(cfg.SquidConfPath, cfg.SquidBin)
	squidMgr.ServiceName = cfg.SquidService
	squidMgr.SystemctlBin = cfg.SystemctlBin
	squidMgr.Sudo = cfg.UseSudo
	squidMgr.Systemd = useSystemd(cfg)
	squidMgr.VerifyDelay = 3 * time.Second
	squidMgr.SetHistory(squid.NewSQLHistory(conn))
	log.Printf("squid control: manager=%s sudo=%v", map[bool]string{true: "systemd", false: "direct"}[squidMgr.Systemd], squidMgr.Sudo)
	if err := squidMgr.EnsureBaseline(); err != nil {
		log.Printf("warning: could not record baseline squid.conf: %v", err)
	}

	blacklistMgr := squid.NewBlacklistManager(cfg.BlacklistPath, cfg.BlacklistACL, squidMgr)
	userMgr := squid.NewUserManager(cfg.PasswdPath, cfg.AuthACL, cfg.BasicAuthHelper, cfg.HtpasswdBin, squidMgr)
	if !squid.ValidCredentialsTTL(cfg.AuthCredentialsTTL) {
		log.Printf("warning: SQUID_AUTH_CREDENTIALS_TTL=%q is not a valid time (e.g. \"1 minute\"); using %q", cfg.AuthCredentialsTTL, squid.DefaultCredentialsTTL)
	}
	userMgr.CredentialsTTL = cfg.AuthCredentialsTTL
	restrictionMgr := squid.NewRestrictionManager(conn, squidMgr)
	groupMgr := squid.NewGroupManager(conn)
	accessMgr := squid.NewAccessManager(conn, squidMgr, cfg.BlocklistDir)
	blocklists := squid.NewBlocklistService(conn, squidMgr, accessMgr, cfg.BlocklistDir, cfg.BlocklistAllowLoopback)

	// Statistics from access.log and alerting.
	logDir := cfg.SquidLogDir
	if logDir == "" {
		logDir = filepath.Dir(cfg.SquidAccessLog)
	}
	disks := splitList(cfg.MonitorDiskPaths)
	if len(disks) == 0 {
		disks = []string{logDir, filepath.Dir(cfg.DBPath)}
	}
	// Statistics kept by earlier versions move into the current tables once.
	if n, err := monitor.MigrateLegacyStats(conn); err != nil {
		log.Printf("warning: %v", err)
	} else if n > 0 {
		log.Printf("statistics: moved %d rows kept by an earlier version into the current tables", n)
	}
	ingestor := monitor.NewIngestor(conn, cfg.SquidAccessLog)
	ingestor.SetDetailRetention(time.Duration(cfg.DetailRetentionDays) * 24 * time.Hour)
	statsStore := monitor.NewStore(conn)
	alerts := monitor.NewAlerts(conn, &liveProbe{mgr: squidMgr, ingest: ingestor, disks: disks}, cfg.AlertAllowLoopback)
	alerts.SetBox(box)
	if sealed, err := alerts.SealStored(); err != nil {
		log.Printf("warning: alert secrets: %v", err)
	} else if sealed {
		log.Printf("alert channel secrets stored by an earlier version are now sealed")
	}

	// Account settings, user groups and limits.
	userPolicy := squid.NewUserPolicy(conn, squidMgr, userMgr, statsStore.UserBytesSince)

	// A package upgrade that installs the maintainer's squid.conf wipes out
	// everything the panel configured. Put it back before anything else
	// touches the file, and keep watching for it while running.
	reapplier := &squid.Reapplier{
		Conf: squidMgr, Blacklist: blacklistMgr, Users: userMgr,
		Restrictions: restrictionMgr, Access: accessMgr, Policy: userPolicy,
		Notify: func(rep squid.ReapplyReport, err error) { reportReapply(auditStore, alerts, rep, err) },
	}
	if cfg.AutoReapply {
		if _, err := reapplier.CheckAndReapply(); err != nil {
			log.Printf("warning: could not re-apply the panel configuration: %v", err)
		}
	}

	if err := blacklistMgr.EnsureDirectives(); err != nil {
		log.Printf("warning: could not ensure blacklist directives in squid.conf: %v", err)
	}

	// Earlier versions let squid remember a login for 2 hours, so a deleted account kept
	// working that long. Shorten it once; a value set by hand is left alone.
	if changed, err := userMgr.MigrateAuthDirectives(); err != nil {
		log.Printf("warning: could not update the proxy login cache time: %v", err)
	} else if changed {
		log.Printf("proxy login cache time in squid.conf shortened from 2 hours to %s", userMgr.CredentialsTTL)
		if err := squidMgr.Reconfigure(); err != nil {
			log.Printf("warning: reload after updating the login cache time failed: %v", err)
		}
	}

	// Rewrites the managed time-restriction block from the DB. This also
	// migrates blocks written by older versions (which sat after the allow
	// rules and therefore never fired) into the correct position.
	if err := restrictionMgr.Regenerate(); err != nil {
		log.Printf("warning: could not refresh time restrictions in squid.conf: %v", err)
	}

	// The user's access rules go in after the time restrictions (fixed order,
	// see denyStageAnchor), so they are regenerated last.
	if err := accessMgr.Regenerate(); err != nil {
		log.Printf("warning: could not refresh access rules in squid.conf: %v", err)
	}

	// Block lists refresh on their own schedule; a first pass shortly after
	// start catches lists that came due while the panel was down.
	go func() {
		time.Sleep(30 * time.Second)
		blocklists.RefreshDue()
		blocklists.Run(context.Background(), 10*time.Minute)
	}()

	stopMonitor := make(chan struct{})
	defer close(stopMonitor)
	go ingestor.Run(stopMonitor, 5*time.Second, time.Duration(cfg.StatsRetentionDays)*24*time.Hour)
	go alerts.Run(stopMonitor, time.Duration(cfg.AlertCheckSeconds)*time.Second)
	if cfg.AutoReapply {
		go reapplier.Run(stopMonitor, time.Duration(cfg.ReapplyCheckSeconds)*time.Second)
	}

	// Expiry and daily quotas are re-evaluated on a timer; squid is reloaded
	// only when the set of blocked accounts (or a limit) actually changed.
	if changed, err := userPolicy.Sync(); err != nil {
		log.Printf("warning: could not refresh user policy in squid.conf: %v", err)
	} else if changed {
		if err := squidMgr.Reconfigure(); err != nil {
			log.Printf("warning: reload after refreshing user policy failed: %v", err)
		}
	}
	go userPolicy.Run(stopMonitor, time.Duration(cfg.PolicyCheckSeconds)*time.Second, log.Printf)

	backupDir := cfg.BackupDir
	if backupDir == "" {
		backupDir = filepath.Join(filepath.Dir(cfg.DBPath), "backups")
	}
	backups := backup.NewService(conn, backup.Paths{
		DB: cfg.DBPath, SquidConf: cfg.SquidConfPath, Passwd: cfg.PasswdPath,
		Blacklist: cfg.BlacklistPath, BlocklistDir: cfg.BlocklistDir, Dir: backupDir,
	}, squidMgr, version)
	backups.KeepAuto = cfg.BackupKeep
	backups.Box = box
	// The restored squid.conf already holds the restored rules; account
	// blocks also depend on today's usage, so they are brought up to date.
	backups.AfterRestore = func() error {
		// A backup made by an earlier version restores its statistics in the old layout.
		if _, err := monitor.MigrateLegacyStats(conn); err != nil {
			log.Printf("warning: statistics after restore: %v", err)
		}
		if _, err := userPolicy.Sync(); err != nil {
			log.Printf("warning: user policy after restore: %v", err)
		}
		return squidMgr.Reconfigure()
	}
	if cfg.AutoBackupHours > 0 {
		go backups.RunAuto(stopMonitor, time.Duration(cfg.AutoBackupHours)*time.Hour, log.Printf)
	}

	// HTTPS served by the panel itself (TLS_MODE); nil serves plain HTTP.
	certs, err := tlsSource(cfg)
	if err != nil {
		log.Fatalf("tls: %v", err)
	}
	if certs != nil {
		info := certs.Current()
		log.Printf("https: %s certificate for %s, valid until %s", info.Mode, strings.Join(info.Names, ", "), info.NotAfter.Format("2006-01-02"))
		log.Printf("https: certificate SHA-256 fingerprint %s (compare it with what the browser shows)", info.Fingerprint)
	}

	origins := origin.ParseList(cfg.FrontendOrigin)

	router := api.NewRouter(api.Deps{
		AuthSvc:             authSvc,
		Audit:               auditStore,
		AuthHandler:         handlers.NewAuthHandler(authSvc, auditStore, cfg.CookieSecure),
		PanelUsersHandler:   handlers.NewPanelUsersHandler(authSvc, auditStore),
		AuditHandler:        handlers.NewAuditHandler(auditStore),
		SquidHandler:        handlers.NewSquidHandler(squidMgr, cfg.SquidAccessLog, ws.NewUpgrader(origins)),
		BlacklistHandler:    handlers.NewBlacklistHandler(blacklistMgr, squidMgr),
		UsersHandler:        handlers.NewUsersHandler(userMgr, squidMgr).WithPolicy(userPolicy),
		UserPolicyHandler:   handlers.NewUserPolicyHandler(userPolicy, squidMgr),
		NetworkHandler:      handlers.NewNetworkHandler(squidMgr),
		RestrictionsHandler: handlers.NewRestrictionsHandler(restrictionMgr, squidMgr),
		GroupsHandler:       handlers.NewGroupsHandler(groupMgr, restrictionMgr, squidMgr),
		ServiceHandler:      handlers.NewServiceHandler(squidMgr),
		HistoryHandler:      handlers.NewHistoryHandler(squidMgr),
		SettingsHandler:     handlers.NewSettingsHandler(squidMgr),
		AccessHandler:       handlers.NewAccessHandler(accessMgr, squidMgr, squid.NewPolicyEnv(cfg.BlacklistACL)),
		BlocklistsHandler:   handlers.NewBlocklistsHandler(blocklists, squidMgr),
		SystemHandler: handlers.NewSystemHandler(doctor.Env{
			Mgr:           squidMgr,
			AccessLog:     cfg.SquidAccessLog,
			LogDir:        logDir,
			PasswdPath:    cfg.PasswdPath,
			BlacklistPath: cfg.BlacklistPath,
			BlocklistDir:  cfg.BlocklistDir,
			DBPath:        cfg.DBPath,
			HtpasswdBin:   cfg.HtpasswdBin,
			AuthHelper:    cfg.BasicAuthHelper,
			ManagerURL:    cfg.SquidManagerURL,
			DiskPaths:     disks,
			BindAddr:      cfg.BindAddr,
			CookieSecure:  cfg.CookieSecure,
			TLS:           certs,
		}),
		BackupHandler:  handlers.NewBackupHandler(backups, cfg.AutoBackupHours),
		ClientsHandler: handlers.NewClientsHandler(squid.NewClientStore(conn), squidMgr, squid.NewPolicyEnv(cfg.BlacklistACL), squid.LocalIfaces),
		MonitorHandler: handlers.NewMonitorHandler(statsStore, ingestor, alerts, squidMgr, logDir, cfg.SquidManagerURL, disks),
		Web:            web.Handler(),
		AllowedOrigins: origins,
		TrustedProxies: splitList(cfg.TrustedProxies),
	})

	// gin's Run has no timeouts at all, which lets a client hold a connection
	// open by sending its request one byte a minute. There is deliberately no
	// WriteTimeout: verified restarts and the live-log socket run for minutes.
	srv := &http.Server{
		Addr:              net.JoinHostPort(cfg.BindAddr, cfg.Port),
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		log.Fatalf("server: %v", err)
	}
	serveLn := ln
	// With HTTPS, a browser that asks for http:// on the same port is sent to
	// https:// rather than shown garbage.
	// The PAC file stays reachable over plain HTTP: devices fetch it before
	// they could trust the panel's certificate.
	toHTTPS := tlsserve.Redirect()
	redirect := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/proxy.pac" || r.URL.Path == "/wpad.dat" {
			router.ServeHTTP(w, r)
			return
		}
		toHTTPS.ServeHTTP(w, r)
	}), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 5 * time.Second}
	if certs != nil {
		tlsLn, plainLn := tlsserve.Split(ln, tlsserve.Config(certs.GetCertificate))
		serveLn = tlsLn
		go redirect.Serve(plainLn)
	}

	// systemd stops the service with SIGTERM: finish in-flight requests (a
	// half-applied squid.conf change) before the process goes away.
	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		redirect.Close()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("shutdown: %v", err)
		}
	}()

	scheme := "http"
	if certs != nil {
		scheme = "https"
	}
	log.Printf("squidadmin %s listening on %s://%s (extra allowed origins: %s)", version, scheme, srv.Addr, strings.Join(origins, ", "))
	if err := srv.Serve(serveLn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
		log.Fatalf("server: %v", err)
	}
	<-ctx.Done()
	time.Sleep(200 * time.Millisecond) // let Shutdown finish before the deferred closes run
	log.Printf("stopped")
}

// bootstrapAdmin creates the first admin on a fresh installation and forces
// a password change on any existing account that still has a known default.
// There is deliberately no built-in default password: without a strong
// ADMIN_PASSWORD a random one is generated and shown once.
func bootstrapAdmin(svc *auth.Service, cfg config.Config) {
	password := cfg.AdminPassword
	mustChange := false
	generated := false

	if password == "" || password == legacyDefaultPassword ||
		auth.ValidatePassword(cfg.AdminUsername, password) != nil {
		password = randomPassword(20)
		mustChange = true
		generated = true
	}

	created, err := svc.Bootstrap(cfg.AdminUsername, password, mustChange)
	if err != nil {
		log.Fatalf("bootstrap admin user: %v", err)
	}
	if created && generated {
		log.Printf("================================================================")
		log.Printf(" First start: admin account created")
		log.Printf("   username: %s", cfg.AdminUsername)
		log.Printf("   password: %s", password)
		log.Printf(" This password is shown only once and must be changed at first login.")
		log.Printf("================================================================")
	}

	known := []string{legacyDefaultPassword}
	if cfg.AdminPassword != "" {
		known = append(known, cfg.AdminPassword)
	}
	if n, err := svc.FlagWeakPasswords(known...); err != nil {
		log.Printf("warning: could not check for default passwords: %v", err)
	} else if n > 0 {
		log.Printf("%d account(s) still use a default password and must change it at next login", n)
	}
}

func randomPassword(n int) string {
	const alphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	out := make([]byte, n)
	for i := range out {
		idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			log.Fatalf("generate password: %v", err)
		}
		out[i] = alphabet[idx.Int64()]
	}
	return string(out)
}

// useSystemd resolves SQUID_MANAGER (auto/systemd/direct) to a yes/no.
func useSystemd(cfg config.Config) bool {
	switch strings.ToLower(cfg.SquidManager) {
	case "systemd":
		return true
	case "direct":
		return false
	default:
		return squid.SystemdAvailable(cfg.SystemctlBin)
	}
}

// tlsSource picks the certificate from TLS_MODE (and TLS_CERT_FILE /
// TLS_KEY_FILE). Giving the two files without a mode means "files".
func tlsSource(cfg config.Config) (tlsserve.Source, error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.TLSMode))
	if mode == "" && cfg.TLSCertFile != "" && cfg.TLSKeyFile != "" {
		mode = tlsserve.ModeFiles
	}
	switch mode {
	case "", tlsserve.ModeOff:
		return nil, nil
	case tlsserve.ModeSelfSigned:
		return tlsserve.NewOwn(filepath.Join(filepath.Dir(cfg.DBPath), "tls"))
	case tlsserve.ModeFiles:
		if cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" {
			return nil, errors.New("TLS_MODE=files needs TLS_CERT_FILE and TLS_KEY_FILE")
		}
		f, _, err := tlsserve.LoadFiles(cfg.TLSCertFile, cfg.TLSKeyFile)
		return f, err
	}
	return nil, fmt.Errorf("TLS_MODE=%q: use self-signed, files or off", cfg.TLSMode)
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// runPreflight is "squidadmin-backend preflight": the pre-install check of an
// existing squid (see package preflight). It changes nothing. Exit status 1
// means something blocks the installation.
func runPreflight(args []string) int {
	cfg := config.Load()
	fs := flag.NewFlagSet("preflight", flag.ExitOnError)
	conf := fs.String("conf", cfg.SquidConfPath, "squid.conf to check")
	root := fs.String("root", "", "check a copy: the server's files are under this directory (e.g. DIR/etc/squid/squid.conf)")
	bin := fs.String("squid", cfg.SquidBin, "squid binary")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	fs.Parse(args)

	r, err := preflight.Run(preflight.Options{
		Conf: *conf, Root: *root, SquidBin: *bin,
		BlacklistPath: cfg.BlacklistPath, BlacklistACL: cfg.BlacklistACL,
		PasswdPath: cfg.PasswdPath, AccessLog: cfg.SquidAccessLog,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "preflight:", err)
		return 2
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(r)
	} else {
		fmt.Print(r.Text())
	}
	if r.Worst() == preflight.Fail {
		return 1
	}
	return 0
}

// reportReapply tells the administrator that squid.conf had been replaced and
// what the panel did about it: in the log, the audit log and as an alert.
func reportReapply(store *audit.Store, alerts *monitor.Alerts, rep squid.ReapplyReport, err error) {
	entry := audit.Entry{Username: "system", Action: "squid.conf re-applied", Status: http.StatusOK,
		Target: fmt.Sprintf("version #%d", rep.FromVersion)}
	var subject, body string
	switch {
	case err != nil:
		log.Printf("squid.conf was replaced outside the panel; re-applying the panel configuration failed: %v", err)
		entry.Status, entry.Detail = http.StatusInternalServerError, err.Error()
		subject = "🔴 squid.conf almashtirildi, panel sozlamalari tiklanmadi"
		body = "squid.conf panel tashqarisida almashtirildi (masalan, paket yangilanishi). " +
			"Panel sozlamalarini qayta qo'llab bo'lmadi: " + err.Error() +
			"\nPanelda: Config tarixi → oxirgi versiyani tiklang."
	default:
		log.Print(rep.Summary())
		entry.Detail = strings.Join(rep.Restored, ", ")
		subject = "🟠 squid.conf almashtirildi, panel sozlamalari tiklandi"
		body = "squid.conf panel tashqarisida almashtirildi (masalan, paket yangilanishi). " +
			"Panel o'z sozlamalarini qayta qo'lladi: " + strings.Join(rep.Restored, ", ") + "."
		if len(rep.Skipped) > 0 {
			entry.Detail += "; skipped: " + strings.Join(rep.Skipped, "; ")
			body += "\nTiklanmadi: " + strings.Join(rep.Skipped, "; ")
		}
		if rep.Restarted {
			body += "\nSquid qayta ishga tushirildi."
		}
	}
	store.Record(entry)
	alerts.Notice("config_reapplied", subject, body)
}

func pruneAuditLog(store *audit.Store) {
	for {
		if err := store.Prune(180 * 24 * time.Hour); err != nil {
			log.Printf("warning: audit prune failed: %v", err)
		}
		time.Sleep(24 * time.Hour)
	}
}
