// Package preflight checks an existing squid installation before the panel is
// put on it, without changing anything: is the squid version and configuration
// one the panel works with, which of its features clash with what is already
// configured, and exactly which lines the panel will add on its first start.
//
// It runs on the server itself (squidadmin-backend preflight) or on a copy of
// the server's /etc/squid on another machine (--root), so a production proxy
// can be assessed before anyone touches it.
package preflight

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"squidadmin/backend/internal/squid"
)

type Status string

const (
	OK   Status = "ok"
	Info Status = "info"
	Warn Status = "warn"
	Fail Status = "fail"
)

// Finding is one result. Title and Detail are written for the administrator
// who reads the report (Uzbek, like the interface).
type Finding struct {
	ID     string `json:"id"`
	Status Status `json:"status"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

// Options say what to check and where.
type Options struct {
	Conf string // squid.conf as seen on the server
	// Root, when set, is a copy of the server's file system (e.g. /etc/squid
	// extracted to Root/etc/squid): every absolute path is read under it, and
	// squid's own parser is not run (the paths inside would not resolve).
	Root     string
	SquidBin string
	// Paths the panel will use (its defaults unless the env file says otherwise).
	BlacklistPath string
	BlacklistACL  string
	PasswdPath    string
	AccessLog     string
}

// Report is the outcome.
type Report struct {
	Findings []Finding `json:"findings"`
	// FirstStartDiff lists the lines the panel adds on its first start.
	FirstStartDiff []string `json:"first_start_diff"`
	Version        string   `json:"version"`
}

// Worst returns the most serious status in the report.
func (r Report) Worst() Status {
	worst := OK
	rank := map[Status]int{OK: 0, Info: 0, Warn: 1, Fail: 2}
	for _, f := range r.Findings {
		if rank[f.Status] > rank[worst] {
			worst = f.Status
		}
	}
	return worst
}

func (o Options) path(p string) string {
	if o.Root != "" && filepath.IsAbs(p) {
		return filepath.Join(o.Root, p)
	}
	return p
}

// line is one directive with where it came from.
type line struct {
	file string
	no   int
	dir  string
	args []string
	raw  string
}

func (l line) where() string { return fmt.Sprintf("%s:%d", l.file, l.no) }

var versionRe = regexp.MustCompile(`Version (\d+)\.(\d+)`)

// load reads squid.conf and everything it includes, in order.
func (o Options) load(path string, depth int, out *[]line, missing *[]string) error {
	data, err := os.ReadFile(o.path(path))
	if err != nil {
		return err
	}
	for i, raw := range strings.Split(string(data), "\n") {
		t := strings.TrimSpace(raw)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if j := strings.Index(t, " #"); j >= 0 {
			t = strings.TrimSpace(t[:j])
		}
		f := strings.Fields(t)
		l := line{file: path, no: i + 1, dir: f[0], args: f[1:], raw: t}
		if l.dir == "include" && depth < 8 {
			for _, pat := range l.args {
				matches, _ := filepath.Glob(o.path(pat))
				if len(matches) == 0 && !strings.ContainsAny(pat, "*?[") {
					*missing = append(*missing, pat)
				}
				sort.Strings(matches)
				for _, m := range matches {
					if o.Root != "" {
						m = "/" + strings.TrimPrefix(strings.TrimPrefix(m, filepath.Clean(o.Root)), "/")
					}
					if err := o.load(m, depth+1, out, missing); err != nil {
						*missing = append(*missing, m)
					}
				}
			}
		}
		*out = append(*out, l)
	}
	return nil
}

// Run performs every check.
func Run(o Options) (Report, error) {
	if o.BlacklistACL == "" {
		o.BlacklistACL = "blocked_sites"
	}
	var r Report
	add := func(id string, s Status, title, detail string) {
		r.Findings = append(r.Findings, Finding{ID: id, Status: s, Title: title, Detail: detail})
	}

	content, err := os.ReadFile(o.path(o.Conf))
	if err != nil {
		return r, fmt.Errorf("read %s: %w", o.path(o.Conf), err)
	}
	var lines []line
	var missing []string
	if err := o.load(o.Conf, 0, &lines, &missing); err != nil {
		return r, err
	}
	by := map[string][]line{}
	for _, l := range lines {
		by[l.dir] = append(by[l.dir], l)
	}

	// --- squid itself
	if o.Root != "" {
		add("squid_version", Info, "Squid versiyasi", "nusxa tekshirilmoqda: versiyani serverda `squid -v` bilan ko'ring (panel 6.x va 7.x da sinalgan)")
	} else if out, err := exec.Command(o.SquidBin, "-v").CombinedOutput(); err != nil {
		add("squid_version", Fail, "Squid topilmadi", fmt.Sprintf("%s -v ishlamadi: %v", o.SquidBin, err))
	} else if m := versionRe.FindStringSubmatch(string(out)); m == nil {
		add("squid_version", Warn, "Squid versiyasi aniqlanmadi", firstLine(string(out)))
	} else {
		major, _ := strconv.Atoi(m[1])
		r.Version = m[1] + "." + m[2]
		switch {
		case major < 4:
			add("squid_version", Fail, "Squid juda eski", "Squid "+r.Version+": panel 4.x dan eski versiyalar bilan ishlamaydi; avval Squid'ni yangilang")
		case major < 6:
			add("squid_version", Warn, "Squid versiyasi sinalmagan", "Squid "+r.Version+": panel 6.x va 7.x da sinalgan; avval sinov serverida tekshiring")
		default:
			add("squid_version", OK, "Squid versiyasi", "Squid "+r.Version)
		}
	}

	if o.Root != "" {
		add("config_parses", Info, "Squid config tekshiruvi", "nusxada `squid -k parse` ishlatilmaydi; serverda: sudo squid -k parse")
	} else if out, err := exec.Command(o.SquidBin, "-k", "parse", "-f", o.Conf).CombinedOutput(); err != nil {
		add("config_parses", Fail, "Hozirgi squid.conf'da xato bor", "squid -k parse: "+lastLines(string(out), 3)+". Panel har o'zgarishni shu tekshiruvdan o'tkazadi, shuning uchun avval xatoni tuzating")
	} else {
		add("config_parses", OK, "Hozirgi squid.conf to'g'ri", "squid -k parse xatosiz")
	}

	// --- includes
	if inc := by["include"]; len(inc) > 0 {
		var files []string
		for _, l := range inc {
			files = append(files, strings.Join(l.args, " "))
		}
		add("includes", Info, "Qo'shimcha config fayllari (include)", strings.Join(files, ", ")+
			". Panel ularni o'qiydi (siyosat ko'rinishi va sinovchi), lekin o'zgartirmaydi: ulardagi qoidalarni qo'lda boshqarishda davom etasiz")
	}
	if len(missing) > 0 {
		add("includes_missing", Warn, "Ba'zi include fayllar topilmadi", strings.Join(missing, ", "))
	}

	// --- authentication
	schemes := map[string]string{}
	for _, l := range by["auth_param"] {
		if len(l.args) >= 2 && l.args[1] == "program" {
			schemes[l.args[0]] = strings.Join(l.args[2:], " ")
		}
	}
	panelAuth := strings.Contains(string(content), "# --- squidadmin: proxy authentication ---")
	switch {
	case len(schemes) == 0:
		add("auth", Info, "Proxy login yo'q", "hozir proxy login so'ramaydi (kirish faqat IP bo'yicha). Panelda proxy foydalanuvchi qo'shilsa, login (basic, htpasswd) yoqiladi")
	case panelAuth && len(schemes) == 1 && schemes["basic"] != "":
		add("auth", OK, "Proxy login panel tomonidan sozlangan", schemes["basic"])
	default:
		var names []string
		for s := range schemes {
			names = append(names, s)
		}
		sort.Strings(names)
		st, detail := Warn, "hozir sozlangan login usullari: "+strings.Join(names, ", ")+". "
		if schemes["negotiate"] != "" || schemes["ntlm"] != "" {
			detail += "Bu AD/Kerberos yoki NTLM login. Paneldagi \"Proxy foydalanuvchilari\" sahifasidan FOYDALANMANG: panel u yerda hisob qo'shishni rad etadi (aks holda hammaga parol oynasi chiqardi). Qoidalar va hisobotlar ishlayveradi"
		} else if b := schemes["basic"]; b != "" {
			f := strings.Fields(b)
			if len(f) >= 2 && strings.Contains(f[0], "ncsa") && f[len(f)-1] != o.PasswdPath {
				detail += "basic login boshqa fayldan: " + f[len(f)-1] + ". Panel o'sha faylni boshqarishi uchun env faylida SQUID_PASSWD_PATH=" + f[len(f)-1] + " qo'ying"
			} else if len(f) >= 1 && !strings.Contains(f[0], "ncsa") {
				detail += "basic login boshqa yordamchi bilan (" + filepath.Base(f[0]) + ", masalan LDAP). Panelning \"Proxy foydalanuvchilari\" sahifasidan foydalanmang (panel u yerda hisob qo'shishni rad etadi)"
			} else {
				st = OK
				detail += "panel shu fayl bilan ishlay oladi"
			}
		}
		add("auth", st, "Mavjud proxy login", detail)
	}

	// --- logs (statistics read access.log in squid's native format)
	logs := by["access_log"]
	if len(logs) == 0 {
		add("access_log", OK, "Log formati", "standart access.log ("+o.AccessLog+"), statistika uni o'qiy oladi")
	} else {
		// Squid's built-in formats, plus those defined in the config.
		formats := map[string]bool{"squid": true, "common": true, "combined": true, "referrer": true, "useragent": true, "icap_squid": true}
		for _, l := range by["logformat"] {
			if len(l.args) > 0 {
				formats[l.args[0]] = true
			}
		}
		var native, custom, none bool
		var paths []string
		for _, l := range logs {
			if len(l.args) > 0 && l.args[0] == "none" {
				none = true
				continue
			}
			if len(l.args) > 0 {
				p := l.args[0]
				for _, pre := range []string{"daemon:", "stdio:"} {
					p = strings.TrimPrefix(p, pre)
				}
				paths = append(paths, p)
			}
			format := "squid"
			for _, a := range l.args[1:] {
				if strings.HasPrefix(a, "logformat=") {
					format = strings.TrimPrefix(a, "logformat=")
				} else if !strings.Contains(a, "=") && formats[a] {
					format = a
				}
			}
			if format == "squid" {
				native = true
			} else {
				custom = true
			}
		}
		switch {
		case none && !native && !custom:
			add("access_log", Fail, "access.log o'chirilgan", "access_log none: statistika, hisobot va ogohlantirishlar ishlamaydi")
		case !native:
			add("access_log", Warn, "Log formati boshqacha", "access.log maxsus formatda ("+strings.Join(paths, ", ")+"). Panel statistikasi Squid'ning standart formatini o'qiydi; standart formatda alohida log qo'shish kerak bo'ladi")
		default:
			st, d := OK, "standart format: "+strings.Join(paths, ", ")
			if len(paths) > 0 && paths[0] != o.AccessLog {
				st, d = Warn, d+". Env faylida SQUID_ACCESS_LOG="+paths[0]+" qo'ying"
			}
			add("access_log", st, "Log formati", d)
		}
	}

	// --- ports
	var ports []string
	unusual := false
	for _, l := range append(by["http_port"], by["https_port"]...) {
		ports = append(ports, l.dir+" "+strings.Join(l.args, " "))
		for _, a := range l.args[1:] {
			if a != "intercept" && a != "tproxy" && !strings.HasPrefix(a, "name=") {
				unusual = true
			}
		}
	}
	switch {
	case len(ports) == 0:
		add("ports", Info, "Portlar", "http_port yo'q (Squid standart 3128 ni ishlatadi)")
	case unusual:
		add("ports", Warn, "Portlarda maxsus parametrlar", strings.Join(ports, "; ")+
			". Panel ularni o'zgartirmaydi, lekin \"Squid sozlamalari\" sahifasida portlarni tahrirlamang (u bu parametrlarni saqlay olmaydi)")
	default:
		add("ports", OK, "Portlar", strings.Join(ports, "; "))
	}
	bump := len(by["ssl_bump"]) > 0
	for _, l := range append(by["http_port"], by["https_port"]...) {
		bump = bump || strings.Contains(l.raw, "ssl-bump")
	}
	if bump {
		add("ssl_bump", Info, "HTTPS tekshiruvi (ssl_bump) sozlangan", "panel uni boshqarmaydi va o'zgartirmaydi")
	}

	// --- features the panel generates itself
	if l := by["delay_pools"]; len(l) > 0 {
		add("delay_pools", Warn, "Tezlik cheklovlari allaqachon bor", l[0].where()+": "+l[0].raw+
			". Paneldagi \"Cheklovlar\" sahifasi o'z delay_pools'ini yozadi va ular to'qnashadi. Shu sahifadan foydalanmang yoki mavjudlarini panelga ko'chiring")
	}
	if l := by["reply_body_max_size"]; len(l) > 0 {
		add("reply_body_max_size", Info, "Fayl hajmi cheklovi allaqachon bor", l[0].where()+": "+l[0].raw+". Paneldagi hajm cheklovlari undan keyin tekshiriladi")
	}
	if w := by["workers"]; len(w) > 0 {
		add("workers", Info, "Squid bir nechta jarayonda ishlaydi (SMP)", w[0].raw+". Jonli ma'lumotlar uchun cache manager manzili tekshirilsin")
	}
	if strings.Contains(string(content), "# --- squidadmin") {
		add("panel_marks", Info, "Bu config avval panel bilan boshqarilgan", "squid.conf'da panel bloklari bor: panel ularni taniydi")
	}

	// --- who may use the proxy
	var allows []string
	for _, l := range by["http_access"] {
		if len(l.args) > 0 && l.args[0] == "allow" {
			allows = append(allows, strings.Join(l.args[1:], " "))
		}
	}
	if len(allows) == 0 {
		add("http_access", Warn, "Ruxsat beruvchi qoida yo'q", "http_access allow topilmadi: hech kim proxydan foydalana olmaydi")
	} else {
		add("http_access", Info, "Ruxsat beruvchi qoidalar (tartib bo'yicha)", strings.Join(allows, "; ")+
			". Panelning bloklash qoidalari BIRINCHI allow qatoridan oldinga qo'yiladi")
	}

	// --- files the panel will own
	for _, f := range []struct{ id, path, what string }{
		{"blacklist_file", o.BlacklistPath, "bloklangan domenlar ro'yxati"},
		{"passwd_file", o.PasswdPath, "proxy parollari fayli"},
	} {
		if _, err := os.Stat(o.path(f.path)); err != nil {
			add(f.id, Info, "Yangi fayl yaratiladi", f.path+" ("+f.what+") hali yo'q, o'rnatuvchi uni yaratadi")
		} else {
			add(f.id, Info, "Mavjud fayl panelga beriladi", f.path+" ("+f.what+") panel foydalanuvchisiga yozish huquqi bilan beriladi")
		}
	}

	// --- the exact first-start change
	next, err := squid.FirstStartEdit(string(content), o.BlacklistPath, o.BlacklistACL)
	if err != nil {
		return r, err
	}
	r.FirstStartDiff = diff(string(content), next)
	if len(r.FirstStartDiff) == 0 {
		add("first_start", OK, "Birinchi ishga tushishda o'zgarish yo'q", "squid.conf'ga hech narsa qo'shilmaydi")
	} else {
		add("first_start", Info, "Birinchi ishga tushishda qo'shiladigan qatorlar", fmt.Sprintf("%d qator (pastda ko'rsatilgan). Ro'yxat bo'sh bo'lgani uchun hech kim bloklanmaydi; Squid qayta yuklanmaydi", countAdded(r.FirstStartDiff)))
	}
	return r, nil
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	return s
}

func lastLines(s string, n int) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	if len(ls) > n {
		ls = ls[len(ls)-n:]
	}
	return strings.Join(ls, " | ")
}

// diff shows the changed region of b against a: common prefix and suffix are
// skipped, a couple of lines of context are kept.
func diff(a, b string) []string {
	al, bl := strings.Split(a, "\n"), strings.Split(b, "\n")
	pre := 0
	for pre < len(al) && pre < len(bl) && al[pre] == bl[pre] {
		pre++
	}
	if pre == len(al) && pre == len(bl) {
		return nil
	}
	suf := 0
	for suf < len(al)-pre && suf < len(bl)-pre && al[len(al)-1-suf] == bl[len(bl)-1-suf] {
		suf++
	}
	var out []string
	for i := max(0, pre-2); i < pre; i++ {
		out = append(out, fmt.Sprintf("  %5d   %s", i+1, al[i]))
	}
	for i := pre; i < len(al)-suf; i++ {
		out = append(out, fmt.Sprintf("- %5d   %s", i+1, al[i]))
	}
	for i := pre; i < len(bl)-suf; i++ {
		out = append(out, fmt.Sprintf("+ %5d   %s", i+1, bl[i]))
	}
	for i := len(al) - suf; i < min(len(al), len(al)-suf+2); i++ {
		out = append(out, fmt.Sprintf("  %5d   %s", i+1+(len(bl)-len(al)), al[i]))
	}
	return out
}

func countAdded(d []string) int {
	n := 0
	for _, l := range d {
		if strings.HasPrefix(l, "+") {
			n++
		}
	}
	return n
}

// Text renders the report for a terminal.
func (r Report) Text() string {
	mark := map[Status]string{OK: "[ OK ]", Info: "[ .. ]", Warn: "[ !! ]", Fail: "[XXXX]"}
	var b strings.Builder
	b.WriteString("Squid Admin: o'rnatishdan oldingi tekshiruv (hech narsa o'zgartirilmadi)\n\n")
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "%s %s\n       %s\n", mark[f.Status], f.Title, f.Detail)
	}
	if len(r.FirstStartDiff) > 0 {
		b.WriteString("\nPanel birinchi ishga tushganda squid.conf'ga qo'shadigan qatorlar (+):\n")
		for _, l := range r.FirstStartDiff {
			b.WriteString("  " + l + "\n")
		}
	}
	var warn, fail int
	for _, f := range r.Findings {
		switch f.Status {
		case Warn:
			warn++
		case Fail:
			fail++
		}
	}
	b.WriteString("\n")
	switch {
	case fail > 0:
		fmt.Fprintf(&b, "Natija: %d ta to'siq. Ular tuzatilmaguncha panelni o'rnatmang.\n", fail)
	case warn > 0:
		fmt.Fprintf(&b, "Natija: o'rnatish mumkin, lekin %d ta ogohlantirishni o'qib chiqing.\n", warn)
	default:
		b.WriteString("Natija: o'rnatish uchun to'siq yo'q.\n")
	}
	return b.String()
}
