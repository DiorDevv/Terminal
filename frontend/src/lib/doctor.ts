// Turns the doctor's raw report (backend/internal/doctor) into words for the administrator.
// The server sends only a stable check id, a status and a technical detail; the title, the
// reason it matters and what to do about it live here, so wording can change (or be
// translated) without touching the backend.

export type CheckStatus = "ok" | "warn" | "fail" | "skip";

export interface Check {
  id: string;
  group: string;
  status: CheckStatus;
  detail: string;
}

export interface Report {
  status: CheckStatus;
  summary: Record<CheckStatus, number>;
  checks: Check[];
  generated_at: number;
}

export interface CheckInfo {
  title: string;
  /** Why the check matters, in one sentence. */
  why: string;
  /** What to do when it is not ok. */
  fix: string;
  /** A page where the problem can be dealt with, shown as a button on the card. */
  link?: { to: string; label: string };
}

const REINSTALL = "sudo ./deploy/install.sh --bin bin/squidadmin-backend";

export const checkInfo: Record<string, CheckInfo> = {
  squid_binary: {
    title: "Squid dasturi topildi",
    why: "Panel Squid'ni tekshirish va boshqarish uchun shu dasturdan foydalanadi.",
    fix: "Squid o'rnatilganini tekshiring (`squid -v`). Boshqa joyda bo'lsa, /etc/squidadmin/env ga SQUID_BIN=/to'liq/yo'l yozing va `sudo systemctl restart squidadmin` qiling.",
  },
  squid_running: {
    title: "Squid ishlayapti",
    why: "To'xtagan Squid hech kimga xizmat ko'rsatmaydi.",
    fix: "Dashboard'dagi «Ishga tushirish» tugmasini bosing. Ishga tushmasa `sudo journalctl -u squid -n 50` ni ko'ring.",
  },
  config_parses: {
    title: "squid.conf to'g'ri yozilgan",
    why: "Squid o'z tekshiruvidan o'tmagan config bilan qayta yuklashda yoki qayta ishga tushishda ko'tarilmaydi.",
    fix: "Xatoni «Konfiguratsiya» sahifasida tuzating yoki «Config tarixi» dan oxirgi ishlagan versiyani tiklang.",
  },
  config_blocks: {
    title: "Panel bo'limlari butun",
    why: "Panel o'z bo'limlarini `# --- squidadmin` belgilaridan topadi. Belgi buzilsa, noto'g'ri qatorlarni qayta yozishi mumkin.",
    fix: "«Konfiguratsiya» da har bir `# --- squidadmin: ...` uchun `# --- end squidadmin...` borligini tekshiring yoki «Config tarixi» dan oldingi versiyani tiklang.",
  },
  config_drift: {
    title: "squid.conf panel tashqarisida o'zgarmagan",
    why: "Fayl qo'lda tahrirlangan yoki boshqa dastur o'zgartirgan. Panel bilmagan o'zgarish kutilmagan qoidalarga olib kelishi mumkin.",
    fix: "«Config tarixi» da farqni ko'ring, keyin uni qabul qiling yoki panel bilgan oxirgi versiyaga qaytaring. Qaytarilgan o'zgarish ham tarixda saqlanadi.",
    link: { to: "/history", label: "Farqni ko'rish" },
  },
  auth_cache_ttl: {
    title: "O'chirilgan hisob va eski parol tez to'xtaydi",
    why: "Squid muvaffaqiyatli loginni eslab qoladi. Muddat uzun bo'lsa, o'chirilgan hisob yoki almashtirilgan eski parol shu muddatgacha ishlayveradi, reload buni tozalamaydi.",
    fix: "squid.conf'dagi `auth_param basic credentialsttl` ni `1 minute` qiling. Panel o'zi yozgan eski 2 soatlik qiymatni ishga tushganda yangilaydi; qo'lda yozilganini o'zingiz o'zgartiring.",
  },
  sudo_rules: {
    title: "Panelga kerakli sudo ruxsatlari bor",
    why: "Panel root bo'lmagan foydalanuvchi sifatida ishlaydi. Squid'ni to'xtatish va qayta yuklash uchun sudoers'da aynan shu buyruqlar bo'lishi kerak.",
    fix: `O'rnatuvchini qayta ishga tushiring: \`${REINSTALL}\`. U sudoers qatorini yangilaydi. Yetishmayotgan buyruqlar quyida.`,
  },
  autostart_writable: {
    title: "«Tizim yoqilganda ishga tushirish» kaliti ishlaydi",
    why: "Panel himoyalangan rejimda (ProtectSystem) ishlaydi va /etc unga faqat o'qish uchun. `systemctl enable squid` yozolmasa, Dashboard'dagi kalit xato beradi.",
    fix: `O'rnatuvchining yangi versiyasi kerakli yo'llarni ochadi: \`${REINSTALL}\`. Panel o'zi qayta ishga tushadi, ma'lumotlar saqlanadi.`,
  },
  panel_user: {
    title: "Panel root sifatida ishlamayapti",
    why: "Panelda xato topilsa, root huquqi butun serverga yo'l ochadi. Alohida foydalanuvchi xavfsizroq.",
    fix: "O'rnatuvchi `squidadmin` foydalanuvchisini yaratadi va panelni shu nomdan ishga tushiradi: `sudo ./deploy/install.sh`.",
  },
  config_writable: {
    title: "Panel squid.conf'ga yozadi",
    why: "Har bir o'zgarish shu faylga yoziladi. Katalogga yozib bo'lmasa, fayl xavfsiz (atomik) almashtirilmaydi.",
    fix: `Fayl va uning katalogi panel foydalanuvchisiga yozish uchun ochiq bo'lishi kerak. O'rnatuvchi buni sozlaydi: \`${REINSTALL}\`.`,
  },
  blacklist_file: {
    title: "Bloklangan domenlar fayli yoziladi",
    why: "«Bloklangan domenlar» sahifasi shu faylni o'zgartiradi.",
    fix: `Faylni yarating va panel foydalanuvchisiga yozish ruxsatini bering. O'rnatuvchi buni qiladi: \`${REINSTALL}\`.`,
  },
  blocklist_dir: {
    title: "Tashqi ro'yxatlar papkasi yoziladi",
    why: "Blocklist manbalari shu papkaga yuklab olinadi.",
    fix: `Papka panel foydalanuvchisiga yozish uchun ochiq bo'lsin. O'rnatuvchi buni qiladi: \`${REINSTALL}\`.`,
  },
  passwd_file: {
    title: "Proxy foydalanuvchilari fayli yoziladi",
    why: "Proxy foydalanuvchilarini qo'shish va o'chirish shu faylga yoziladi.",
    fix: `Faylni yarating va panel foydalanuvchisiga yozish ruxsatini bering. O'rnatuvchi buni qiladi: \`${REINSTALL}\`.`,
  },
  access_log: {
    title: "access.log o'qiladi",
    why: "«Statistika» va «Loglar» sahifalari shu logni o'qiydi.",
    fix: "Panel foydalanuvchisi Squid guruhiga qo'shilgan bo'lishi kerak (Debian: `proxy`, RHEL: `squid`): `sudo usermod -aG proxy squidadmin`, keyin `sudo systemctl restart squidadmin`.",
  },
  data_dir: {
    title: "Panel ma'lumotlari papkasi himoyalangan",
    why: "Bazada parol xeshlari, sessiyalar va ogohlantirish sirlari saqlanadi. Papka faqat panelga tegishli bo'lishi kerak.",
    fix: "Papkani panel foydalanuvchisiga bering va boshqalarga yoping: `sudo chown squidadmin: <papka> && sudo chmod 700 <papka>` (papka nomi quyida).",
  },
  htpasswd_bin: {
    title: "htpasswd dasturi o'rnatilgan",
    why: "Proxy foydalanuvchilarining parollari shu dastur bilan xeshlanadi.",
    fix: "`sudo apt install apache2-utils` (RHEL: `sudo dnf install httpd-tools`).",
  },
  auth_helper: {
    title: "Squid parol tekshiruvchisi bor",
    why: "Squid proxy foydalanuvchisining login va parolini shu yordamchi bilan tekshiradi.",
    fix: "Squid to'liq o'rnatilganini tekshiring. Yo'l boshqacha bo'lsa, /etc/squidadmin/env ga SQUID_BASIC_AUTH_HELPER=/to'liq/yo'l yozing.",
  },
  disk_space: {
    title: "Diskda joy yetarli",
    why: "Disk to'lsa loglar yozilmaydi va Squid to'xtashi mumkin.",
    fix: "Eski loglarni aylantiring («Statistika» → Log aylantirish), keshni kamaytiring yoki diskni kengaytiring.",
  },
  cache_manager: {
    title: "Squid boshqaruv sahifasi javob beradi",
    why: "«Statistika» dagi «Squid hozir» bo'limi ma'lumotni shu sahifadan oladi.",
    fix: "Squid `manager` so'rovlariga localhost'dan ruxsat bergan bo'lishi va portlari SQUID_MANAGER_URL bilan mos kelishi kerak.",
  },
  panel_https: {
    title: "Panelga HTTPS orqali kiriladi",
    why: "HTTP orqali parol va sessiya kaliti tarmoqda ochiq yuriladi.",
    fix: "Eng oddiy yo'l: /etc/squidadmin/env ga TLS_MODE=self-signed qo'shib, panelni qayta ishga tushiring (yoki sudo ./deploy/install.sh --tls). O'z sertifikatingiz bo'lsa TLS_MODE=files. Yoki nginx/Caddy orqasida BIND_ADDR=127.0.0.1 va COOKIE_SECURE=true (README «HTTPS» bo'limi). Sertifikat muddati tugayotgan bo'lsa, uni yangilang.",
  },
};

export const groupTitles: Record<string, string> = {
  squid: "Squid",
  access: "Ruxsatlar",
  files: "Fayllar",
  tools: "Dasturlar",
  runtime: "Ish holati",
  panel: "Panel",
};

/** A check this build of the interface has no text for (the server may be newer). */
export function infoFor(c: Check): CheckInfo {
  return (
    checkInfo[c.id] ?? {
      title: c.id,
      why: "Bu tekshiruv panelning yangiroq versiyasida qo'shilgan.",
      fix: "Texnik ma'lumotga qarang.",
    }
  );
}

const severity: Record<CheckStatus, number> = { fail: 0, warn: 1, ok: 2, skip: 3 };

/** What needs attention: failures first, then warnings, keeping the server's order within each. */
export function problems(r: Report): Check[] {
  return r.checks
    .filter((c) => c.status === "fail" || c.status === "warn")
    .map((c, i) => ({ c, i }))
    .sort((a, b) => severity[a.c.status] - severity[b.c.status] || a.i - b.i)
    .map((x) => x.c);
}

/** Checks that passed or do not apply, grouped for the collapsed list. */
export function passedByGroup(r: Report): { group: string; title: string; checks: Check[] }[] {
  const order: string[] = [];
  const map = new Map<string, Check[]>();
  for (const c of r.checks) {
    if (c.status !== "ok" && c.status !== "skip") continue;
    if (!map.has(c.group)) {
      map.set(c.group, []);
      order.push(c.group);
    }
    map.get(c.group)!.push(c);
  }
  return order.map((g) => ({ group: g, title: groupTitles[g] ?? g, checks: map.get(g)! }));
}

/** The one-line verdict shown at the top. */
export function verdict(r: Report): { tone: "green" | "amber" | "red"; title: string; text: string } {
  const { fail, warn } = r.summary;
  if (fail > 0) {
    return {
      tone: "red",
      title: `${fail} ta muammo bor`,
      text: warn > 0 ? `Yana ${warn} ta ogohlantirish. Avval qizillarini tuzating.` : "Avval shularni tuzating: ular panelning bir qismini ishlatmayapti.",
    };
  }
  if (warn > 0) {
    return { tone: "amber", title: `${warn} ta e'tibor talab qiladi`, text: "Panel ishlaydi, lekin quyidagilarni ko'rib chiqing." };
  }
  return { tone: "green", title: "Hammasi joyida", text: "Panel muhiti Squid'ni boshqarish uchun to'g'ri sozlangan." };
}

/** Technical detail split into readable lines (the sudo check joins commands with "; "). */
export function detailLines(c: Check): string[] {
  if (!c.detail) return [];
  return (c.id === "sudo_rules" ? c.detail.split("; ") : [c.detail]).filter(Boolean);
}

/** Number of things to look at, for the badge on the Dashboard. */
export function attentionCount(r: Report): number {
  return r.summary.fail + r.summary.warn;
}
