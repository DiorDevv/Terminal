# Squid Admin — rivojlantirish rejasi

**Maqsad:** administrator Squid'ni boshqarish uchun hech qachon terminalga kirmasligi kerak. O'rnatishdan
tortib monitoringgacha hamma narsa paneldan bajariladi, har bir o'zgarish xavfsiz (tekshiriladi,
tarixi saqlanadi, buzilsa avtomatik qaytariladi).

Taxmin: panel **bitta Linux serverdagi bitta Squid**'ni boshqaradi (ko'p serverli rejim 8-bosqichda).

## Asosiy arxitektura tamoyillari

1. **Har bir o'zgarish tranzaksiya.** `Manager.Update`: qulf → o'qish → o'zgartirish → `squid -k parse` bilan
   tekshirish → atomik yozish → tarixga saqlash. Keyin `Reconfigure`: qayta yuklash → Squid tirikligini
   tekshirish → buzilgan bo'lsa **oxirgi ishlagan versiyaga avtomatik qaytish**.
2. **Qoidalar tartibi muhim.** Squid'da birinchi mos kelgan `http_access` ishlaydi. Boshqariladigan bloklar
   har doim to'g'ri joyga qo'yiladi (rad etish qoidalari birinchi `allow` dan oldin).
3. **Ma'lumot manbai — DB.** `squid.conf`ning boshqariladigan qismlari DB'dan generatsiya qilinadi va
   belgilangan marker bloklari ichida yashaydi; qolgan qism (qo'lda yozilgan) daxlsiz qoladi.
4. **Hech qanday jimgina xato.** Har bir amal natijasi (saqlandi / qayta yuklandi / qaytarildi) foydalanuvchiga
   ko'rsatiladi.

## Bosqichlar

### 1-bosqich — Poydevor va xizmatni boshqarish  ✅ (shu bosqichda bajarildi)
- [x] Tranzaksion `Manager.Update` + mutex (poyga sharoiti yo'q) + atomik fayl yozish
- [x] Config tarixi (DB), diff, bir tugma bilan rollback
- [x] Reload'dan keyin Squid tirikligini tekshirish va avtomatik rollback
- [x] **Xato tuzatildi:** vaqt cheklovlari `allow localhost` dan keyin turgani uchun ishlamas edi
- [x] Xizmatni boshqarish: start / stop / restart / reload / enable / disable, versiya, uptime, xotira
- [x] SQLite `foreign_keys` yoqildi, bo'sh ro'yxatlar `null` emas `[]` qaytaradi
- [x] CORS'ga `DELETE` qo'shildi, `FRONTEND_ORIGIN` sozlanadigan bo'ldi
- [x] Proksi foydalanuvchi paroli `htpasswd -i` (stdin) orqali beriladi (`ps` da ko'rinmaydi)

### 2-bosqich — Xavfsizlik (production uchun majburiy)  ✅ (bajarildi)
- [x] Standart sirlar yo'q: `JWT_SECRET` butunlay olib tashlandi (sessiyalar serverda), birinchi admin uchun
      tasodifiy bir martalik parol; eski `admin123` hisoblar kirishda parol almashtirishga majbur
- [x] Backend `root`dan chiqdi: alohida `squidadmin` foydalanuvchisi, qat'iy buyruqlar ro'yxati bilan `sudoers`,
      `deploy/install.sh` (idempotent, `--uninstall` bilan)
- [x] Token URL'dan va `localStorage`dan ketdi: `HttpOnly` + `SameSite=Strict` cookie, WebSocket cookie bilan
      autentifikatsiya qilinadi, `CheckOrigin` cheklangan (cross-site WebSocket hijacking yopildi)
- [x] Chiqishda sessiya haqiqatan bekor qilinadi; bo'sh turish (8 soat) va mutlaq (7 kun) muddat; faol sessiyalar
      ro'yxati va ularni tugatish
- [x] CSRF himoyasi (`X-Requested-With` + Origin tekshiruvi), CORS faqat ruxsat etilgan originlarga
- [x] Login: IP bo'yicha limit + hisob bloklash (5 xato → 15 daqiqa), foydalanuvchi mavjudligi vaqt bo'yicha sezilmaydi;
      butun API uchun foydalanuvchi bo'yicha rate limit; soxta `X-Forwarded-For` e'tiborga olinmaydi
- [x] Rollar: `viewer` / `operator` / `admin`, ko'p panel foydalanuvchisi, "oxirgi admin" himoyasi, parolni tiklash
- [x] Audit log: har bir o'zgartirish va kirish urinishi (rad etilganlari ham), parollar hech qachon yozilmaydi
- [ ] Ikki bosqichli autentifikatsiya (TOTP) — keyinga
- [ ] HTTPS: reverse proxy (nginx/Caddy) orqali; `COOKIE_SECURE=true` — 8-bosqichdagi Docker/nginx bilan birga

### 3-bosqich — Asosiy Squid sozlamalari (formalar orqali)  ✅ (bajarildi)
- [x] "Squid sozlamalari" sahifasi (sxemaga asoslangan, bo'limlar: Tarmoq / Kesh / Timeout'lar / Yuqori proksi):
      `http_port`, `visible_hostname`, `dns_nameservers`, `forwarded_for`, `via`, `cache_mem`, `maximum_object_size`,
      `cache_dir`, `connect_timeout`, `read_timeout`, `request_timeout`, `shutdown_lifetime`, `cache_peer`, `never_direct`
- [x] Saqlashdan oldin **ko'rib chiqish** (dry run: har bir sozlama "avval → keyin", Squid'ning o'z parser'i bilan tekshirilgan)
- [x] Maydon bo'yicha validatsiya (barcha xato bir vaqtda), kanonik yozuv (`256mb` → `256 MB`), `never_direct` uchun
      "yuqori proksisiz yoqib bo'lmaydi" qoidasi, `cache_peer` da parol (`login=`) rad etiladi
- [x] "Asl holatiga qaytarish": stock qator izohga olinadi (`# squidadmin-disabled: ...`) va qaytarilganda **bayt-baytiga**
      tiklanadi (haqiqiy 3000 qatorli config'da ham tekshirilgan)
- [x] `cache_dir` restart talab qiladi: reload qilinmaydi, "restart kerak" belgisi (Dashboard + sahifa), **tekshiruvli restart**
      (`POST /squid/settings/restart`): Squid ko'tarilmasa config avtomatik tiklanadi va Squid qayta yoqiladi
- [x] Rollar: ko'rish — operator, o'zgartirish va restart — admin; hamma o'zgarish audit va config tarixiga yoziladi

**Arxitektura qarori (rejadan farq):** sozlamalar DB'da emas, `squid.conf`ning o'zida (marker blok) saqlanadi. Sabab:
tarixdan versiya tiklansa yoki fayl qo'lda tahrirlansa, panel Squid haqiqatda ishlatayotgan narsani ko'rsatadi
(DB bilan ikki manba bo'lib qolmaydi).

**Ataylab qoldirilgan (sabab bilan):**
- `refresh_pattern` — tartibga bog'liq regex ro'yxati, 4-bosqichdagi qoidalar dvigateli bilan birga bo'lishi kerak
- Keshni tozalash (purge) — root/proxy huquqi kerak (maxsus imtiyozli yordamchi); `squid -z` esa systemd
  `ExecStartPre` orqali restart paytida o'zi bajariladi
- O'rnatish ustasi (Squid'ni o'rnatish) — panel root'siz ishlaydi; 8-bosqichdagi Docker/o'rnatuvchi bilan birga

### 4-bosqich — Kirish boshqaruvi dvigateli  ✅ (bajarildi)
- [x] Universal ACL quruvchi: `src`, `dst`, `dstdomain`, `dstdom_regex`, `url_regex`, `urlpath_regex`, `browser`,
      `port`, `method`, `time`, `proxy_auth` (+ `blocklist`, panel o'zi yaratadi). Har bir tur qiymatlari tekshiriladi va
      kanonik yoziladi; regexlar POSIX cheklovi bilan (lookahead, `\d` rad etiladi)
- [x] **Tartiblangan qoidalar** (allow/deny, "emas" sharti, yoqish/o'chirish, o'rnini o'zgartirish, istalgan joyga qo'shish);
      `http_access` bloki `squid.conf`ga generatsiya qilinadi
- [x] **Qat'iy blok tartibi** (bir nechta panel bloki bir xil nuqtaga qo'shilganda tartib tasodifiy bo'lib qolmasligi uchun):
      stock xavfsizlik denylari → blacklist → vaqt cheklovlari → **foydalanuvchi qoidalari** → stock allow'lar → LAN/auth → deny all
- [x] Foydalanuvchi bo'yicha qoidalar (`proxy_auth`: Squid'ning asosiy autentifikatsiyasida guruh yo'q, shuning uchun
      foydalanuvchilar ro'yxatiga ega ACL = guruh), IP guruhidan ACL'ga nusxalash
- [x] Shablonlar: **oq ro'yxat rejimi**, **kalit so'z bilan bloklash**, **saytni foydalanuvchilarga bog'lash**
- [x] **Tashqi blocklist'lar**: hosts / adblock (`||domain^`) / oddiy ro'yxat formatlari, ota-domen qoplagan qatorlarni
      olib tashlash, jadval bo'yicha avtomatik yangilash (bitta reload), o'zgarmasa qayta yozilmaydi, bo'sh/xato yuklash
      ishlayotgan ro'yxatni buzmaydi, **SSRF himoyasi** (loopback / link-local / metadata rad etiladi), hajm chegarasi
- [x] **Samarali siyosat** ko'rinishi (stock + `include` + barcha panel bloklari, qaysi qoida kimniki) va **"nima uchun?"
      tekshirgichi**: so'rovni Squid kabi tartib bilan baholaydi, 407 (login so'raladi) va "aniqlab bo'lmadi"ni ham ko'rsatadi
- [x] **Oracle E2E** (`deploy/e2e/phase4.py`): panel bashorati haqiqiy Squid javobi bilan 24 so'rovda solishtiriladi
      (manba IP, foydalanuvchi, usul, port, User-Agent, vaqt oynasi, CONNECT); hafta kunlari harflari va oyna chegaralari ham

**Haqiqiy Squid'da topilgan va hisobga olingan xususiyatlar:**
- `proxy_auth` ACL `auth_param` qatoridan **oldin** e'lon qilinsa Squid xato beradi → qoidalar bloki o'zining `auth_param`
  nusxasini olib yuradi (takrorlash zararsiz), autentifikatsiya sozlanmagan bo'lsa aniq xabar beriladi
- qoida ichida `proxy_auth` **birinchi** tursa, Squid hamma trafikdan login so'raydi → panel uni avtomatik **oxirga** qo'yadi
- `reload` ~40 ms da qaytadi, qoida ~70 ms keyin kuchga kiradi (Squid'ning asinxron reconfigure'i)

**Ataylab qoldirildi:**
- `mime_type` ACL: javob tomoniga tegishli (`http_reply_access`), `http_access` da ishlamaydi
- qoidalarni sichqoncha bilan tortish: hozir yuqoriga/pastga tugmalari (mantiq bir xil, `PUT /squid/access/order`)
- `refresh_pattern` (kesh tuzatish): qoidalar dvigateliga bog'liq emas, 5/8-bosqich bilan birga

### 5-bosqich — Monitoring va statistika  ✅ (bajarildi)
**Nima qilindi**
- `access.log` ni real vaqtda o'qib soatlik agregatga yig'adi (soat × qurilma × foydalanuvchi × domen): so'rovlar, trafik, keshdan (HIT), bloklangan (403 `TCP_DENIED`), 5xx xatolar. 407 login so'rovlari sanalmaydi (aks holda har autentifikatsiyalangan so'rov ikki marta chiqardi). Saqlash muddati `STATS_RETENTION_DAYS` (90 kun)
- Log aylantirilganda yoki panel qayta ishga tushganda **hech narsa yo'qolmaydi va ikki marta sanalmaydi**: ochiq fayl deskriptori + `os.SameFile`, holat birinchi qator barmoq izi + offset bilan saqlanadi
- `/stats` sahifasi (operator+): 6 ta ko'rsatkich, vaqt grafigi (24 soat / 7 / 30 kun; jadval ko'rinishi ham bor), eng ko'p so'ralgan saytlar / qurilmalar / foydalanuvchilar, so'nggi bloklanganlar, **Squid hozir** (`mgr:info`: versiya, mijozlar, kesh %, xotira, CPU, FD), disk, log o'quvchi holati, log fayllar ro'yxati va oxirgi 200 qator
- Log aylantirish tugmasi (admin): `squid -k rotate`; `logfile_rotate` sozlamasi Squid sozlamalariga qo'shildi (0–365); sudoers'ga aynan bitta yangi qator: `squid -k rotate`
- `/alerts` sahifasi (admin): Squid to'xtadi (ketma-ket 2 tekshiruv), disk to'ldi, bloklashlar ko'paydi, 5xx ko'paydi. Kanallar: Telegram, webhook, e-pochta (SMTP). Bir muammo = bir xabar; davom etsa 6 soatda eslatma; hal bo'lganda "hal bo'ldi". Tarix, sinov xabari, "hozir tekshirish"
- Sirlar (bot tokeni, webhook manzili, SMTP paroli) API orqali **hech qachon qaytarilmaydi** (faqat "saqlangan" belgisi), bo'sh qoldirilsa eskisi saqlanadi, xato xabarlariga ham tushmaydi
- `netguard` paketi: webhook, SMTP va blocklist yuklash uchun umumiy SSRF himoyasi (loopback, link-local/bulut metadata, unspecified, multicast — ulanish vaqtida, DNS/redirect orqali aylanib o'tib bo'lmaydi)

**Tekshiruv:** Go testlari (monitor, netguard, squid, api), mutatsion tekshiruv (18 mutant: 17 o'ldirildi, 1 ekvivalent — Q-kodlash CR/LF'ni o'zi neytrallaydi), haqiqiy Squid bilan `deploy/e2e/phase5.py` (panel raqamlari access.log'ni mustaqil o'qigan oracle bilan **aynan** teng: oddiy holat, panel restarti, haqiqiy `squid -k rotate`; haqiqiy webhook'ga yetkazish; Squid haqiqatan to'xtatilib ishga tushirildi), sahifalar Chrome'da ochilib ko'zdan kechirildi

**Ataylab qoldirildi / ma'lum cheklovlar**
- Telegram va SMTP haqiqiy serverga qarshi sinalmagan (Telegram — soxta API server, SMTP — soxta SMTP server bilan); webhook — haqiqiy tinglovchi bilan sinaldi
- Sirlar DB'da shifrlanmagan holda saqlanadi (DB fayli `squidadmin` foydalanuvchisiga yopiq). Saqlangan sirni API orqali o'chirib bo'lmaydi — faqat kanalni o'chirib qo'yish yoki yangisini yozish mumkin
- `logfile_rotate` noldan katta bo'lsa va tizim logrotate'i ham aylantirsa, loglar ikki marta siljishi mumkin (sozlama tavsifida yozilgan)
- Ogohlantirish holati (`squid_down` ketma-ket sanagichi, so'nggi daqiqalar hisoblagichi) xotirada: panel qayta ishga tushsa nolga tushadi
- `refresh_pattern` hali ham qoldirilgan (8-bosqich bilan)

### Audit (1–5 bosqichlardan keyin)  ✅ (topilgan nuqsonlar tuzatildi)
**Tuzatildi** (har biri testda, ko'pi mutatsion tekshiruvda ham tasdiqlangan):
- Jonli log oqimi log aylantirilgandan keyin jim qolardi, yarim yozilgan qatorni ikkiga bo'lardi, xatoni yutardi, qatori cheksiz o'sishi mumkin edi → qayta yozildi (aylantirish/qisqartirishga chidamli), yopilish sababi mijozga yetkaziladi, ko'rish oynalari soni 20 ta bilan cheklangan, ping/pong va o'qish chegarasi qo'shildi; sahifa uzilganda o'zi qayta ulanadi
- HTTP serverda timeout va so'rov hajmi chegarasi yo'q edi (login ochiq endpoint) → `http.Server` timeout'lari, 4 MB tana chegarasi, SIGTERM'da toza to'xtash, `BIND_ADDR`
- Audit logga login'da begona yozgan uzun username/maydonlar cheklovsiz tushardi → maydonlar UTF-8 xavfsiz qisqartiriladi
- Login limiter xotirasi bir marta kelib ketgan IP'lar hisobiga o'sardi → davriy tozalash
- Baza fayli `0644` (ichida parol xeshlari, sessiya tokenlari, ogohlantirish sirlari) → papka `0700`, fayl va WAL/SHM `0600`, eski bazalar ham qayta ochilganda qattiqlashtiriladi
- API javoblariga `no-store`, `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy` sarlavhalari
- `quic-go` zaifligi (GO-2026-5676) → 0.59.1; `govulncheck`: kodga ta'sir qiluvchi zaiflik 0; `npm audit`: 0 (oxirgi urinishda tarmoq xatosi)
- Repoda qolgan eski `setup-service.sh`, `squidadmin-backend.service` (`User=root`, `/home/dior`), `squidadmin-sudoers` o'chirildi
- Frontend: noma'lum manzil bo'sh sahifa berardi → bosh sahifaga yo'naltiradi; render xatosi butun ilovani oq ekranga aylantirardi → `ErrorBoundary`; `window.prompt` (parol ochiq ko'rinardi) → modal; mobil/planshetda yon menyu drawer bo'ldi; `lang="uz"`

**Ataylab qoldirildi (tavsiya):**
- Panel HTTP'da gaplashadi: production'da TLS reverse proxy (nginx/Caddy) + `BIND_ADDR=127.0.0.1` + `COOKIE_SECURE=true` (8-bosqich)
- `admin` roli xom config orqali Squid foydalanuvchisi nomidan yordamchi dasturlarni ishga tushira oladi (`external_acl_type`, `auth_param ... program`) — bu dizaydan: admin = tizim darajasidagi ishonch, alohida admin berishda shuni bilish kerak
- Config tarixi ~350 KB × 200 versiya ≈ 70 MB (siqilmagan); siqish yoki farq saqlash mumkin
- Sirlar (Telegram token, SMTP paroli) bazada shifrlanmagan; TOTP 2FA yo'q
- Frontend testlari yo'q; 17 ta `eslint-disable` (asosan `exhaustive-deps`); handler'lar alohida unit test'siz (API testlari va E2E orqali qoplangan)
- Ildiz `README.md`, CI, OpenAPI hujjati yo'q (8-bosqich)
- 7d/30d grafik ustunlari UTC chegarasida; manfiy UTC siljishli brauzerda sana yorlig'i bir kunga surilib ko'rinishi mumkin

### 6-bosqich — Foydalanuvchilar va resurs cheklovlari  ✅ (LDAP/AD tashqari — bajarildi)
**Nima qilindi**
- Hisobni **o'chirmasdan to'xtatish**, **amal qilish muddati** (sana kunning oxirigacha amal qiladi), **kunlik hajm kvotasi**, izoh, **foydalanuvchi guruhlari** (`Proxy foydalanuvchilari` sahifasi). Parollar passwd faylida qoladi; qolgan hamma narsa DB'da, `squid.conf`ga esa bitta boshqariladigan blok yoziladi (`user-policy`)
- Bloklash qoidasi faqat login yuborgan so'rovlarda ishlaydi (`req_header Proxy-Authorization`), shuning uchun login yubormagan so'rovlar bu qoida sababli parol so'ramaydi; bloklangan hisob localhost'dan ham, LAN'dan ham rad etiladi
- Muddat va kvota **taymer** (30 soniya, `POLICY_CHECK_SECONDS`) bilan tekshiriladi; Squid faqat bloklanganlar ro'yxati o'zgarganda qayta yuklanadi (yangi hisob shu uchun ham ortiqcha reload qilmaydi). Kvota hajmi `access.log` statistikasidan (soatlik agregat) olinadi
- **Cheklovlar** sahifasi: tezlik (`delay_pools`: har foydalanuvchiga / har qurilmaga / hamma uchun umumiy; KB/s + boshlang'ich "portlash") va bitta fayl hajmi (`reply_body_max_size`); kimga: hamma, foydalanuvchilar, foydalanuvchi guruhlari, IP guruhlari
- **CSV** import/eksport: eksportda parol yo'q va Excel formulalaridan himoya (`=`, `+`, `-`, `@` boshidagi kataklar); importda quruq rejim (`dry_run`), "hammasi yoki hech narsa" (bitta xato qator bo'lsa hech narsa yozilmaydi), 1000 qator / 1 MB chegarasi, Excel BOM/CRLF, mavjud hisobga parol yozilsa almashtiriladi
- Siyosat testeri (`Kirish qoidalari`) yangi blokni tushunadi (`req_header`, manba "Hisob holati")

**Real Squid'da topilgan va tuzatilgan** (`deploy/e2e/phase6.py`, 64 tekshiruv)
- `proxy_auth` qoidasi bilan rad etilgan autentifikatsiyalangan foydalanuvchi **407** oladi (brauzer parolni qayta-qayta so'raydi) → blokka `deny_info 403:ERR_ACCESS_DENIED` qo'shildi, endi oddiy 403
- Ikki panel bloki (vaqt cheklovlari va `user-policy`) ikkalasi ham "birinchi allow'dan oldin"ga yozilsa, har sinxronda o'rin almashib, config har 30 soniyada o'zgarib reload qilardi → aniq tartib: `user-policy → time-restrictions → access rules → stock allows`
- stock `allow localhost` login'ni umuman tekshirmaydi, shuning uchun autentifikatsiya va kvota faqat LAN manzili orqali sinaladi (E2E shunday yozilgan)

**Ataylab qoldirildi / ma'lum cheklovlar**
- **LDAP / Active Directory**: haqiqiy katalog serverisiz autentifikatsiyani tekshirib bo'lmaydi, faqat `squid -k parse` bilan tekshirilgan konfiguratsiya yozish tavakkal — keyinroq (slapd bilan) qilinadi
- Kvota aniqligi: statistika soatlik, shuning uchun 30 daqiqalik siljigan vaqt zonalarida kun boshi hisobi 30 daqiqagacha oldin boshlanishi mumkin; bloklash kvota to'lgandan keyin ~30–60 soniya kechikadi (log o'qish 5 s + taymer 30 s)
- Tezlik cheklovi faqat bitta havza tanlaydi: bir so'rovga birinchi mos qoida ishlaydi (qoidalar tartibi = yaratilish tartibi, tartibni o'zgartirish yo'q)
- Foydalanuvchi guruhlari hozircha faqat cheklovlarda ishlatiladi ("Kirish qoidalari" ACL'lariga bog'lanmagan)
- Bloklangan hisob uchun xato sahifasi umumiy "Access Denied" (o'zgacha matn yo'q)
- Brauzerda `Proxy foydalanuvchilari` va `Cheklovlar` sahifalari ochilib ko'rildi; tugmalar bosilib sinalmadi (API va real Squid orqali sinalgan)

### 7-bosqich — HTTPS va ilg'or imkoniyatlar
- `ssl_bump`: CA generatsiyasi, sertifikatni qurilmalarga tarqatish, istisno ro'yxati
- Transparent proxy yordamchisi (iptables/nftables qoidalari)

### 8-bosqich — Deploy va sifat  (asosiy qismi bajarildi)
**Nima qilindi**
- **Bitta binar.** Veb-interfeys `go:embed` bilan Go binariga joylanadi (`internal/web`): panel o'zi tarqatadi, nginx/Vite/Node serverda kerak emas. SPA yo'nalishlari (`/stats` ...) ishlaydi, `assets/` bir yilga keshlanadi (nom xesh bilan), qolgani har safar tekshiriladi (ETag/304), mavjud bo'lmagan fayl 404 (HTML emas), noma'lum `/api/...` JSON 404, yo'l bosib o'tish (`..`) yopilgan
- **Qat'iy Content-Security-Policy** (`default-src 'none'`, skript faqat o'zidan, WebSocket faqat shu host'ga, freymga solib bo'lmaydi). Haqiqiy Chrome'da CSP buzilishlari yo'qligi tekshirildi: kichik fayllar `data:` bo'lib joylashishi to'xtatildi (`assetsInlineLimit: 0`)
- **Shriftlar paketga qo'shildi** (Inter, JetBrains Mono): endi panelni ochgan har kim Google'ga so'rov yubormaydi va internetsiz serverda ham to'g'ri ko'rinadi
- `scripts/build.sh`: frontend + backend -> `bin/squidadmin-backend` (statik, cgo'siz, versiya belgisi bilan). `deploy/install.sh` uni ishlatadi (`--bin` bilan tayyor fayl ham bo'ladi; frontend faqat manba o'zgarganda qayta yig'iladi). Serverda Go/Node faqat yig'ish uchun kerak
- **README.md** (o'zbekcha): o'rnatish (ikki yo'l), HTTPS (Caddy va nginx), barcha sozlamalar, zaxira/tiklash, yangilash/o'chirish, muammolar jadvali, xavfsizlik modeli, ishlab chiqish
- **CI** (`.github/workflows/ci.yml`): gofmt, vet, test, govulncheck; tsc, oxlint, vitest, build, `npm audit`; bitta fayl yig'ish va artefakt. Dependabot (go, npm, actions). **GitHub'da hali ishga tushmagan**: sintaksisi va har bir qadamning mahalliy ekvivalenti tekshirilgan
- **OpenAPI** (`docs/openapi.yaml`, 80 ta operatsiya) va **drift testi**: har bir route hujjatda bo'lishi shart, hujjatdagi har bir operatsiya mavjud bo'lishi shart, va hech bir operatsiya hujjatdagi roldan ochiqroq bo'lmasligi 79 ta real so'rov bilan tekshiriladi (mutatsion tekshiruv: 4/4)
- **Frontend testlari** (vitest, 27 ta): sana o'zgartirish, formatlar, diff, kalit so'z -> regex. Test **haqiqiy nuqsonni topdi**: `keywordToPattern` faqat nuqtani himoyalardi, `c++` yoki `a|b` kabi kalit so'zlar noto'g'ri regex berardi; tuzatildi va real Squid'da qabul qilinishi tekshirildi

- **Brauzer E2E (Playwright)** (`frontend/e2e/`, 14 fayl, 38 test): haqiqiy Chromium'da panelning har bir sahifasi va funksiyasi odam qilgandek bajariladi va **serverdagi natija** ham tekshiriladi (`squid.conf`, haqiqiy proksi orqali `curl`, webhook tinglovchisi). Har bir test brauzerni ham kuzatadi: skript xatosi, konsol xatosi yoki 5xx javob testni yiqitadi. Qamrov: kirish/parol majburiy almashtirish, navigatsiya, bloklangan domenlar, IP guruhlar va vaqt cheklovlari, proksi foydalanuvchilar (CSV, guruhlar, muddat/kvota), cheklovlar, statistika/loglar, panel foydalanuvchilar va rollar (viewer/operator/admin), Squid sozlamalari, xom config, tarix, audit, kirish qoidalari (ACL, qoida, shablon, tekshirgich), blocklist manbalari, ogohlantirishlar (haqiqiy uzilish + webhook), sozlamalar (parol, sessiyalar), dashboard (stop/start/restart/reconfigure, LAN). Ishga tushirish: `frontend/e2e/README.md`. **Topilgan va tuzatilgan:** "Samarali siyosat" varag'i bo'sh ACL'da (`args: null`) qulardi (backend endi `[]` beradi, frontend ham himoyalangan, regression testi bor)
- **Ma'lum muammo (hal qilinmagan):** Dashboard'dagi "Tizim yoqilganda avtomatik ishga tushirish" kaliti `install.sh` o'rnatgan xizmatda 422 qaytaradi: `ProtectSystem=full` tufayli `/etc` faqat o'qish uchun, `systemctl enable squid` esa `/etc/systemd/system` va `/etc/rc*.d` ga yozadi. Yechim: xizmat faylidagi `ReadWritePaths` ga shu yo'llarni qo'shish (xavfsizlik qarori, egasi tasdiqlashi kerak) yoki kalitni olib tashlash. E2E'da `test.fixme` sifatida qayd etilgan

**Ataylab qoldirildi**
- **Docker / docker-compose:** panel Squid'ni `systemctl`/`squid -k` bilan boshqaradi, ya'ni Squid bilan bir mashinada (yoki bir konteynerda) bo'lishi kerak. Bitta konteynerli variant (Squid + panel, `SQUID_MANAGER=direct`) mumkin, lekin bu muhitda Docker yo'qligi uchun tekshirib bo'lmaydi; tekshirilmagan Dockerfile chiqarmaslik uchun keyinga qoldirildi
- i18n (uz/ru/en), ko'p serverli boshqaruv (agent arxitekturasi)
- Handler'lar uchun alohida unit testlar (API testlari va E2E orqali qoplangan)

## Tavsiya etilgan tartib
1 → 2 → 3 → 4 → 5 → 6 → 8 → 7. (1–6 va 8-bosqich asosi bajarildi; qolgani quyidagi "Keyingi ishlar reja"da.) Har bosqich oxirida haqiqiy Squid'da (WSL) qo'lda va avtomatik tekshiriladi.

## Keyingi ishlar reja (2026-09-20 holati, ertaga shu yerdan davom etamiz)

**Holat:** 1–6-bosqich, audit, 8-bosqich asosi va brauzer E2E (14 fayl, 38 test) bajarilgan, hammasi GitHub'da (`main`). CI (Go, frontend, bitta fayl yig'ish) yashil. Hozirgi ma'lum nosozlik faqat bitta (A.1).

### A. Avval yopiladigan narsalar
1. **"Tizim yoqilganda avtomatik ishga tushirish" kaliti** (Dashboard) `install.sh` o'rnatgan xizmatda 422 beradi: `ProtectSystem=full` `/etc` ni yozishdan himoyalaydi, `systemctl enable squid` esa `/etc/systemd/system` va `/etc/rc*.d` ga symlink yozadi. **Qaror kerak (egasi):**
   - (tavsiya) `deploy/install.sh` dagi `ReadWritePaths` ga `/etc/systemd/system -/etc/rc0.d ... -/etc/rcS.d` qo'shish. Faqat sudo bilan ruxsat berilgan root buyruqlari uchun yo'l ochiladi, panel jarayonining o'ziga yangi huquq bermaydi; yoki
   - kalitni paneldan olib tashlash.
   Tuzatgach: `e2e/14-dashboard.spec.ts` dagi `test.fixme` ni oddiy `test` ga aylantirish va qayta yurgizish.
2. Git muallifini sozlash (`git config --global user.name/user.email`); hozircha commitlar `DiorDevv` nomidan `-c` bilan qilingan.
3. Dependabot 6 ta PR ochgan (actions va npm yangilanishlari): CI yashil bo'lganlarini ko'rib chiqib qo'shish (major versiyalarda changelog o'qish).

### B. Real serverda sinov (1–2 hafta, eng muhim)
- Toza Ubuntu/Debian serverga `sudo ./deploy/install.sh --bin bin/squidadmin-backend` (boshqa distributivda o'rnatish, Squid paketi nomi/yo'llari farqi).
- 5–10 kishilik haqiqiy trafik: katta `access.log` bilan statistika tezligi, blocklist bilan `reconfigure` paytidagi uzilish (hozir bir necha soniya), xotira/CPU.
- Brauzer E2E'ni shu serverga qarshi yurgizish (`BASE_URL`, `E2E_ADMIN_PW`); Firefox/WebKit loyihalarini qo'shish.
- Telegram va SMTP kanallarini haqiqiy hisob bilan bir marta sinash (hozircha faqat soxta serverga qarshi).
- Yangi tashqi blocklist qo'shishni haqiqiy ro'yxat bilan qayta tekshirish.

### C. Xavfsizlik qarzlari (7-bosqichdan oldin)
- Sirlarni (Telegram tokeni, SMTP paroli, webhook manzili) bazada shifrlash: `/etc/squidadmin/env` dagi master kalit bilan.
- TOTP 2FA (kamida admin uchun) + tiklash kodlari.
- Zaxira: bazani va config tarixini paneldan yuklab olish/tiklash.
- Ogohlantirish hisoblagichlarini bazaga yozish (hozir xotirada, qayta ishga tushganda nolga tushadi).
- Sirlarni API orqali tozalash imkoniyati (hozir o'zgartirish mumkin, o'chirish mumkin emas).
- Config tarixi hajmi (siqish/eski versiyalarni tozalash).

### D. 7-bosqich: HTTPS va ilg'or (C dan keyin)
- `ssl_bump`: CA yaratish, sertifikatni qurilmalarga tarqatish sahifasi, istisno ro'yxati (bank/tibbiyot saytlari bump qilinmasin), huquqiy ogohlantirish matni.
- Shaffof proksi yordamchisi (iptables/nftables): avval "ko'rish rejimi" (nima qo'shiladi), keyin qo'llash, uzilib qolsa avtomatik qaytarish (noto'g'ri qoida serverni tarmoqdan uzib qo'yadi).
- Sinov: haqiqiy Squid + `curl --proxy-cacert`, E2E `phase7.py`.

### E. Keyinroq / hozircha kerak emas
- Docker (`SQUID_MANAGER=direct`, panel Squid bilan bir konteynerda; Docker bor muhitda tekshirish shart), LDAP/AD (haqiqiy katalog kerak), i18n (uz/ru/en), ko'p serverli boshqaruv (agent), `refresh_pattern` (kesh sozlash), foydalanuvchi guruhlarini kirish qoidalarida ishlatish, qoidalarni sudrab tartiblash (hozir yuqoriga/pastga tugma), handler'lar uchun alohida unit testlar, Squid o'rnatish ustasi va kesh tozalash.

### Ertaga boshlash tartibi
1. A.1 bo'yicha qaror (yuqoridagi tavsiya) → tuzatish → `14-dashboard` da `fixme` ni olib tashlash.
2. A.3 Dependabot PR'larini ko'rish.
3. B: real serverga o'rnatish rejasi (qaysi server/VM borligini aniqlash).
4. C: sirlarni shifrlash va 2FA dan boshlash.

**E2E ishga tushirish eslatmasi:** `frontend/e2e/README.md`. `01-auth` admin birinchi ishga tushirish holatida bo'lishini talab qiladi (dev serverda hozir shunday); bir martalik parol `E2E_ADMIN_PW` bilan beriladi (repoda saqlanmaydi).

---

# Professional darajaga chiqarish rejasi (2026-09-21)

**Maqsad:** panel Squid'ni to'liq boshqarsin, **xatosiz** ishlasin va har bir qadami **tushunarli** bo'lsin.
Bu ikki so'z ishlaydigan ta'rifga aylantirildi, pastdagi hamma bosqich shunga bo'ysunadi.

## "Xatosiz" degani nima
1. **Panel Squid'ni hech qachon o'ldirmaydi.** Tranzaksiya + avtomatik rollback (bor). Yangi: tashqi (qo'lda) o'zgarishni sezish (drift), buzilgan holatdan o'zini tiklash.
2. **Panel o'z muhitidagi muammoni o'zi topadi.** A.1 xatosi shu turdan: kod to'g'ri, muhit (systemd `ProtectSystem`) boshqacha. Buni **"Tizim tekshiruvi" (doctor)** sahifasi ushlaydi, foydalanuvchi 422 ko'rmasdan oldin.
3. **Har bir funksiya 4 qatlam bilan tasdiqlanadi:** unit → API → **haqiqiy Squid'da oracle E2E** → brauzer E2E. Bittasi yetishmasa "bajarildi" deb belgilanmaydi.
4. **Sinov real muhitda, har PR'da.** CI'da Debian, Ubuntu, Rocky konteynerlarida haqiqiy Squid ko'tarilib, `phaseN.py` va Playwright yuradi. Hozir faqat bitta mashinada sinalgan, eng katta xavf shu.
5. **Buzilish sinovlari (chaos):** reload paytida Squid o'ldirilsa, disk to'lsa, `squid.conf` qo'lda buzilsa, ikki admin bir vaqtda saqlasa, panel yozish o'rtasida o'chsa, log aylantirilsa. Har biri uchun kutilgan xatti-harakat testda yozilgan.

## "Tushunarli" degani nima
1. **Har bir o'zgartirishdan oldin ko'rish:** nima o'zgaradi (diff), nimaga ta'sir qiladi ("12 foydalanuvchi", "Squid reload bo'ladi, ~1 s"), keyin tasdiq. Keyin natija: saqlandi / reload qilindi / qaytarildi, va **"Bekor qilish"** tugmasi.
2. **Xato xabari 3 qismli:** nima bo'ldi, nega, nima qilish kerak. Backend xato kodlari (`ErrCode`) frontend'da o'zbekcha matn va yechimga bog'lanadi. "422" yoki "config validation failed" foydalanuvchiga ko'rinmaydi.
3. **Oddiy til, atamalar izohi.** ACL, `delay_pools`, `proxy_auth` kabi so'zlar yoniga qisqa izoh va misol; "Nima uchun?" tekshirgichi alohida sahifa.
4. **Bo'sh holat va birinchi kirish:** o'rnatish ustasi ("Squid topildi / topilmadi, tavsiya etilgan boshlang'ich sozlama").
5. **Til:** uz / ru / en. **Kirish qulayligi:** klaviatura, kontrast, ekran o'quvchi (Playwright'da axe tekshiruvi).

## Ishni qabul qilish shartlari (Definition of Done), har bir vazifa uchun
- [ ] Go testi (yaxshi va yomon yo'l) va API testi, OpenAPI yangilangan (drift testi yashil)
- [ ] Yangi Squid xususiyati bo'lsa: `deploy/e2e/phaseN.py` da **haqiqiy Squid** bilan oracle tekshiruv
- [ ] Brauzer E2E (Playwright): odam qilgandek bajariladi, **serverdagi natija** ham tekshiriladi
- [ ] Xato yo'llari: foydalanuvchi ko'radigan xabar yozilgan va testlangan
- [ ] Rollar (viewer/operator/admin), audit yozuvi, `null` o'rniga `[]`
- [ ] Mutatsion tekshiruv (kamida xavfli mantiqda: tartib, regex, vaqt, xavfsizlik)
- [ ] ROADMAP va README yangilangan, ataylab qoldirilgan narsa **sababi bilan** yozilgan

---

## Bosqichlar (tartib bilan)

### P0 — Ishchi muhit  (asosiy qismi bajarildi, 2026-09-21)
- [x] Go 1.27.1 va Node 22.23.2 (CI bilan bir xil) `~/sdk` ga o'rnatildi (root'siz), PATH `~/.zshrc` da; `govulncheck`, Playwright Chromium ham o'rnatildi
- [x] Boshlang'ich holat yashil: `go build/vet`, `gofmt` (bo'sh), `go test ./...` (hamma paket `ok`), `tsc -b`, `vitest` (27/27), `npm ci` (0 zaiflik), `govulncheck` (kodga ta'sir qiluvchi 0). `oxlint` faqat ogohlantirish beradi (`set-state-in-effect`, `only-export-components`), xato yo'q
- [x] Shu mashinada panel (`:8080`) va Squid ishlab turibdi (`squidadmin`, `squid` faol); Chromium panelni ochib ko'rdi
- [ ] Docker: foydalanuvchi `docker` guruhida emas (socket'ga ruxsat yo'q); CI matritsasini shu yerda mahalliy sinash uchun `sudo usermod -aG docker dior` kerak
- [ ] `slapd` (LDAP sinovi, P5) o'rnatilmagan; `sudo apt install slapd` kerak, `sudo` parol so'raydi
- [ ] Sinov Squid'i: hozirgi ishlab turgan `/etc/squid` ga tegmaslik uchun alohida nusxa (o'z config va port) yoki konteyner

### P1 — Ishonchlilik poydevori (xatosizlikning asosi)  (1–3 bajarildi; 4 qisman; 5–7 navbatda)
1. [x] **A.1**: `deploy/install.sh` dagi `ReadWritePaths` ga `/etc/systemd/system` va `-/etc/rc*.d` qo'shildi, `14-dashboard` da `fixme` → oddiy test. **Tasdiqlandi haqiqiy systemd sandbox'ida** (`systemd-run --user -p ProtectSystem=full`): tuzatishdan oldin bu yo'llar `ro`, keyin yozish mumkin. `systemctl enable` ning o'zi haqiqiy o'rnatilgan xizmatda hali sinalmagan (root bilan `install.sh` qayta yurgizilishi kerak)
2. [x] **Tizim tekshiruvi (doctor)**: `GET /api/system/check` (admin) + `/system` sahifasi + Dashboard'da xabar. 18 ta tekshiruv: `squid_binary`, `squid_running`, `config_parses`, `config_blocks` (marker juftligi), `sudo_rules` (`sudo -n -l` bilan har bir buyruq **aynan panel ishlatadigan argumentlar** bilan), `autostart_writable` (statfs `ST_RDONLY`: A.1 turidagi muammoni ushlaydi), `panel_user`, `config_writable` (katalog va fayl), `blacklist_file`, `blocklist_dir`, `passwd_file`, `access_log`, `data_dir` (yozish va 0700), `htpasswd_bin`, `auth_helper`, `disk_space` (85% / 95%), `cache_manager`, `panel_https`. Backend faqat texnik ma'lumot va barqaror `id` beradi; sarlavha, sabab va yechim matnlari frontend'da (`lib/doctor.ts`, keyin tarjima qilinadi)
   - Sinov: 18 ta Go test funksiyasi, 28 tekshiruv bilan (mutatsion tekshiruv: 13 mutantdan 12 o'ldirildi; birinchi turda 2 ta tirik qolgan mutant testlarni to'ldirishga olib keldi, 1 ta ekvivalent ortiqcha kod olib tashlandi), API rollari, 15 ta vitest (Go manbasidagi ID'lar bilan drift testi), Playwright `15-system-check` (6 test, jumladan **haqiqiy nosozlik**: buzilgan marker → aniqlanadi → tuzatilgach yo'qoladi), haqiqiy 3000 qatorli config'da yolg'on signal yo'q
   - Topilgan va hisobga olingan: `sudo` muhit o'zgaruvchilarini tozalaydi; sudoers qoidasi bitta flag'ga farq qilsa ham buyruqni qoplamaydi (`stop` va `restart` uchun `--no-block`), shuning uchun doctor aynan panel ishlatadigan qatorlarni tekshiradi (`Manager.PrivilegedCommands`)
   - Yo'lda topilgan **mavjud test xatosi**: `08-panel-users-roles` (operator testi) `signIn` dan keyin `change-password` sahifasini kutmasdan parol maydonlarini to'ldirardi (viewer testida kutish bor edi). Tez mashinada maydon bo'sh qolib, `PUT /auth/password` 400 berardi; har safar yiqilardi. Kutish qo'shildi
3. [x] **Drift aniqlash**: `squid.conf` panel tashqarisida o'zgarsa (qo'lda tahrir, paket yangilanishi) panel buni ko'radi, farqni ko'rsatadi va tanlov beradi.
   - Qoida: **fayl diskdagi oxirgi tarix versiyasidan farq qilsa, drift**. Yangi saqlash joyi yo'q: panelning har bir yozuvi (o'zgartirish, rollback) allaqachon tarixga tushadi; `CheckDrift` shuni fayl bilan solishtiradi (`GET /squid/drift`, admin)
   - Panel o'zgartirishidan oldin (`Manager.Update`) tashqi o'zgarish **alohida tarix yozuvi** bo'lib saqlanadi ("changed outside the panel..."): tarix haqiqiy vaqt tartibini ko'rsatadi, tashqi o'zgarish panelga taalluqli bo'lib qolmaydi va uni keyin tiklash mumkin. Panel o'zgartirishi tashqi tahrirni **saqlab qoladi** (ustiga yozmaydi)
   - Tanlov: **Qabul qilish** (`POST /squid/drift/accept`: diskka tegmaydi, faqat tarixga yozadi) yoki **qaytarish** (mavjud `restore`, tashqi o'zgarish tarixda qoladi va yana tiklanadi). Config tarixi sahifasida banner, "tashqaridan" belgisi, diskdagi holat farq qilsa hech bir versiya "joriy" deb belgilanmaydi; Tizim tekshiruvida `config_drift` (Dashboard xabari ham shu orqali)
   - Xavfsizlik: o'zgartirish ketayotganda (qulf band) `CheckDrift` kutmaydi va "drift yo'q" deydi, chunki shu on fayl tarixdan oldinda (yolg'on signal bo'lardi); keyingi tekshiruv aniq holatni ko'radi
   - Sinov: 14 ta Go test (mutatsion tekshiruv: 12 mutantning hammasi o'ldirildi), API rollari va to'liq oqim, doctor testi, vitest, Playwright `16-config-drift` (6 test: diskka haqiqiy yozuv, aniqlash, farq, qabul, qaytarish, panel o'zgartirishi)
   - Cheklov: qatorlar soni ko'p to'plam farqi (tartib o'zgarsa 0/0, lekin drift baribir aniqlanadi va shunday yoziladi); Squid'ning ishlayotgan konfiguratsiyasi bilan diskdagi fayl farqi (reload qilinmagan tahrir) bu yerda tekshirilmaydi
   - **Sinov maydonida topilgan xavfsizlik nuqsoni (tuzatildi):** o'chirilgan proxy foydalanuvchi va almashtirilgan **eski parol 2 soatgacha ishlayverardi**: panel `auth_param basic credentialsttl 2 hours` yozar, Squid esa muvaffaqiyatli loginni shuncha eslab qoladi va `reload` keshni tozalamaydi (haqiqiy Squid'da tasdiqlangan: hisob o'chirilgandan keyin ham 200). Tuzatish: standart `1 minute` (`SQUID_AUTH_CREDENTIALS_TTL`, noto'g'ri qiymat config'ga o'tmaydi); eski o'rnatishdagi aynan shu 2 soatlik qator panel ishga tushganda yangilanadi (faqat panelning o'z blokida, qo'lda yozilgani daxlsiz; tarixga izoh bilan); Tizim tekshiruvida `auth_cache_ttl` (10 daqiqadan uzun bo'lsa ogohlantiradi). Hisobni **to'xtatish** (disable) bundan oldin ham darhol ishlagan: alohida `deny` qoidasi. 5 ta Go test funksiyasi (mutatsion tekshiruv: 8/8 va 7/7 o'ldirildi). Cheklov: muddat tugagunga qadar (standart 1 daqiqa) eski parol ishlaydi; darhol kerak bo'lsa hisobni avval to'xtating
   - **Sinov maydoni** (`scripts/playground.sh`, `deploy/e2e/playground_check.py`): alohida Squid + panel, root'siz, bitta papkada; saqlangan stsenariy (30 tekshiruv) haqiqiy proksi orqali: saytni bloklash/ochish (403, subdomen, `TCP_DENIED` logda, "nega?" tekshirgichi va statistika bilan taqqoslash, config'da iz qolmasligi), LAN manzilidan login (407/403), hisobni to'xtatish, parol almashtirish, o'chirish. Foydalanuvchi qo'lda sinashi uchun ham mo'ljallangan
4. [~] **Buzilish sinovlari** (qisman bajarildi). Har bir holat uchun kutilgan xatti-harakat testda yozilgan (`squid/chaos_test.go`, 9 mutantning hammasi o'ldirildi):
   - [x] Ikki administrator xom muharrirdan bir vaqtda saqlaydi: **topilgan haqiqiy xato** (ikkinchi saqlash birinchisining ishini jimgina o'chirardi). Tuzatildi: `GET /squid/config` `revision` qaytaradi, `PUT` uni yuboradi, mos kelmasa **409** (hech narsa yozilmaydi; muharrirda foydalanuvchi matni saqlanadi, "Yangisini yuklash" tugmasi). Revision berilmasa eski xatti-harakat (skriptlar). E2E `17-config-editor-conflict`
   - [x] Muharrirda reload xato bersa (panel eski faylni qaytardi) sahifa haqiqiy faylni qayta yuklaydi (avval ekranda qaytarilgan matn qolardi)
   - [x] Qo'lda buzilgan config: panel o'zgartirishni Squid xabari bilan rad etadi, lekin tarixdan oxirgi yaxshi versiyaga qaytish ishlaydi (panel qulflanib qolmaydi)
   - [x] Yozish xatosi (disk/ruxsat): fayl, tarix va "kutilayotgan reload" holati o'zgarmaydi, vaqtinchalik fayl qolmaydi
   - [x] Fayl yozildi, lekin tarixga yozilmadi (panel o'chdi / baza band): drift sifatida ko'rinadi, yo'qolmaydi
   - [x] Reload xato + avtomatik rollback ham yozilmadi: xato ikkalasini ham aytadi, "tiklandi" deb yolg'on aytmaydi
   - Avvaldan sinalgan: reload xatosi/Squid o'lishi → rollback, parallel yozuvlar, tekshiruvdan o'tmagan config yozilmaydi
   - [ ] Qolgan: panel yozish va reload orasida o'chsa "kutilayotgan reload" xotirada yo'qoladi (keyingi reload'da rollback nuqtasi bo'lmaydi; hozir faqat drift ko'rsatadi); to'lgan disk (`ENOSPC`) haqiqiy sinovi; log aylantirish paytida ingest (audit'da yopilgan, qayta sinash kerak)
4a. [x] **Paket yangilanishidan himoya (qayta qo'llash)** (2026-10-11). **Real hodisa:** shu serverda `apt upgrade` (Squid 7.6 → 7.7) paketning `squid.conf`ini o'rnatdi; panelning proxy login bloki yo'qoldi, LAN foydalanuvchilari kira olmay qoldi, eski panel binari buni sezmadi.
   - Qaror: `conf.d` ga ko'chirish o'rniga **aniqlash + qayta qo'llash**. Sabab: sozlamalar formasi Squid'ning standart qatorlarini `squid.conf` ichida o'chirib qo'yadi (`# squidadmin-disabled:`), paket fayli ularni baribir qaytaradi (masalan, ikki `http_port` bitta portda). Bundan tashqari, `conf.d` Debian'da `allow localhost` dan keyin ulanadi, ya'ni bloklash qoidalarining joyi o'zgarardi. Tarix, drift va xom muharrir bitta fayl bilan qoladi
   - Qoida: fayldagi **panel belgilari birdaniga yo'qolsa** (`# --- squidadmin` bloklari va `# squidadmin-disabled:` qatorlari) va tarixdagi oxirgi **ongli** o'zgarishda ular bor bo'lsa, fayl almashtirilgan deb hisoblanadi. Avtomatik yozuvlar ("changed outside the panel", "blacklist directives added") o'tkazib yuboriladi. Qo'lda tahrir (belgilar qoladi), xom muharrir, tarixdan tiklash va drift'ni qabul qilish **hurmat qilinadi**
   - Tiklash: barcha generatorlar (blacklist, proxy login, LAN, sozlamalar, vaqt cheklovlari, kirish qoidalari, hisoblar/limitlar) sof matn funksiyasiga ajratildi va **bitta o'zgarish**da (bitta `squid -k parse`, bitta tarix yozuvi) qo'llanadi. Bitta qism tiklanmasa, qolganlari baribir tiklanadi. `cache_dir` kabi sozlamalar uchun reload emas, tekshiriluvchi restart. Squid rad etsa, o'sha fayl uchun qayta urinmaydi
   - Qachon: panel ishga tushganda (boshqa hamma narsadan oldin) va har 15 soniyada (`REAPPLY_CHECK_SECONDS`; `SQUID_AUTO_REAPPLY=false` bilan o'chadi). Xabar: log, audit (`system`), ogohlantirish (yangi tur `notice`, shart yoqilmagan bo'lsa ham kanallarga ketadi)
   - Sinov: 11 ta Go test (`squid/reapply_test.go`) va `monitor` testi; sinov maydonida **haqiqiy Squid** bilan yangi bo'lim (10 tekshiruv): paket faylini qo'yish → LAN login yo'qoladi → 15 soniya ichida o'zi tiklanadi, `squid.conf` bayt-baytiga avvalgidek, tarix, ogohlantirish, audit. Panel o'chiq paytida almashtirish ham qo'lda sinaldi (ishga tushganda tiklandi)
   - Cheklov: faqat LAN yoqilgan, boshqa belgisi yo'q config'da almashtirish aniqlanmaydi (drift ko'rsatiladi). Config muharririda qo'lda yozilgan qatorlar tiklanmaydi
5. [x] **Zaxira/tiklash paneldan** (2026-10-11). `internal/backup`: `.tar.gz` ichida `manifest.json` (format, versiya, server yo'llari, har fayl uchun SHA-256), baza nusxasi (`VACUUM INTO`, **sessiyalarsiz**), `squid.conf`, `passwd`, blacklist, blocklist fayllari. Fayl `0600`, saqlash papkasi `0700`
   - Tiklash ikki bosqichli: **ko'rish** (hozir va zaxiradagi sonlar, `squid.conf` farqi, muammolar: boshqa yo'llar, Squid qabul qilmasligi) va **qo'llash**. Qo'llashdan oldin **joriy holat zaxirasi** (`pre-restore`) olinadi, shuning uchun tiklashni ham bir bosishda qaytarish mumkin
   - Tartib: fayllar (Squid config'ni tekshira olishi uchun) → `squid -k parse` → baza (bitta tranzaksiya, `ATTACH`, faqat ikkala tomonda bor ustunlar: eski panel zaxirasi ham tiklanadi) → `squid.conf` (tarixga yozuv bilan) → limitlarni yangilash va reload. Baza o'zgarguncha bo'lgan har qanday xatoda hamma narsa avvalgidek qoladi
   - Tiklanadi: qoidalar, ACL, blocklist manbalari, vaqt cheklovlari, IP/foydalanuvchi guruhlari, limitlar, proxy hisob sozlamalari, ogohlantirish sozlamalari. Ixtiyoriy: statistika, panel foydalanuvchilari (hamma chiqariladi; zaxirada faol admin bo'lmasa rad etiladi). Hech qachon: sessiyalar, audit log, config tarixi, log o'quvchi va ogohlantirish holati
   - Arxivni ochishda qat'iy tekshiruv: faqat ma'lum nomlar (`..`, absolyut yo'l, symlink, noma'lum fayl, takror, manifestda yo'q fayl rad etiladi), checksum, yangiroq format, SQLite `quick_check`. Saqlangan zaxira nomi qat'iy naqsh bilan (papkadan tashqariga chiqib bo'lmaydi)
   - Avtomatik: har `AUTO_BACKUP_HOURS` (24) soatda, ishga tushgandan 5 daqiqa keyin birinchi tekshiruv; oxirgi `BACKUP_KEEP` (7) avtomatik va 5 ta `pre-restore` saqlanadi, qo'lda olinganlar o'chirilmaydi. Yuklab olish `POST` (audit'ga tushadi), hamma amal faqat admin
   - Yo'lda topilgan: bir soniyada ikki zaxira (tiklash va darhol qaytarish) bir xil nom olardi; endi `_2` qo'shimchasi va `link` (ustiga yozmaydi). `writeFileAtomic` endi fayl guruhini saqlaydi (masalan `passwd` `root:proxy 0640`: yangi fayl panel guruhini olib, Squid o'qiy olmay qolishi mumkin edi)
   - Sinov: 15 ta Go test (`backup`), 4 ta API test (rollar, to'liq oqim, noto'g'ri kirish, yuklash chegarasi faqat tiklash yo'lida 512 MB), 3 ta vitest, Playwright `18-backups` (5 test), sinov maydonida haqiqiy Squid bilan 12 tekshiruv (zaxira → o'zgarish → tiklash → proxy login yana ishlaydi, bloklangan sayt yana 403 → qaytarish)
5a. [x] **Panelning o'z HTTPS'i** (2026-10-11). `internal/tlsserve`: `TLS_MODE=self-signed` (ECDSA P-256, xost nomi, `localhost` va mashinaning barcha IP'lari uchun; `0600` fayllar `tls/` da; qayta ishga tushganda o'sha sertifikat, muddati 30 kundan kam qolsa ishlab turgan panelda ham yangilanadi) yoki `files` (o'z sertifikati; almashtirilsa 10 soniyada qayta o'qiladi, buzilgan juft eskisini almashtirmaydi). **Bitta port**: birinchi bayt bo'yicha ajratiladi (TLS `0x16`), oddiy `http://` → `308 https://`. TLS 1.2+, HTTP/1.1 (WebSocket uchun). O'rnatuvchi yangi o'rnatishda `self-signed` qo'yadi (`--no-tls`), mavjudiga `--tls`. Tizim tekshiruvi rejim, muddat va SHA-256 barmoq izini ko'rsatadi (14 kun qolganda ogohlantirish, tugasa xato). Sinov: 7 ta Go test (haqiqiy soketlar: HTTPS, redirect, TLS 1.1 rad, jim ulanish boshqalarni to'smaydi), doctor testi; haqiqiy binar bilan: health, 308, `Secure` cookie, `wss` 101, qayta ishga tushganda barmoq izi o'zgarmaydi
5b. [x] **Ishlab turgan Squid'ga o'rnatish to'plami** (2026-10-11; maqsad: 4000 xodimli kompaniyaning mavjud Squid serveri). `squidadmin-backend preflight`: hech narsani o'zgartirmasdan Squid versiyasi, `squid -k parse`, include'lar, mavjud login usuli (AD/NTLM bo'lsa "Proxy foydalanuvchilari" sahifasidan foydalanmaslik haqida ogohlantirish, boshqa `passwd` yo'li), log formati (statistika uchun), port parametrlari, ssl-bump, mavjud `delay_pools`, SMP, allow qoidalari tartibi va **birinchi ishga tushishda qo'shiladigan aniq qatorlar** (diff). `--root` bilan serverdan olingan nusxa ustida ishlaydi. O'rnatuvchi Squid'ga tegishdan oldin preflight'ni yurgizadi (to'siq bo'lsa to'xtaydi, `--force`) va `/etc/squid`ni egalari/ruxsatlari bilan zaxiralaydi (oxirgi 10 ta). `deploy/rollback.sh`: panelni to'xtatadi, hozirgi holatni ham saqlaydi, zaxirani alohida papkaga ochib almashtiradi (yarim yozilgan holat bo'lmaydi), arxivda `/etc/squid`dan tashqari fayl bo'lsa rad etadi, Squid'ni reload qiladi. Yo'riqnoma: `docs/production.md`. Sinov: 6 ta Go test (stock, kompaniya config'i, to'siqlar, yo'llar, hech narsa yozilmasligi), rollback user namespace'da soxta systemctl/squid bilan (tiklash, ruxsatlar, yomon arxiv rad etilishi)
5c. [x] **Qurilmalarni ulash (PAC/WPAD)** (2026-10-11). `squid/clients.go`: PAC sozlamasi (proxy'lar zaxira tartibida, proxy'siz domenlar, ichki manzillar, "proxy ishlamasa to'g'ridan-to'g'ri" (standart: o'chiq, chunki qoidalar chetlab o'tiladi), yoqish/o'chirish), bazada `client_config` (zaxiraga kiradi). PAC skripti DNS so'rovisiz (isInNet faqat IP literallar uchun), Node'da haqiqiy bajarib tekshirildi. `/proxy.pac` va `/wpad.dat` login'siz, HTTPS yoqilgan bo'lsa ham oddiy HTTP orqali beriladi (qolgan hamma yo'llar 308). PAC havolasida hech qachon loopback bo'lmaydi. **"Kim foydalana oladi"**: har bir server tarmog'idan (server o'z manzili emas), internetdan (TEST-NET-3) va localhost'dan login'siz so'rov policy evaluator bilan baholanadi; login'siz ochiq bo'lsa qizil, login so'rasa sariq ogohlantirish; konteyner tarmoqlari ajratiladi. Sahifa: "Qurilmalarni ulash" (GPO, Windows, macOS, iPhone, Android, WPAD/DHCP 252, firewall maslahati, Kerberos uchun DNS nomi eslatmasi). Yo'lda: Statistika sahifasida uzun disk yo'li telefonda sahifani yonga cho'zardi (tuzatildi). Sinov: 7 Go test, API testi (rollar, PAC login'siz, saqlash, o'chirish), handler testi, 4 vitest, Playwright `19-connect` (3)
5d. [x] **4000 kishilik hajm: statistika qayta qurildi** (2026-10-11). O'lchov: `cmd/loadgen` (4000 xodim, 2500 so'rov/kun, 20 000 domen Zipf taqsimotida, 80% HTTPS, 4% bloklangan, 10 mln qator / 1.2 GB) va `scripts/loadtest.sh` (`-tags loadtest`: haqiqiy ingest, 30 kunlik tarix, har bir hisobot vaqti).
   - Topilgan: butun backlog bitta tranzaksiya va xotirada (**3.5 GB**), `stats_hourly` kuniga **6.4 mln qator / 835 MB** (90 kunda ~70 GB), 24 soatlik hisobotlar **7–13 s**, kvota tekshiruvi (har 30 s) **7 s**, rad etilganlar bir partiyada 400 ming qator yozilardi
   - Yechim: ingest har **100 ming qatorda** yoziladi (pozitsiya bilan bitta tranzaksiyada); rad etilganlar ro'yxatiga bo'lakdan faqat oxirgi 5000 tasi. Jadvallar maqsad bo'yicha: `traffic_hour`, `user_hour`, `client_hour`, `domain_hour` (8 kun), `domain_day`, `who_domain_day` ("kim qaysi saytga", user yoki IP; `DETAIL_RETENTION_DAYS`, standart 31). `domain` hisobotlari 24h/7d uchun soatlik, 30d uchun kunlik jadvaldan. Eski `stats_hourly` bir marta ko'chiriladi (yangilanishda va eski zaxira tiklanganda), keyin bo'shatiladi
   - Natija (30 kunlik ma'lumot bilan): 24h hisobotlar **30–170 ms**, 7d/30d **0.2–1.4 s**, kvota **21 ms**, xotira **59 MB**, ingest 29 ming qator/s (kompaniya o'rtacha ~300/s chiqaradi), bir kunlik baza **178 MB**. 30 kunlik baza 4.9 GB, deyarli hammasi `who_domain_day` (sun'iy ma'lumotda kuniga 4 mln qator; realda bir necha barobar kam, muddatni kamaytirish mumkin)
   - Sinov: rollup testlari (har jadval, bo'laklar soni, rad etilganlar chegarasi, eski ma'lumotni bir marta ko'chirish va ikki marta sanamaslik, har jadval o'z muddati), mavjud monitor/API testlari; sinov maydonida haqiqiy eski bazadan ko'chirish (168 so'rov yo'qotishsiz) va to'liq stsenariy
5e. [x] **Ikki bosqichli kirish (TOTP) va sirlarni shifrlash asosi** (2026-10-11). `internal/secret`: AES-256-GCM, kalit `secret.key` (0600, birinchi ishga tushishda, parallel start'da ham bitta kalit), `enc:v1:` prefiksi, eski ochiq qiymatlar o'qiladi. `auth/totp.go`: RFC 6238 (test vektorlari bilan), ±1 davr, **kod bir marta ishlaydi** (oxirgi qadam saqlanadi). Login: parol to'g'ri bo'lsa sessiya emas, 5 daqiqalik **challenge** (5 urinish, faqat xeshi saqlanadi, login rate limit bilan umumiy); `POST /auth/login/2fa`. 10 ta bir martalik zaxira kod (bcrypt, `xxxx-xxxx`, chalg'ituvchi harflarsiz). Yoqish birinchi to'g'ri koddan keyin; o'chirish parol + kod talab qiladi; admin boshqa hisobning 2FA'sini o'chira oladi (sessiyalari tugaydi, audit). **"Administratorlar uchun majburiy"** (`panel_settings`): 2FA'siz admin faqat sozlash sahifasini ko'radi (`two_factor_required` 403); o'zida 2FA bo'lmagan admin talabni yoqa olmaydi (o'zini qulflamasin). QR server tomonida (`go-qrcode`). Zaxira nusxa kalitni ham olib yuradi, tiklashda 2FA kalitlari shu server kaliti bilan qayta shifrlanadi. UI: login'da kod bosqichi, Sozlamalar'da kartochka (QR, kalit, zaxira kodlar: yuklab olish), majburiy sozlash sahifasi, Panel foydalanuvchilari'da belgi, o'chirish va talab tugmasi. Sinov: 3 TOTP, 4 secret, 8 auth 2FA, API oqimi, 2 backup (boshqa server kaliti), 2 vitest, Playwright `20-two-factor` (4). Ogohlantirish kanallarining sirlari (Telegram token, webhook manzili, SMTP paroli) ham shifrlangan; eski ochiq qiymatlar ishga tushganda shifrlanadi, tiklashda boshqa server kalitidan qayta shifrlanadi (2 monitor, 1 backup testi)
6. [ ] **Xavfsizlik qarzlari**: sirlarni shifrlash (master kalit), TOTP 2FA (admin uchun majburiy qilish imkoni) + tiklash kodlari, sirni o'chirish imkoni, ogohlantirish hisoblagichlarini bazaga yozish, config tarixini siqish/tozalash.
7. [ ] **Git muallifi**, Dependabot PR'lari (yashil bo'lganlarini birlashtirish).

### P2 — Tushunarlik qatlami (UX)
1. **Xato kodlari tizimi**: backend `{code, message, hint}`, frontend lug'ati (uz/ru/en); barcha 4xx/5xx yo'llari qamrab olinadi. Playwright'da "xom xato matni ekranda ko'rinmasligi" tekshiruvi.
2. **O'zgartirishdan oldin ko'rish** hamma joyda bir xil komponent (diff + ta'sir + reload haqida) va **"Bekor qilish"** (tarixdan bir bosishda qaytarish).
3. **Dashboard**: yuqorida "Hammasi joyida / N ta e'tibor talab qiladi" (doctor + ogohlantirishlar + restart kerakmi + drift).
4. **Birinchi kirish ustasi** va bo'sh holatlar; atamalar izohi (ACL, delay pool va boshq.), misollar.
5. **Qidiruv** (Ctrl+K): sahifalar, foydalanuvchilar, domenlar, qoidalar bo'yicha.
6. **i18n** (uz/ru/en), **a11y** (axe E2E'da), mobil ko'rinish tekshiruvi. Qoidalarni sudrab tartiblash.

### P3 — Kuzatuv va kesh (Squid'ni "ko'rish")
- `cache.log` ko'rish (jonli, filtr: ERROR/WARNING), faol ulanishlar (`mgr:active_requests`, `client_list`) va ulanishni uzish
- `mgr:` hisobotlari: `storedir`, `mem`, `ipcache`, `fqdncache`, `counters`; kesh statistikasi
- Keshni tozalash (PURGE, alohida URL), `refresh_pattern` tahrirchisi (tartib bilan, tekshirgich bilan)
- Sinov: `phase9.py`

### P4 — Direktivalar sxemasi va qamrov (to'liq boshqarish kaliti)
- `squid.conf` **to'liq parser** (AST: direktiva, izoh, `include`, shartli bloklar), aylanib yozganda **bayt-baytiga** bir xil (round-trip testi haqiqiy 3000 qatorli config'da)
- Sxema (Squid hujjatidan): direktiva turi, qiymat formati, standart, qayta yuklash/restart talabi, xavf darajasi
- "Panel boshqaradi / boshqarmaydi / noma'lum" ko'rinishi va **qamrov ko'rsatkichi** (`squid.conf` ning X% i formalar bilan boshqariladi)
- Sxema asosidagi umumiy forma: yangi direktivani alohida sahifasiz qo'shish; xom editor oxirgi chora bo'lib qoladi
- Ustuvor ro'yxat: `tcp_outgoing_address`, ko'p `http_port`, `request/reply_header_access`, `deny_info`/`error_directory`, `logformat`/`access_log`, `cache_peer` to'liq, `external_acl_type`, `url_rewrite_program`

### P5 — Autentifikatsiya va yangi ACL turlari
- LDAP / Active Directory (`slapd` bilan sinov), Kerberos/negotiate (o'rganish + baholash), `external_acl_type`
- ACL: `maxconn`, `max_user_ip`, `mime_type` (`http_reply_access` bilan), `ssl::server_name`, `arp/eui`
- Foydalanuvchi guruhlarini kirish qoidalarida ishlatish
- Sinov: `phase10.py`

### P6 — HTTPS va shaffof proksi (eng xavfli, P1 dagi sirlar shifrlash/2FA'dan keyin)
- `ssl_bump`: CA yaratish, sertifikat tarqatish sahifasi, istisno ro'yxati (bank/tibbiyot), huquqiy ogohlantirish
- Shaffof proksi (iptables/nftables): **ko'rish rejimi → qo'llash → uzilib qolsa avtomatik qaytarish** (server tarmoqdan uzilib qolmasin)
- Sinov: haqiqiy Squid + `curl --proxy-cacert`, `phase11.py`

### P7 — Muhit kengayishi
- **CI matritsasi**: Debian / Ubuntu / Rocky konteynerlarida haqiqiy Squid bilan oracle va Playwright (P1.4 ning to'liq ko'rinishi)
- Docker (`SQUID_MANAGER=direct`, panel + Squid bir konteynerda), Squid o'rnatish ustasi
- Ko'p serverli boshqaruv (agent arxitekturasi): faqat P1–P4 barqaror bo'lgach

### P8 — Reliz sifati
- SemVer, `CHANGELOG.md`, versiya `/system/version` da; **yangilash testi** (eski bazadan yangisiga migratsiya, orqaga qaytish)
- `.deb` / `.rpm` paket, imzolangan binar, SBOM, `govulncheck`/`npm audit` majburiy
- Ishlash chegaralari: katta `access.log` (GB) bilan statistika tezligi, reload paytida uzilish, xotira/CPU byudjeti (CI'da regressiya tekshiruvi)
- Real serverda 1–2 hafta 5–10 foydalanuvchi bilan sinov (eski B bo'limi), Telegram/SMTP haqiqiy hisob bilan

## Tartib va bog'liqliklar
```
P0 → P1 ─┬→ P2 ──────────────┐
         ├→ P3 → P4 → P5 ────┼→ P8
         └→ (sirlar/2FA) → P6 ┤
                    P7 (CI matritsasi P1 bilan boshlanadi) ┘
```
P2 (UX) va P3/P4 (imkoniyat) parallel yuradi, lekin **har bir yangi sahifa P2 standartiga** (xato kodlari, ko'rish, bekor qilish) mos yoziladi, keyin qayta ishlanmasin.

## Qaror talab qiladigan narsalar (egasi)
1. A.1: `ReadWritePaths` kengaytirish (tavsiya) yoki kalitni olib tashlash
2. Panel kimlar uchun: faqat o'zingizga yoki boshqalarga topshirish? (ikkinchisida P7 va i18n oldinga chiqadi)
3. Sinov muhiti: VM yoki Docker (root kerak; hozir `sudo` parol so'raydi)
4. Squid versiyasi/distributivlar: qaysilarini rasman qo'llab-quvvatlaymiz (taklif: Debian 12/13, Ubuntu 22.04/24.04, Rocky 9)

## Xavflar
- Sinov muhiti yo'q (Go/Node/root): P0 hal bo'lmaguncha kod yozib ham tekshirib bo'lmaydi, shuning uchun birinchi
- P4 parser: round-trip bayt-baytiga bo'lmasa foydalanuvchi config'ini buzadi; shu sababli testlar avval yoziladi
- P6 iptables: noto'g'ri qoida serverni tarmoqdan uzadi; avtomatik qaytarishsiz chiqarilmaydi
