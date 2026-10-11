# Ishlab turgan Squid serveriga o'rnatish (production)

Bu yo'riqnoma kompaniyada **allaqachon ishlab turgan** Squid proxyga panelni qo'shish uchun.
Asosiy tamoyil: odamlar ishlab turgan proxyga hech narsa tekshirilmasdan qo'yilmaydi, har
qadamda orqaga qaytish yo'li tayyor bo'ladi.

Panel Squid bilan **bitta serverda** turadi: u `squid.conf`ni yozadi, `systemctl reload squid`
qiladi va `access.log`ni o'qiydi. Panel trafik yo'lida turmaydi: panel to'xtasa ham proxy ishlayveradi.

## 0. Kelishuv (o'rnatishdan oldin)

- Kompaniya IT rahbari bilan sana va vaqt: ish vaqtidan tashqari (kechqurun yoki dam olish kuni).
- Serverga SSH va `sudo` huquqi.
- Panelning 8080 porti kimga ochiq bo'lishi (faqat IT xodimlari tarmog'i).
- Kim nimani tasdiqlaydi: monitoring siyosati (HR, yurist), loglar qancha saqlanadi.

## 1. Nusxada tekshirish (serverda hech narsa o'zgarmaydi)

O'z kompyuteringizda, serverdan faqat **o'qib**, sozlamalar nusxasini oling. Parollar,
kalitlar va sertifikatlar olinmaydi. Nusxani loyiha papkasiga qo'ymang (loyiha GitHub'da).

```bash
mkdir -p ~/company-squid/etc && cd ~/company-squid
ssh user@server 'squid -v | head -2; head -3 /etc/os-release; systemctl is-active squid' | tee info.txt
ssh user@server 'tar czf - -C /etc squid --exclude=squid/passwd --exclude="*.key" --exclude="*.pem" --exclude="*.keytab"' > squid-etc.tgz
tar xzf squid-etc.tgz -C etc
```

Keyin shu nusxani panel bilan tekshiring:

```bash
cd /home/dior/Project/Terminal
./bin/squidadmin-backend preflight --root ~/company-squid
```

Hisobot nimani ko'rsatadi:

| Belgi | Ma'nosi |
|---|---|
| `[ OK ]` | mos keladi |
| `[ .. ]` | ma'lumot uchun |
| `[ !! ]` | o'rnatish mumkin, lekin o'qib chiqing: ko'pincha "paneldagi falon sahifadan foydalanmang" yoki "env faylida falon yo'lni qo'ying" |
| `[XXXX]` | to'siq: tuzatilmaguncha o'rnatmang |

Oxirida panel **birinchi ishga tushishda squid.conf'ga qo'shadigan qatorlar** aniq ko'rsatiladi
(odatda ikki qator: bo'sh bloklash ro'yxati va uning `deny` qoidasi).

Muhim ogohlantirishlar va nima qilish kerak:

- **AD/Kerberos yoki NTLM login bor** → paneldagi "Proxy foydalanuvchilari" sahifasidan foydalanmang.
  Panel u yerda hisob qo'shishni o'zi rad etadi, chunki qo'shimcha basic login hammaga parol oynasini chiqarardi.
  Qoidalar, bloklash, statistika ishlayveradi.
- **Log formati boshqacha** → statistika ishlamaydi; standart formatdagi ikkinchi `access_log`
  qatorini qo'shishni IT bilan kelishing.
- **`delay_pools` allaqachon bor** → paneldagi "Cheklovlar" sahifasidan foydalanmang yoki mavjud
  cheklovlarni panelga ko'chiring.
- **Boshqa `passwd` fayli yoki log yo'li** → hisobotda yozilgan `SQUID_PASSWD_PATH` / `SQUID_ACCESS_LOG`
  qiymatini o'rnatishdan keyin `/etc/squidadmin/env` ga qo'shing.

## 2. O'rnatish (kelishilgan vaqtda)

Serverda Go va Node kerak emas: tayyor binarni olib boring.

```bash
cd /home/dior/Project/Terminal
./scripts/build.sh
scp bin/squidadmin-backend deploy/install.sh deploy/rollback.sh user@server:/tmp/
ssh -t user@server 'cd /tmp && sudo ./install.sh --bin /tmp/squidadmin-backend'
```

O'rnatuvchi tartib bilan:

1. Squid config'ini yana bir bor tekshiradi (1-qadamdagi `preflight`, endi serverning o'zida, `squid -k parse` bilan).
   To'siq bo'lsa, **hech narsa o'zgartirmasdan** to'xtaydi.
2. `/etc/squid` ning to'liq zaxirasini oladi: `/var/backups/squidadmin/squid-etc-SANA.tgz`
   (egalari va ruxsatlari bilan).
3. Panel foydalanuvchisini yaratadi, unga Squid fayllariga kerakli huquqlarni beradi.
4. Panelni HTTPS bilan ishga tushiradi (o'z sertifikati) va manzil, sertifikat barmoq izi
   hamda birinchi admin parolini chiqaradi.

Panel ishga tushganda Squid **qayta yuklanmaydi**: proxyning ishlashi o'zgarmaydi.

## 3. O'rnatishdan keyin tekshirish (10 daqiqa)

- [ ] Brauzerda `https://SERVER:8080`: sertifikat barmoq izi o'rnatuvchi chiqargan bilan bir xil.
      Admin bilan kiring va parolni almashtiring.
- [ ] **Sozlamalar → Ikki bosqichli kirish**: o'zingiz uchun yoqing, zaxira kodlarni xavfsiz joyda saqlang. Keyin
      **Panel foydalanuvchilari** sahifasida "Administratorlar uchun ikki bosqichli kirish majburiy" ni yoqing.
- [ ] **Tizim tekshiruvi**: hammasi yashil (yoki ogohlantirishlar tushunarli).
- [ ] Bir nechta xodim kompyuterida internet odatdagidek ishlaydi.
- [ ] **Statistika** sahifasida so'rovlar paydo bo'lyapti (5–10 soniyada).
- [ ] **Zaxira nusxalar** → "Hozir zaxira olish" → faylni yuklab olib, serverdan tashqarida saqlang.
- [ ] 8080 portni faqat IT tarmog'iga oching (kompaniya firewall'ida yoki `BIND_ADDR`).
- [ ] Ogohlantirishlar (Telegram yoki e-pochta) sozlangan va "Sinov xabari" yetib keladi.
- [ ] **Qurilmalarni ulash** sahifasi: "Internet" qatori "Ruxsat yo'q" bo'lishi kerak; proxy'lar DNS nomi bilan
      (masalan `proxy.corp.local:3128`), PAC havolasini Group Policy bilan avval sinov guruhiga (OU) tarqating.

## 4. Orqaga qaytarish

Qachon qaytariladi: xodimlarda internet ishlamay qolsa, Squid ishga tushmasa, yoki tekshiruvda
tushunarsiz xato chiqsa. Qaror kutmang, avval qaytaring, keyin sababini qidiring.

```bash
ssh -t user@server 'sudo /tmp/rollback.sh'
```

Skript:
- panelni to'xtatadi va o'chiradi (endi u `squid.conf`ga tegmaydi);
- hozirgi holatni ham zaxiraga oladi (qaytarishni ham qaytarish mumkin);
- `/etc/squid`ni o'rnatishdan oldingi holatiga to'liq qaytaradi va Squid'ni qayta yuklaydi.

Boshqa zaxiradan qaytarish: `sudo /tmp/rollback.sh --list`, keyin `--backup FAYL`.
Panelni butunlay olib tashlash: `sudo /tmp/install.sh --uninstall`.

## 5. Ishlatish qoidalari

- Katta o'zgarishlardan (qoidalar, sozlamalar) oldin **Zaxira nusxalar** sahifasida zaxira oling.
- Panel har o'zgarishni avval Squid'ga tekshirtiradi; Squid qayta yuklangach o'lib qolsa, eski config
  avtomatik qaytariladi. Baribir katta o'zgarishlarni ish vaqtidan tashqarida qiling.
- `apt upgrade` paytida `squid.conf` haqida so'ralsa, **o'zingizdagi versiyani qoldiring** (`N`).
  Paket versiyasi o'rnatilsa ham, panel o'z sozlamalarini 15 soniyada qayta qo'llaydi va xabar beradi.
- `squid.conf`ni qo'lda tahrirlasangiz, panel buni ko'radi (Config tarixi sahifasidagi xabar) va
  tahriringizni saqlab qoladi.
