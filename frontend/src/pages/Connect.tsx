import { AlertTriangle, Check, Copy, MonitorSmartphone, Save, ShieldAlert } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { PageHeader } from "../components/ui/PageHeader";
import { ListSkeleton } from "../components/ui/Skeleton";
import { api, errorMessage } from "../lib/api";
import { useAuth } from "../lib/auth";
import {
  type ClientConfig,
  type ClientsResponse,
  type Probe,
  decisionLabels,
  firstProxy,
  fromLines,
  internetExposure,
  toLines,
  usesIPAddress,
} from "../lib/clients";
import { useToast } from "../lib/toast";

const toneClass = {
  green: "bg-emerald-500/15 text-emerald-300",
  blue: "bg-sky-500/15 text-sky-300",
  gray: "bg-white/[0.08] text-neutral-300",
  red: "bg-red-500/15 text-red-300",
} as const;

function DecisionBadge({ p, danger = false }: { p: Probe; danger?: boolean }) {
  const d = decisionLabels[p.decision] ?? decisionLabels.unknown;
  const tone = danger && p.decision === "allow" ? "red" : d.tone;
  return <span className={`whitespace-nowrap rounded-full px-2 py-0.5 text-xs ${toneClass[tone]}`}>{d.label}</span>;
}

function CopyField({ value, testId }: { value: string; testId?: string }) {
  const [done, setDone] = useState(false);
  return (
    <div className="flex items-center gap-2 rounded-lg border border-white/10 bg-white/[0.03] px-3 py-2 font-mono text-sm text-neutral-200">
      <span className="min-w-0 flex-1 truncate" data-testid={testId}>
        {value}
      </span>
      <button
        type="button"
        aria-label="Nusxa olish"
        className="rounded p-1 text-neutral-400 hover:bg-white/[0.06] hover:text-neutral-100"
        onClick={() => {
          navigator.clipboard?.writeText(value).then(() => {
            setDone(true);
            setTimeout(() => setDone(false), 1500);
          });
        }}
      >
        {done ? <Check size={14} /> : <Copy size={14} />}
      </button>
    </div>
  );
}

export default function Connect() {
  const [data, setData] = useState<ClientsResponse | null>(null);
  const [form, setForm] = useState<{ proxies: string; bypass: string } & Omit<ClientConfig, "proxies" | "bypass_domains">>();
  const [saving, setSaving] = useState(false);
  const toast = useToast();
  const { can } = useAuth();
  const admin = can("admin");

  const apply = useCallback((d: ClientsResponse) => {
    setData(d);
    setForm({
      proxies: toLines(d.config.proxies),
      bypass: toLines(d.config.bypass_domains),
      bypass_private: d.config.bypass_private,
      direct_fallback: d.config.direct_fallback,
      pac_enabled: d.config.pac_enabled,
    });
  }, []);

  useEffect(() => {
    api
      .get<ClientsResponse>("/squid/clients")
      .then((res) => apply(res.data))
      .catch((err) => toast.error(errorMessage(err, "Ma'lumotni yuklab bo'lmadi")));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function save() {
    if (!form) return;
    setSaving(true);
    try {
      const res = await api.put<ClientsResponse>("/squid/clients", {
        proxies: fromLines(form.proxies),
        bypass_domains: fromLines(form.bypass),
        bypass_private: form.bypass_private,
        direct_fallback: form.direct_fallback,
        pac_enabled: form.pac_enabled,
      });
      apply(res.data);
      toast.success("Saqlandi. Qurilmalar yangi sozlamani 5 daqiqa ichida oladi");
    } catch (err) {
      toast.error(errorMessage(err, "Saqlab bo'lmadi"));
    } finally {
      setSaving(false);
    }
  }

  if (!data || !form) {
    return (
      <div>
        <PageHeader icon={<MonitorSmartphone size={19} />} title="Qurilmalarni ulash" />
        <ListSkeleton rows={4} />
      </div>
    );
  }

  const o = data.overview;
  const real = o.networks.filter((n) => !n.virtual);
  const virtual = o.networks.filter((n) => n.virtual);
  const { host, port } = firstProxy(data.config);

  return (
    <div>
      <PageHeader
        icon={<MonitorSmartphone size={19} />}
        title="Qurilmalarni ulash"
        description="Kompyuter va telefonlar proxy'ni qanday topadi va ulardan kim foydalana oladi. Kompaniyada eng qulay yo'l: proxy sozlash fayli (PAC) havolasini Group Policy bilan barcha kompyuterlarga tarqatish."
      />

      {internetExposure(o) === "login" && (
        <div className="mb-4 flex items-start gap-3 rounded-2xl border border-amber-500/25 bg-amber-500/[0.06] p-4 text-sm text-amber-100" role="status" data-testid="login-from-internet">
          <AlertTriangle size={18} className="mt-0.5 shrink-0 text-amber-400" />
          <p>
            Internetdan kelgan so'rovga Squid login so'raydi (<code className="font-mono">{o.internet.rule}</code>). Parolsiz kirib bo'lmaydi, lekin
            proxy porti ({o.ports.join(", ") || "3128"}) internetga ochiq bo'lsa, parollarni taxmin qilishga urinishadi. Portni kompaniya firewall'ida
            faqat ichki tarmoqqa oching.
          </p>
        </div>
      )}

      {internetExposure(o) === "open" && (
        <div className="mb-4 flex items-start gap-3 rounded-2xl border border-red-500/30 bg-red-500/[0.08] p-4 text-sm text-red-200" role="alert" data-testid="open-proxy">
          <ShieldAlert size={18} className="mt-0.5 shrink-0" />
          <p>
            <span className="font-semibold">Proxy internetdan kelgan so'rovlarni ham qabul qiladi.</span> Begona odamlar uni o'z trafigi uchun
            ishlatishi mumkin. Hal qiluvchi qoida: <code className="font-mono">{o.internet.rule || "oxirgi qoida"}</code>. Kirish qoidalarini toraytiring
            (masalan, <code className="font-mono">http_access allow all</code> o'rniga faqat ichki tarmoq).
          </p>
        </div>
      )}

      <Card className="mb-4 p-5">
        <h3 className="mb-1 font-semibold text-white">Kim proxy'dan foydalana oladi</h3>
        <p className="mb-4 text-sm text-neutral-400">
          Har bir tarmoqdan bitta qurilma oddiy saytni login'siz so'ragandek tekshirildi, Squid'ning hozirgi qoidalari bo'yicha ("Nega?" sinovchisi
          bilan bir xil).
        </p>
        <div className="overflow-x-auto">
          <table className="w-full text-sm" data-testid="access-table">
            <thead className="text-left text-xs text-neutral-500">
              <tr>
                <th className="py-1.5 pr-4 font-medium">Qayerdan</th>
                <th className="py-1.5 pr-4 font-medium">Tarmoq</th>
                <th className="py-1.5 pr-4 font-medium">Natija</th>
                <th className="py-1.5 font-medium">Hal qilgan qoida</th>
              </tr>
            </thead>
            <tbody className="text-neutral-300">
              {real.map((n) => (
                <tr key={n.label + n.network} className="border-t border-white/[0.05]">
                  <td className="py-2 pr-4">{n.label}</td>
                  <td className="py-2 pr-4 font-mono text-xs">{n.network}</td>
                  <td className="py-2 pr-4">
                    <DecisionBadge p={n} />
                  </td>
                  <td className="py-2 font-mono text-xs text-neutral-400">{n.rule}</td>
                </tr>
              ))}
              <tr className="border-t border-white/[0.05]">
                <td className="py-2 pr-4">Internet</td>
                <td className="py-2 pr-4 font-mono text-xs">tashqi manzil</td>
                <td className="py-2 pr-4">
                  <DecisionBadge p={o.internet} danger />
                </td>
                <td className="py-2 font-mono text-xs text-neutral-400">{o.internet.rule}</td>
              </tr>
              <tr className="border-t border-white/[0.05]">
                <td className="py-2 pr-4">Serverning o'zi</td>
                <td className="py-2 pr-4 font-mono text-xs">127.0.0.1</td>
                <td className="py-2 pr-4">
                  <DecisionBadge p={o.localhost} />
                </td>
                <td className="py-2 font-mono text-xs text-neutral-400">{o.localhost.rule}</td>
              </tr>
            </tbody>
          </table>
        </div>
        {virtual.length > 0 && (
          <p className="mt-3 text-xs text-neutral-500">
            Konteyner va virtual tarmoqlar ko'rsatilmadi: {virtual.map((v) => v.label).join(", ")}.
          </p>
        )}
        <p className="mt-3 text-xs text-neutral-500">
          Ichki tarmoq (<code className="font-mono">localnet</code>): {o.local_net.length ? o.local_net.join(", ") : "aniqlanmagan"}. Login'siz ruxsat:{" "}
          {o.lan_rule ? "yoqilgan" : "o'chirilgan"} (Dashboard'dan o'zgartiriladi). Proxy login: {o.login ? "sozlangan" : "yo'q"}. Proxy portlari:{" "}
          {o.ports.join(", ") || "yo'q"}.
        </p>
      </Card>

      <Card className="mb-4 p-5">
        <h3 className="mb-1 font-semibold text-white">Avtomatik sozlash fayli (PAC)</h3>
        <p className="mb-4 text-sm text-neutral-400">
          Qurilmaga proxy manzilini yozish o'rniga shu havola beriladi. Proxy'lar o'zgarsa, qurilmalarni qayta sozlash kerak bo'lmaydi.
        </p>
        <div className="mb-4 grid gap-3 md:grid-cols-2">
          <div>
            <div className="mb-1 text-xs text-neutral-500">PAC havolasi</div>
            <CopyField value={data.pac_url} testId="pac-url" />
          </div>
          <div>
            <div className="mb-1 text-xs text-neutral-500">Qo'lda kiritish uchun</div>
            <CopyField value={`${host}:${port}`} />
          </div>
        </div>
        {!data.config.pac_enabled && (
          <p className="mb-4 text-sm text-amber-300">PAC fayli o'chirilgan: havola hozir ishlamaydi.</p>
        )}

        <fieldset disabled={!admin} className="min-w-0 space-y-4 border-0 p-0">
          <div className="grid gap-4 md:grid-cols-2">
            <label className="block text-sm">
              <span className="mb-1 block text-neutral-300">Proxy serverlar (har qatorga bittasi, tartib bo'yicha)</span>
              <textarea
                className="h-24 w-full rounded-lg border border-white/10 bg-white/[0.03] p-2 font-mono text-sm text-neutral-100"
                value={form.proxies}
                onChange={(e) => setForm({ ...form, proxies: e.target.value })}
                data-testid="pac-proxies"
              />
              <span className="mt-1 block text-xs text-neutral-500">Birinchisi javob bermasa, qurilma ikkinchisiga o'tadi.</span>
            </label>
            <label className="block text-sm">
              <span className="mb-1 block text-neutral-300">Proxy'siz ochiladigan domenlar</span>
              <textarea
                className="h-24 w-full rounded-lg border border-white/10 bg-white/[0.03] p-2 font-mono text-sm text-neutral-100"
                placeholder={"corp.local\nintranet.example.uz"}
                value={form.bypass}
                onChange={(e) => setForm({ ...form, bypass: e.target.value })}
              />
              <span className="mt-1 block text-xs text-neutral-500">Ichki saytlar (subdomenlari bilan).</span>
            </label>
          </div>
          <div className="space-y-2 text-sm text-neutral-300">
            <label className="flex items-start gap-2">
              <input type="checkbox" className="mt-1 accent-indigo-500" checked={form.bypass_private} onChange={(e) => setForm({ ...form, bypass_private: e.target.checked })} />
              <span>Ichki manzillar (10.x, 172.16–31.x, 192.168.x) va qisqa nomlar proxy'siz ochilsin</span>
            </label>
            <label className="flex items-start gap-2">
              <input type="checkbox" className="mt-1 accent-indigo-500" checked={form.direct_fallback} onChange={(e) => setForm({ ...form, direct_fallback: e.target.checked })} />
              <span>
                Proxy ishlamasa, to'g'ridan-to'g'ri internetga chiqilsin.{" "}
                <span className="text-amber-300">Proxy to'xtaganda barcha qoidalar va bloklar ham chetlab o'tiladi.</span>
              </span>
            </label>
            <label className="flex items-start gap-2">
              <input type="checkbox" className="mt-1 accent-indigo-500" checked={form.pac_enabled} onChange={(e) => setForm({ ...form, pac_enabled: e.target.checked })} />
              <span>PAC fayli berilsin (/proxy.pac va /wpad.dat)</span>
            </label>
          </div>
          {admin && (
            <Button icon={<Save size={15} />} onClick={save} disabled={saving} data-testid="pac-save">
              {saving ? "Saqlanmoqda..." : "Saqlash"}
            </Button>
          )}
        </fieldset>
        {!admin && <p className="mt-3 text-xs text-neutral-500">Faqat administrator o'zgartira oladi.</p>}

        {usesIPAddress(data.config) && (
          <div className="mt-4 flex items-start gap-2 rounded-lg bg-white/[0.03] p-3 text-xs text-neutral-400">
            <AlertTriangle size={14} className="mt-0.5 shrink-0 text-amber-400" />
            <span>
              Proxy IP manzil bilan yozilgan. Keyinchalik AD (Kerberos) orqali avtomatik login ishlashi uchun proxy DNS nomi bilan yozilishi kerak
              (masalan, <code className="font-mono">proxy.corp.local:3128</code>).
            </span>
          </div>
        )}

        <details className="mt-4">
          <summary className="cursor-pointer text-sm text-neutral-400 hover:text-neutral-200">PAC faylining matni</summary>
          <pre className="mt-2 overflow-x-auto rounded-lg bg-black/30 p-3 text-xs text-neutral-300" data-testid="pac-text">
            {data.pac}
          </pre>
        </details>
      </Card>

      <Card className="p-5">
        <h3 className="mb-3 font-semibold text-white">Qurilmani ulash</h3>
        <div className="space-y-4 text-sm text-neutral-300">
          <Guide title="Barcha domen kompyuterlari (Group Policy, tavsiya etiladi)">
            Group Policy Management → yangi GPO → <i>User Configuration → Preferences → Control Panel Settings → Internet Settings</i> → New →
            Internet Explorer 10 → Connections → LAN settings → <b>Use automatic configuration script</b>: <code className="font-mono">{data.pac_url}</code>.
            GPO'ni avval sinov guruhi (OU) ga bog'lang. Edge va Chrome Windows sozlamasini ishlatadi. Firefox uchun: Settings → Network Settings →
            "Use system proxy settings".
          </Guide>
          <Guide title="Windows 10/11 (bitta kompyuter)">
            Sozlamalar → Tarmoq va Internet → Proksi → "Sozlash skriptidan foydalanish" → manzil: <code className="font-mono">{data.pac_url}</code> → Saqlash.
          </Guide>
          <Guide title="macOS">
            System Settings → Network → (Wi-Fi yoki Ethernet) → Details → Proxies → "Automatic proxy configuration" → URL:{" "}
            <code className="font-mono">{data.pac_url}</code>.
          </Guide>
          <Guide title="iPhone / iPad">
            Sozlamalar → Wi-Fi → tarmoq yonidagi (i) → Proksi sozlash → <b>Avtomatik</b> → URL: <code className="font-mono">{data.pac_url}</code>.
          </Guide>
          <Guide title="Android">
            Wi-Fi → tarmoqni bosib turing → Tarmoqni o'zgartirish → Qo'shimcha → Proksi: <b>Proksi avto-sozlash</b> → PAC URL:{" "}
            <code className="font-mono">{data.pac_url}</code>. Ba'zi telefonlarda faqat "Qo'lda": host <code className="font-mono">{host}</code>, port{" "}
            <code className="font-mono">{port}</code>.
          </Guide>
          <Guide title="Butun tarmoq uchun (WPAD, DHCP)">
            DHCP serverida 252-opsiya (WPAD) qiymati: <code className="font-mono">{data.wpad_url}</code>. Windows'da "Automatically detect settings" yoqilgan
            bo'lsa, kompyuter proxy'ni o'zi topadi. Group Policy mavjud bo'lsa, u ishonchliroq.
          </Guide>
          <p className="text-xs text-neutral-500">
            Proxy'ni chetlab o'tishning oldini olish: kompaniya firewall'ida internetga (80/443 portlar) faqat proxy serverlarning chiqishiga ruxsat bering.
          </p>
        </div>
      </Card>
    </div>
  );
}

function Guide({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="rounded-lg border border-white/[0.06] bg-white/[0.02] p-3">
      <div className="mb-1 font-medium text-white">{title}</div>
      <div className="leading-relaxed text-neutral-400">{children}</div>
    </div>
  );
}
