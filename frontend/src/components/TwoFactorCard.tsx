import { Download, ShieldCheck, ShieldOff } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { api, errorMessage } from "../lib/api";
import { downloadText, formatRecoveryCodes } from "../lib/twofactor";
import { useToast } from "../lib/toast";
import { Button } from "./ui/Button";
import { Input, Label } from "./ui/Input";
import { ListSkeleton } from "./ui/Skeleton";

interface Status {
  enabled: boolean;
  recovery_codes_left: number;
  required: boolean;
}

interface Setup {
  secret: string;
  qr: string;
}

/**
 * Two-factor login for the signed-in user: set up (QR code, first code,
 * recovery codes), new recovery codes, switch off. onEnabled runs once it is on.
 */
export function TwoFactorCard({ onEnabled }: { onEnabled?: () => void }) {
  const [status, setStatus] = useState<Status | null>(null);
  const [setup, setSetup] = useState<Setup | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [mode, setMode] = useState<"idle" | "disable" | "regenerate">("idle");
  const [busy, setBusy] = useState(false);
  const toast = useToast();

  const load = useCallback(async () => {
    const res = await api.get<Status>("/auth/2fa");
    setStatus(res.data);
  }, []);

  useEffect(() => {
    load().catch((err) => toast.error(errorMessage(err, "Holatni yuklab bo'lmadi")));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function step(fn: () => Promise<void>, fail: string) {
    setBusy(true);
    try {
      await fn();
    } catch (err) {
      toast.error(errorMessage(err, fail));
    } finally {
      setBusy(false);
    }
  }

  const begin = () =>
    step(async () => {
      const res = await api.post<Setup>("/auth/2fa/setup");
      setSetup(res.data);
      setCode("");
    }, "Boshlab bo'lmadi");

  const enable = () =>
    step(async () => {
      const res = await api.post<{ recovery_codes: string[] }>("/auth/2fa/enable", { code });
      setCodes(res.data.recovery_codes);
      setSetup(null);
      setCode("");
      await load();
    }, "Kod noto'g'ri");

  const regenerate = () =>
    step(async () => {
      const res = await api.post<{ recovery_codes: string[] }>("/auth/2fa/recovery-codes", { code });
      setCodes(res.data.recovery_codes);
      setMode("idle");
      setCode("");
      await load();
    }, "Kod noto'g'ri");

  const disable = () =>
    step(async () => {
      await api.post("/auth/2fa/disable", { password, code });
      toast.success("Ikki bosqichli kirish o'chirildi");
      setMode("idle");
      setCode("");
      setPassword("");
      await load();
    }, "O'chirib bo'lmadi");

  if (!status) return <ListSkeleton rows={2} />;

  // Freshly made recovery codes: shown once, until the user confirms.
  if (codes) {
    return (
      <div data-testid="recovery-codes">
        <p className="mb-3 text-sm text-neutral-300">
          <span className="font-medium text-white">Zaxira kodlar.</span> Telefon yo'qolsa, ularning har biri bilan bir marta kirish mumkin. Ular{" "}
          <span className="text-amber-300">faqat hozir</span> ko'rsatiladi: yuklab oling yoki chop etib, xavfsiz joyda saqlang.
        </p>
        <div className="mb-4 grid grid-cols-2 gap-2 rounded-lg border border-white/10 bg-black/30 p-3 font-mono text-sm text-neutral-100">
          {codes.map((c) => (
            <span key={c}>{c}</span>
          ))}
        </div>
        <div className="flex flex-wrap gap-2">
          <Button variant="secondary" icon={<Download size={14} />} onClick={() => downloadText("squidadmin-recovery-codes.txt", formatRecoveryCodes(codes))}>
            Yuklab olish
          </Button>
          <Button
            onClick={() => {
              setCodes(null);
              onEnabled?.();
            }}
            data-testid="codes-saved"
          >
            Saqladim
          </Button>
        </div>
      </div>
    );
  }

  if (!status.enabled) {
    if (!setup) {
      return (
        <div>
          <p className="mb-4 text-sm text-neutral-400">
            Parol bilan birga telefondagi ilova (Google Authenticator, Microsoft Authenticator, FreeOTP) beradigan 6 xonali kod so'raladi. Parol
            oshkor bo'lsa ham, telefonsiz kirib bo'lmaydi.
          </p>
          <Button icon={<ShieldCheck size={15} />} onClick={begin} disabled={busy} data-testid="2fa-begin">
            Yoqish
          </Button>
        </div>
      );
    }
    return (
      <div>
        <ol className="mb-4 list-decimal space-y-1 pl-5 text-sm text-neutral-400">
          <li>Telefondagi ilovada "+" bosib, QR kodni skanerlang.</li>
          <li>Ilova ko'rsatgan 6 xonali kodni yozing.</li>
        </ol>
        <div className="mb-4 flex flex-wrap items-start gap-4">
          <img src={setup.qr} alt="QR kod" width={168} height={168} className="rounded-lg bg-white p-1.5" data-testid="2fa-qr" />
          <div className="min-w-0 flex-1 text-xs text-neutral-500">
            QR o'qilmasa, kalitni qo'lda kiriting:
            <code className="mt-1 block break-all rounded bg-white/[0.04] px-2 py-1 font-mono text-sm text-neutral-200" data-testid="2fa-secret">
              {setup.secret}
            </code>
          </div>
        </div>
        <Label>Ilovadagi kod</Label>
        <div className="flex gap-2">
          <Input
            inputMode="numeric"
            autoComplete="one-time-code"
            placeholder="123456"
            value={code}
            onChange={(e) => setCode(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && code.trim() && enable()}
            data-testid="2fa-code"
          />
          <Button onClick={enable} disabled={busy || !code.trim()} data-testid="2fa-enable">
            Tasdiqlash
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div>
      <p className="mb-1 flex items-center gap-2 text-sm text-emerald-300">
        <ShieldCheck size={15} /> Yoqilgan
      </p>
      <p className="mb-4 text-xs text-neutral-500">
        Zaxira kodlar qoldi: {status.recovery_codes_left} / 10.
        {status.recovery_codes_left <= 3 && <span className="text-amber-300"> Yangilarini oling.</span>}
      </p>

      {mode === "idle" && (
        <div className="flex flex-wrap gap-2">
          <Button variant="secondary" onClick={() => setMode("regenerate")}>
            Yangi zaxira kodlar
          </Button>
          {!status.required && (
            <Button variant="ghost" icon={<ShieldOff size={14} />} onClick={() => setMode("disable")}>
              O'chirish
            </Button>
          )}
        </div>
      )}
      {status.required && mode === "idle" && (
        <p className="mt-3 text-xs text-neutral-500">Administratorlar uchun majburiy: o'chirib bo'lmaydi.</p>
      )}

      {mode !== "idle" && (
        <div className="space-y-3">
          {mode === "disable" && (
            <div>
              <Label>Parol</Label>
              <Input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
            </div>
          )}
          <div>
            <Label>Ilovadagi kod (yoki zaxira kod)</Label>
            <Input inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} />
          </div>
          <div className="flex gap-2">
            <Button
              variant={mode === "disable" ? "danger" : "primary"}
              onClick={mode === "disable" ? disable : regenerate}
              disabled={busy || !code.trim() || (mode === "disable" && !password)}
            >
              {mode === "disable" ? "O'chirish" : "Yangilarini olish"}
            </Button>
            <Button variant="secondary" onClick={() => setMode("idle")}>
              Bekor qilish
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
