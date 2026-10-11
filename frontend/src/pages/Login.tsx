import { ShieldCheck } from "lucide-react";
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { Button } from "../components/ui/Button";
import { Input, Label } from "../components/ui/Input";
import { useAuth } from "../lib/auth";
import { secondStepError } from "../lib/twofactor";

export default function Login() {
  const { login, loginCode } = useAuth();
  const navigate = useNavigate();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  // Set when the password was right and a one-time code is asked for.
  const [challenge, setChallenge] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [note, setNote] = useState("");

  function go(user: { must_change_password: boolean; must_enroll_2fa: boolean }) {
    navigate(user.must_change_password ? "/change-password" : user.must_enroll_2fa ? "/two-factor" : "/", { replace: true });
  }

  async function handleCode(e: React.FormEvent) {
    e.preventDefault();
    if (!challenge) return;
    setError("");
    setLoading(true);
    try {
      const res = await loginCode(challenge, code);
      if (res.used_recovery_code) {
        // Shown on the next page would be lost; a short pause is enough to read it.
        setNote(`Zaxira kod ishlatildi. ${res.recovery_codes_left} ta qoldi: Sozlamalar sahifasida yangilarini oling.`);
        setTimeout(() => go(res.user), 2500);
        return;
      }
      go(res.user);
    } catch (err) {
      const r = (err as { response?: { status?: number; data?: { code?: string } } }).response;
      const { message, restart } = secondStepError(r?.data?.code, r?.status);
      setError(message);
      setCode("");
      if (restart) {
        setChallenge(null);
        setPassword("");
      }
    } finally {
      setLoading(false);
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      const out = await login(username, password);
      if (out.kind === "code") {
        setChallenge(out.challenge);
        return;
      }
      go(out.user);
    } catch (err) {
      const status = (err as { response?: { status?: number } }).response?.status;
      setError(
        status === 429
          ? "Juda ko'p urinish. Bir necha daqiqadan keyin qayta urinib ko'ring."
          : "Login yoki parol noto'g'ri",
      );
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center px-4">
      <div className="w-full max-w-sm">
        <div className="mb-8 flex flex-col items-center text-center">
          <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-gradient-to-br from-indigo-500 to-violet-600 shadow-[0_8px_24px_-6px_rgba(99,102,241,0.6)]">
            <ShieldCheck size={28} className="text-white" strokeWidth={2.25} />
          </div>
          <h1 className="text-lg font-semibold text-white">Squid Admin Panel</h1>
          <p className="mt-1 text-sm text-neutral-500">
            Davom etish uchun tizimga kiring
          </p>
        </div>

        {challenge ? (
          <form
            onSubmit={handleCode}
            className="rounded-2xl border border-white/[0.08] bg-[#0f1117]/80 p-7 backdrop-blur-sm shadow-[0_1px_0_0_rgba(255,255,255,0.04)_inset,0_20px_50px_-20px_rgba(0,0,0,0.8)]"
          >
            <p className="mb-4 text-sm text-neutral-400">Telefondagi ilova ko'rsatgan 6 xonali kodni kiriting. Telefon yo'q bo'lsa, zaxira kodlardan birini kiriting.</p>
            <Label>Kod</Label>
            <Input
              className="mb-5"
              inputMode="numeric"
              autoComplete="one-time-code"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              autoFocus
              data-testid="login-code"
            />
            {error && (
              <p className="mb-4 rounded-lg border border-red-500/20 bg-red-500/10 px-3 py-2 text-sm text-red-400">{error}</p>
            )}
            {note && <p className="mb-4 rounded-lg border border-amber-500/20 bg-amber-500/10 px-3 py-2 text-sm text-amber-200">{note}</p>}
            <Button type="submit" disabled={loading || !code.trim()} className="w-full justify-center">
              {loading ? "Tekshirilmoqda..." : "Kirish"}
            </Button>
            <button
              type="button"
              className="mt-3 w-full text-center text-xs text-neutral-500 hover:text-neutral-300"
              onClick={() => {
                setChallenge(null);
                setPassword("");
                setCode("");
                setError("");
              }}
            >
              Orqaga
            </button>
          </form>
        ) : (
        <form
            onSubmit={handleSubmit}
            className="rounded-2xl border border-white/[0.08] bg-[#0f1117]/80 p-7 backdrop-blur-sm shadow-[0_1px_0_0_rgba(255,255,255,0.04)_inset,0_20px_50px_-20px_rgba(0,0,0,0.8)]"
          >
            <Label>Foydalanuvchi nomi</Label>
            <Input
              className="mb-4"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="username"
              autoFocus
            />
  
            <Label>Parol</Label>
            <Input
              type="password"
              className="mb-5"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
            />
  
            {error && (
              <p className="mb-4 rounded-lg border border-red-500/20 bg-red-500/10 px-3 py-2 text-sm text-red-400">
                {error}
              </p>
            )}
  
            <Button type="submit" disabled={loading} className="w-full justify-center">
              {loading ? "Kirilmoqda..." : "Kirish"}
            </Button>
          </form>
        )}
      </div>
    </div>
  );
}
