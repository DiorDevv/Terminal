import { ShieldCheck } from "lucide-react";
import { useNavigate } from "react-router-dom";
import { TwoFactorCard } from "../components/TwoFactorCard";
import { useAuth } from "../lib/auth";

/** Shown to an administrator who must set up two-factor login first. */
export default function TwoFactorSetup() {
  const { refresh, logout } = useAuth();
  const navigate = useNavigate();
  return (
    <div className="flex min-h-screen items-center justify-center px-4 py-10">
      <div className="w-full max-w-lg rounded-2xl border border-white/[0.08] bg-[#0f1117]/80 p-7">
        <div className="mb-5 flex items-center gap-3">
          <ShieldCheck size={22} className="text-indigo-400" />
          <h1 className="text-lg font-semibold text-white">Ikki bosqichli kirishni yoqing</h1>
        </div>
        <p className="mb-5 text-sm text-neutral-400">
          Panelda administratorlar uchun ikki bosqichli kirish majburiy. Uni yoqmaguningizcha panelning boshqa sahifalari ochilmaydi.
        </p>
        <TwoFactorCard
          onEnabled={async () => {
            await refresh();
            navigate("/", { replace: true });
          }}
        />
        <button type="button" className="mt-6 text-xs text-neutral-500 hover:text-neutral-300" onClick={() => logout()}>
          Chiqish
        </button>
      </div>
    </div>
  );
}
