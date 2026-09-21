import { AlertTriangle, FileCode2, RefreshCw, Save } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Button } from "../components/ui/Button";
import { PageHeader } from "../components/ui/PageHeader";
import { Skeleton } from "../components/ui/Skeleton";
import { api } from "../lib/api";
import { useToast } from "../lib/toast";

export default function ConfigEditor() {
  const [content, setContent] = useState("");
  // The revision of the file the text was loaded from: sent back on save so a save based
  // on an outdated copy is refused instead of overwriting somebody else's change.
  const [revision, setRevision] = useState("");
  const [conflict, setConflict] = useState(false);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const toast = useToast();

  const load = useCallback(async () => {
    const res = await api.get<{ content: string; revision: string }>("/squid/config");
    setContent(res.data.content);
    setRevision(res.data.revision);
    setConflict(false);
  }, []);

  useEffect(() => {
    load()
      .catch((err) => toast.error(err.response?.data?.error ?? "Yuklab bo'lmadi"))
      .finally(() => setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function reloadFromServer() {
    try {
      await load();
      toast.success("Fayl serverdan qayta yuklandi");
    } catch (err: any) {
      toast.error(err.response?.data?.error ?? "Yuklab bo'lmadi");
    }
  }

  async function save() {
    setSaving(true);
    try {
      // The backend validates before writing, so a syntax error never reaches
      // squid.conf. Reconfigure then applies it and rolls back automatically
      // if squid can't run with it.
      const res = await api.put<{ revision: string }>("/squid/config", { content, revision });
      setRevision(res.data.revision);
      setConflict(false);
    } catch (err: any) {
      if (err.response?.status === 409) {
        // Keep the person's text: it is theirs, and they may want to copy it out.
        setConflict(true);
        toast.error("Fayl siz ochganingizdan keyin o'zgargan, saqlanmadi");
      } else {
        toast.error(err.response?.data?.error ?? "Saqlashda xatolik");
      }
      setSaving(false);
      return;
    }

    try {
      await api.post("/squid/reconfigure");
      toast.success("squid.conf saqlandi, tekshirildi va qo'llandi");
    } catch (err: any) {
      toast.error(err.response?.data?.error ?? "Saqlandi, lekin Squid qayta yuklanmadi");
      // squid could not run with it and the panel put the previous file back: show what is really there
      await load().catch(() => {});
    } finally {
      setSaving(false);
    }
  }

  return (
    <div>
      <PageHeader
        icon={<FileCode2 size={19} />}
        title="squid.conf"
        description="Xom konfiguratsiya fayli. Boshqa sahifalardagi (guruhlar, cheklovlar, bloklama) avtomatik bloklarni qo'lda o'zgartirmang."
      />

      {conflict && (
        <div className="mb-4 rounded-2xl border border-amber-500/25 bg-amber-500/[0.06] p-4" role="alert" data-testid="conflict-banner">
          <div className="flex items-start gap-3">
            <AlertTriangle size={19} className="mt-0.5 shrink-0 text-amber-400" />
            <div className="min-w-0 flex-1">
              <p className="text-sm font-semibold text-amber-100">Fayl siz ochganingizdan keyin o'zgargan</p>
              <p className="mt-1 text-sm leading-relaxed text-neutral-300">
                Boshqa administrator yoki dastur squid.conf'ni o'zgartirgan, shuning uchun sizning matningiz saqlanmadi va hech narsa
                ustiga yozilmadi. Yozganingizni nusxalab oling, keyin yangi faylni yuklab, o'zgarishingizni qayta kiriting.
              </p>
              <div className="mt-3">
                <Button variant="secondary" onClick={reloadFromServer} icon={<RefreshCw size={14} />}>
                  Yangisini yuklash (mening matnim o'chadi)
                </Button>
              </div>
            </div>
          </div>
        </div>
      )}

      {loading ? (
        <Skeleton className="h-[60vh] w-full" />
      ) : (
        <>
          <textarea
            value={content}
            onChange={(e) => setContent(e.target.value)}
            spellCheck={false}
            className="mono mb-4 h-[60vh] w-full rounded-xl border border-white/10 bg-black/30 p-4 font-mono text-[13px] leading-relaxed text-neutral-300 outline-none transition-colors focus:border-indigo-500/50 focus:ring-2 focus:ring-indigo-500/15"
          />

          <Button onClick={save} disabled={saving} icon={<Save size={15} />}>
            {saving ? "Tekshirilmoqda..." : "Saqlash va qo'llash"}
          </Button>
        </>
      )}
    </div>
  );
}
