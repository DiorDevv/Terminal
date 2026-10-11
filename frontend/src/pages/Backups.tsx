import { AlertTriangle, ArchiveRestore, Download, HardDriveDownload, Plus, ShieldAlert, Trash2, Upload } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { useConfirm } from "../components/ConfirmDialog";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { EmptyState } from "../components/ui/EmptyState";
import { Modal } from "../components/ui/Modal";
import { PageHeader } from "../components/ui/PageHeader";
import { ListSkeleton } from "../components/ui/Skeleton";
import { api, errorMessage } from "../lib/api";
import {
  type BackupPreview,
  type RestoreOptions,
  type RestoreResult,
  type StoredBackup,
  changedRows,
  confDelta,
  countRows,
  kindLabels,
  unixToISO,
} from "../lib/backup";
import { formatBytes, formatDateTime, timeAgo } from "../lib/format";
import { useToast } from "../lib/toast";

const kindStyle: Record<StoredBackup["kind"], string> = {
  manual: "bg-indigo-500/15 text-indigo-300",
  auto: "bg-white/[0.08] text-neutral-300",
  "pre-restore": "bg-amber-500/15 text-amber-300",
};

/** Where a restore comes from: a backup kept on the server, or a file. */
type Source = { kind: "stored"; name: string } | { kind: "file"; file: File };

export default function Backups() {
  const [backups, setBackups] = useState<StoredBackup[]>([]);
  const [autoHours, setAutoHours] = useState(0);
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [source, setSource] = useState<Source | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const toast = useToast();
  const confirm = useConfirm();

  const load = useCallback(async () => {
    const res = await api.get<{ backups: StoredBackup[]; auto_hours: number }>("/system/backups");
    setBackups(res.data.backups);
    setAutoHours(res.data.auto_hours);
  }, []);

  useEffect(() => {
    load()
      .catch((err) => toast.error(errorMessage(err, "Ro'yxatni yuklab bo'lmadi")))
      .finally(() => setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function create() {
    setCreating(true);
    try {
      const res = await api.post<{ backup: StoredBackup }>("/system/backups");
      toast.success(`Zaxira olindi (${formatBytes(res.data.backup.size)})`);
      await load();
    } catch (err) {
      toast.error(errorMessage(err, "Zaxira olib bo'lmadi"));
    } finally {
      setCreating(false);
    }
  }

  async function download(b: StoredBackup) {
    try {
      const res = await api.post(`/system/backups/${encodeURIComponent(b.name)}/download`, null, { responseType: "blob" });
      const url = URL.createObjectURL(res.data as Blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = b.name;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch {
      toast.error("Yuklab olib bo'lmadi");
    }
  }

  async function remove(b: StoredBackup) {
    const ok = await confirm({
      title: "Zaxirani o'chirish",
      description: `${b.name} serverdan butunlay o'chiriladi.`,
      confirmLabel: "O'chirish",
    });
    if (!ok) return;
    try {
      await api.delete(`/system/backups/${encodeURIComponent(b.name)}`);
      await load();
    } catch (err) {
      toast.error(errorMessage(err, "O'chirib bo'lmadi"));
    }
  }

  return (
    <div>
      <PageHeader
        icon={<HardDriveDownload size={19} />}
        title="Zaxira nusxalar"
        description="Panel boshqaradigan hamma narsa bitta faylda: qoidalar, proxy foydalanuvchilari va parollari, cheklovlar, ogohlantirish sozlamalari, squid.conf va blocklist'lar. Tiklashdan oldin joriy holat ham avtomatik saqlanadi, shuning uchun tiklashni ham orqaga qaytarish mumkin."
        action={
          <div className="flex gap-2">
            <Button variant="secondary" icon={<Upload size={15} />} onClick={() => fileInput.current?.click()}>
              Fayldan tiklash
            </Button>
            <Button icon={<Plus size={15} />} onClick={create} disabled={creating} data-testid="backup-create">
              {creating ? "Olinmoqda..." : "Hozir zaxira olish"}
            </Button>
          </div>
        }
      />
      <input
        ref={fileInput}
        type="file"
        accept=".tar.gz,.tgz,application/gzip"
        className="hidden"
        data-testid="backup-file"
        onChange={(e) => {
          const f = e.target.files?.[0];
          e.target.value = "";
          if (f) setSource({ kind: "file", file: f });
        }}
      />

      <div className="mb-4 flex items-start gap-3 rounded-2xl border border-white/[0.08] bg-white/[0.02] p-4 text-sm text-neutral-400">
        <ShieldAlert size={18} className="mt-0.5 shrink-0 text-amber-400" />
        <p>
          Zaxira faylida parol xeshlari va ogohlantirish kanallarining maxfiy kalitlari (Telegram token, SMTP paroli) bor.
          Uni faqat ishonchli joyda saqlang.{" "}
          {autoHours > 0
            ? `Avtomatik zaxira har ${autoHours} soatda olinadi; oxirgi bir nechtasi saqlanadi. Serverning o'zi ishdan chiqsa ham tiklay olish uchun vaqti-vaqti bilan yuklab olib, boshqa joyda saqlang.`
            : "Avtomatik zaxira o'chirilgan (AUTO_BACKUP_HOURS=0)."}
        </p>
      </div>

      <Card className="overflow-hidden">
        {loading ? (
          <div className="p-5">
            <ListSkeleton rows={3} />
          </div>
        ) : backups.length === 0 ? (
          <EmptyState
            icon={<HardDriveDownload size={20} />}
            title="Hali zaxira yo'q"
            description="Birinchisini hozir oling: yangilash yoki katta o'zgarishdan oldin ayniqsa foydali."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm" data-testid="backup-list">
              <thead className="text-left text-xs text-neutral-500">
                <tr>
                  <th className="px-5 py-3 font-medium">Sana</th>
                  <th className="px-5 py-3 font-medium">Turi</th>
                  <th className="px-5 py-3 font-medium">Hajmi</th>
                  <th className="px-5 py-3" />
                </tr>
              </thead>
              <tbody>
                {backups.map((b) => (
                  <tr key={b.name} className="border-t border-white/[0.05]" data-testid="backup-row">
                    <td className="px-5 py-3">
                      <div className="text-neutral-200">{formatDateTime(unixToISO(b.created_at))}</div>
                      <div className="text-xs text-neutral-500">{timeAgo(unixToISO(b.created_at))}</div>
                    </td>
                    <td className="px-5 py-3">
                      <span className={`rounded-full px-2 py-0.5 text-xs ${kindStyle[b.kind]}`}>{kindLabels[b.kind]}</span>
                    </td>
                    <td className="px-5 py-3 text-neutral-400">{formatBytes(b.size)}</td>
                    <td className="px-5 py-3">
                      <div className="flex justify-end gap-1">
                        <Button variant="ghost" icon={<Download size={14} />} onClick={() => download(b)}>
                          Yuklab olish
                        </Button>
                        <Button variant="ghost" icon={<ArchiveRestore size={14} />} onClick={() => setSource({ kind: "stored", name: b.name })}>
                          Tiklash
                        </Button>
                        <Button variant="ghost" aria-label="O'chirish" onClick={() => remove(b)}>
                          <Trash2 size={14} />
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {source && (
        <RestoreDialog
          source={source}
          onClose={() => setSource(null)}
          onDone={async (res) => {
            setSource(null);
            if (res.signed_out) {
              // The panel accounts were replaced: this session is gone.
              window.location.assign("/login");
              return;
            }
            if (res.reload_error) {
              toast.error(`Tiklandi, lekin Squid qayta yuklanmadi: ${res.reload_error}`);
            } else {
              toast.success("Tiklandi va Squid qayta yuklandi. Oldingi holat \"Tiklashdan oldin\" zaxirasida saqlandi.");
            }
            await load().catch(() => undefined);
          }}
        />
      )}
    </div>
  );
}

function RestoreDialog({
  source,
  onClose,
  onDone,
}: {
  source: Source;
  onClose: () => void;
  onDone: (r: RestoreResult) => void;
}) {
  const [preview, setPreview] = useState<BackupPreview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [opts, setOpts] = useState<RestoreOptions>({ panel_accounts: false, stats: false });
  const [busy, setBusy] = useState(false);
  const toast = useToast();

  const send = useCallback(
    (what: "preview" | "restore", options?: RestoreOptions) => {
      if (source.kind === "stored") {
        const base = `/system/backups/${encodeURIComponent(source.name)}`;
        return what === "preview" ? api.post(`${base}/preview`) : api.post(`${base}/restore`, options);
      }
      const form = new FormData();
      form.append("file", source.file);
      if (options) form.append("options", JSON.stringify(options));
      return api.post(what === "preview" ? "/system/restore/preview" : "/system/restore", form);
    },
    [source],
  );

  useEffect(() => {
    send("preview")
      .then((res) => setPreview(res.data as BackupPreview))
      .catch((err) => setError(errorMessage(err, "Faylni o'qib bo'lmadi")));
  }, [send]);

  async function restore() {
    setBusy(true);
    try {
      const res = await send("restore", opts);
      onDone(res.data as RestoreResult);
    } catch (err) {
      toast.error(errorMessage(err, "Tiklab bo'lmadi"));
      setBusy(false);
    }
  }

  const title = source.kind === "stored" ? "Zaxiradan tiklash" : `Fayldan tiklash: ${source.file.name}`;
  const blocked = (preview?.problems.length ?? 0) > 0;
  const changes = preview ? changedRows(preview, opts) : [];

  return (
    <Modal title={title} onClose={busy ? () => undefined : onClose} wide>
      {error ? (
        <div className="rounded-lg border border-red-500/25 bg-red-500/[0.06] p-3 text-sm text-red-200" role="alert">
          {error}
        </div>
      ) : !preview ? (
        <ListSkeleton rows={4} />
      ) : (
        <div className="space-y-4 text-sm" data-testid="restore-preview">
          <p className="text-neutral-400">
            {formatDateTime(unixToISO(preview.manifest.created_at))} da <span className="text-neutral-200">{preview.manifest.hostname}</span>{" "}
            serverida olingan ({kindLabels[preview.manifest.kind] ?? preview.manifest.kind}, panel {preview.manifest.panel_version}).
          </p>

          {blocked && (
            <div className="space-y-1 rounded-lg border border-red-500/25 bg-red-500/[0.06] p-3 text-red-200" role="alert">
              <p className="font-medium">Bu zaxirani shu serverda tiklab bo'lmaydi:</p>
              {preview.problems.map((p) => (
                <p key={p} className="text-xs">
                  {p}
                </p>
              ))}
            </div>
          )}

          <table className="w-full text-sm">
            <thead className="text-left text-xs text-neutral-500">
              <tr>
                <th className="py-1.5 font-medium" />
                <th className="py-1.5 text-right font-medium">Hozir</th>
                <th className="py-1.5 text-right font-medium">Zaxirada</th>
              </tr>
            </thead>
            <tbody>
              {countRows.map((r) => {
                const now = preview.current[r.key];
                const then = preview.backup[r.key];
                const skipped = r.option && !opts[r.option];
                return (
                  <tr key={r.key} className={`border-t border-white/[0.05] ${skipped ? "opacity-40" : ""}`}>
                    <td className="py-1.5 text-neutral-300">{r.label}</td>
                    <td className="py-1.5 text-right text-neutral-400">{now}</td>
                    <td className={`py-1.5 text-right ${now !== then && !skipped ? "font-medium text-amber-300" : "text-neutral-400"}`}>{then}</td>
                  </tr>
                );
              })}
              <tr className="border-t border-white/[0.05]">
                <td className="py-1.5 text-neutral-300">squid.conf</td>
                <td className="py-1.5 text-right text-neutral-400" colSpan={2}>
                  {confDelta(preview)}
                </td>
              </tr>
            </tbody>
          </table>

          <div className="space-y-2">
            <label className="flex items-start gap-2 text-neutral-300">
              <input
                type="checkbox"
                className="mt-1 accent-indigo-500"
                checked={opts.stats}
                onChange={(e) => setOpts({ ...opts, stats: e.target.checked })}
              />
              <span>Statistikani ham tiklash (hozirgi statistika zaxiradagisi bilan almashtiriladi)</span>
            </label>
            <label className="flex items-start gap-2 text-neutral-300">
              <input
                type="checkbox"
                className="mt-1 accent-indigo-500"
                checked={opts.panel_accounts}
                onChange={(e) => setOpts({ ...opts, panel_accounts: e.target.checked })}
                data-testid="restore-panel-accounts"
              />
              <span>
                Panel foydalanuvchilarini ham tiklash.{" "}
                <span className="text-amber-300">
                  Hamma paneldan chiqariladi; keyin zaxiradagi login va parol bilan kirasiz. Ularni eslaysizmi?
                </span>
              </span>
            </label>
          </div>

          <div className="flex items-start gap-2 rounded-lg bg-white/[0.03] p-3 text-xs text-neutral-400">
            <AlertTriangle size={14} className="mt-0.5 shrink-0 text-amber-400" />
            <span>
              {changes.length === 0 && preview.conf_added + preview.conf_removed === 0
                ? "Zaxira hozirgi holat bilan bir xil ko'rinadi."
                : "Hozirgi sozlamalar zaxiradagisi bilan almashtiriladi va Squid qayta yuklanadi."}{" "}
              Tiklashdan oldin hozirgi holat avtomatik saqlanadi. Audit log va config tarixi o'zgarmaydi.
            </span>
          </div>

          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={onClose} disabled={busy}>
              Bekor qilish
            </Button>
            <Button variant="danger" onClick={restore} disabled={busy || blocked} data-testid="restore-confirm">
              {busy ? "Tiklanmoqda..." : "Tiklash"}
            </Button>
          </div>
        </div>
      )}
    </Modal>
  );
}
