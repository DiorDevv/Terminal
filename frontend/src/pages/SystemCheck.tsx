import { AlertTriangle, CheckCircle2, ChevronRight, RefreshCw, ShieldAlert, Stethoscope, XCircle } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { IconBadge } from "../components/ui/IconBadge";
import { PageHeader } from "../components/ui/PageHeader";
import { Skeleton } from "../components/ui/Skeleton";
import { api, errorMessage } from "../lib/api";
import { detailLines, infoFor, passedByGroup, problems, verdict, type Check, type Report } from "../lib/doctor";
import { timeAgo } from "../lib/format";

const toneStyles = {
  red: { badge: "red", ring: "border-red-500/25 bg-red-500/[0.06]", icon: <ShieldAlert size={22} /> },
  amber: { badge: "amber", ring: "border-amber-500/25 bg-amber-500/[0.06]", icon: <AlertTriangle size={22} /> },
  green: { badge: "green", ring: "border-emerald-500/25 bg-emerald-500/[0.06]", icon: <CheckCircle2 size={22} /> },
} as const;

function ProblemCard({ check }: { check: Check }) {
  const info = infoFor(check);
  const isFail = check.status === "fail";
  const lines = detailLines(check);
  return (
    <Card className="p-5" data-testid={`check-${check.id}`} data-status={check.status}>
      <div className="flex items-start gap-3">
        <span className={isFail ? "text-red-400" : "text-amber-400"} aria-hidden="true">
          {isFail ? <XCircle size={20} /> : <AlertTriangle size={20} />}
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-sm font-semibold text-white">{info.title}</h3>
            <span
              className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${isFail ? "bg-red-500/15 text-red-300" : "bg-amber-500/15 text-amber-300"}`}
            >
              {isFail ? "muammo" : "ogohlantirish"}
            </span>
          </div>
          <p className="mt-1.5 text-sm leading-relaxed text-neutral-400">{info.why}</p>

          <div className="mt-3 rounded-lg border border-white/[0.06] bg-white/[0.03] px-3.5 py-3">
            <p className="text-[11px] font-medium uppercase tracking-wide text-neutral-500">Nima qilish kerak</p>
            <p className="mt-1 text-sm leading-relaxed text-neutral-200">{renderCode(info.fix)}</p>
          </div>

          {info.link && (
            <Link
              to={info.link.to}
              className="mt-3 inline-flex items-center gap-1.5 rounded-lg border border-white/10 bg-white/[0.04] px-3 py-1.5 text-sm font-medium text-neutral-200 transition-colors hover:border-white/20 hover:bg-white/[0.08]"
            >
              {info.link.label}
            </Link>
          )}

          {lines.length > 0 && (
            <div className="mt-3">
              <p className="text-[11px] font-medium uppercase tracking-wide text-neutral-500">Texnik ma'lumot</p>
              <ul className="mt-1 space-y-1">
                {lines.map((l, i) => (
                  <li key={i} className="break-words font-mono text-xs leading-relaxed text-neutral-400">
                    {l}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </div>
    </Card>
  );
}

/** Text between backticks is a command or file name: show it in monospace. */
function renderCode(text: string) {
  return text.split(/(`[^`]+`)/g).map((part, i) =>
    part.startsWith("`") && part.endsWith("`") ? (
      <code key={i} className="select-all rounded bg-black/40 px-1.5 py-0.5 font-mono text-[12px] text-indigo-200">
        {part.slice(1, -1)}
      </code>
    ) : (
      part
    ),
  );
}

export default function SystemCheck() {
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setBusy(true);
    try {
      const res = await api.get<Report>("/system/check");
      setReport(res.data);
      setError(null);
    } catch (err) {
      setError(errorMessage(err, "Tekshiruvni bajarib bo'lmadi"));
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const v = report ? verdict(report) : null;
  const issues = report ? problems(report) : [];
  const passed = report ? passedByGroup(report) : [];

  return (
    <div>
      <PageHeader
        icon={<Stethoscope size={19} />}
        title="Tizim tekshiruvi"
        description="Panel ishlayotgan server Squid'ni boshqarish uchun to'g'ri sozlanganmi: ruxsatlar, fayllar, dasturlar va xavfsizlik."
        action={
          <Button variant="secondary" icon={<RefreshCw size={15} className={busy ? "animate-spin" : ""} />} onClick={load} disabled={busy}>
            Qayta tekshirish
          </Button>
        }
      />

      {error && (
        <Card className="mb-4 border-red-500/25 p-5" role="alert">
          <p className="text-sm font-medium text-red-300">{error}</p>
          <p className="mt-1 text-sm text-neutral-400">Sahifani yangilang yoki birozdan keyin qayta urinib ko'ring.</p>
        </Card>
      )}

      {!report && !error && (
        <div className="space-y-3" aria-label="Yuklanmoqda">
          <Skeleton className="h-20 w-full" />
          <Skeleton className="h-32 w-full" />
        </div>
      )}

      {report && v && (
        <>
          <div className={`mb-6 flex items-center gap-4 rounded-2xl border p-5 ${toneStyles[v.tone].ring}`} data-testid="verdict" data-tone={v.tone}>
            <IconBadge tone={toneStyles[v.tone].badge} size={44}>
              {toneStyles[v.tone].icon}
            </IconBadge>
            <div>
              <h3 className="text-base font-semibold text-white">{v.title}</h3>
              <p className="mt-0.5 text-sm text-neutral-400">{v.text}</p>
              <p className="mt-1 text-xs text-neutral-500">
                {report.summary.ok} ta joyida
                {report.summary.skip > 0 && ` · ${report.summary.skip} ta bu serverga tegishli emas`} · tekshirildi{" "}
                {timeAgo(new Date(report.generated_at * 1000).toISOString())}
              </p>
            </div>
          </div>

          {issues.length > 0 && (
            <section className="mb-6 space-y-3" aria-label="E'tibor talab qiladigan tekshiruvlar">
              {issues.map((c) => (
                <ProblemCard key={c.id} check={c} />
              ))}
            </section>
          )}

          {passed.length > 0 && (
            <details className="group" open={issues.length === 0}>
              <summary className="mb-3 flex cursor-pointer list-none items-center gap-2 text-sm font-medium text-neutral-300 hover:text-white">
                <ChevronRight size={16} className="transition-transform group-open:rotate-90" />
                Joyida bo'lganlar ({report.summary.ok})
              </summary>
              <Card className="divide-y divide-white/[0.06]">
                {passed.map((g) => (
                  <div key={g.group} className="px-5 py-3.5">
                    <p className="mb-2 text-[11px] font-medium uppercase tracking-wide text-neutral-500">{g.title}</p>
                    <ul className="space-y-1.5">
                      {g.checks.map((c) => (
                        <li key={c.id} className="flex items-start gap-2 text-sm" data-testid={`check-${c.id}`} data-status={c.status}>
                          <CheckCircle2 size={15} className={`mt-0.5 shrink-0 ${c.status === "ok" ? "text-emerald-400" : "text-neutral-600"}`} aria-hidden="true" />
                          <span className={c.status === "ok" ? "text-neutral-300" : "text-neutral-500"}>
                            {infoFor(c).title}
                            {c.status === "skip" && " (bu serverga tegishli emas)"}
                            {c.status === "ok" && c.detail && <span className="ml-2 font-mono text-xs text-neutral-500">{c.detail}</span>}
                          </span>
                        </li>
                      ))}
                    </ul>
                  </div>
                ))}
              </Card>
            </details>
          )}
        </>
      )}
    </div>
  );
}
