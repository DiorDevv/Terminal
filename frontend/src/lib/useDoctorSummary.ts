import { useEffect, useState } from "react";
import { api } from "./api";
import { attentionCount, type Report } from "./doctor";
import { useAuth } from "./auth";

/**
 * How many environment problems the doctor sees, for the notice on the Dashboard.
 * Only administrators may ask (the report names host paths); everyone else gets null,
 * and so does a failed request: a notice that cannot be checked is simply not shown.
 */
export function useDoctorSummary(): { count: number; failing: number } | null {
  const { can } = useAuth();
  const isAdmin = can("admin");
  const [report, setReport] = useState<Report | null>(null);

  useEffect(() => {
    if (!isAdmin) return;
    let live = true;
    api
      .get<Report>("/system/check")
      .then((res) => live && setReport(res.data))
      .catch(() => {});
    return () => {
      live = false;
    };
  }, [isAdmin]);

  if (!isAdmin || !report) return null;
  return { count: attentionCount(report), failing: report.summary.fail };
}
