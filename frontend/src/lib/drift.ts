// squid.conf changed outside the panel (see backend/internal/squid/drift.go).

export interface Drift {
  detected: boolean;
  /** The newest version the panel knew (0 when there is none). */
  known_id: number;
  known_at: number;
  modified_at: number;
  added: number;
  removed: number;
}

/** What changed, in words. Reordering leaves both counts at zero. */
export function driftSummary(d: Pick<Drift, "added" | "removed">): string {
  if (d.added === 0 && d.removed === 0) return "qatorlar tartibi o'zgargan";
  const parts: string[] = [];
  if (d.added > 0) parts.push(`${d.added} qator qo'shilgan`);
  if (d.removed > 0) parts.push(`${d.removed} qator olib tashlangan`);
  return parts.join(", ");
}

/** History entries the panel made to record a change it did not make itself. */
export function isOutsideEntry(comment: string): boolean {
  return /outside the panel/.test(comment);
}
