// Backups (see backend/internal/backup).

export type BackupKind = "manual" | "auto" | "pre-restore";

export interface StoredBackup {
  name: string;
  size: number;
  created_at: number; // unix seconds
  kind: BackupKind;
}

export interface BackupCounts {
  proxy_users: number;
  access_rules: number;
  acls: number;
  restrictions: number;
  blocklists: number;
  limits: number;
  user_groups: number;
  ip_groups: number;
  blocked_domains: number;
  panel_users: number;
  stats_rows: number;
}

export interface BackupPreview {
  manifest: {
    created_at: number;
    kind: BackupKind;
    panel_version: string;
    hostname: string;
  };
  current: BackupCounts;
  backup: BackupCounts;
  conf_added: number;
  conf_removed: number;
  problems: string[];
}

export interface RestoreOptions {
  panel_accounts: boolean;
  stats: boolean;
}

export interface RestoreResult {
  safety_backup: string;
  signed_out: boolean;
  reload_error?: string;
}

export const kindLabels: Record<BackupKind, string> = {
  manual: "Qo'lda",
  auto: "Avtomatik",
  "pre-restore": "Tiklashdan oldin",
};

/** The rows of the "now vs backup" table, in display order. */
export const countRows: { key: keyof BackupCounts; label: string; option?: keyof RestoreOptions }[] = [
  { key: "proxy_users", label: "Proxy foydalanuvchilari" },
  { key: "blocked_domains", label: "Bloklangan domenlar" },
  { key: "access_rules", label: "Kirish qoidalari" },
  { key: "acls", label: "ACL'lar" },
  { key: "blocklists", label: "Blocklist manbalari" },
  { key: "restrictions", label: "Vaqt cheklovlari" },
  { key: "ip_groups", label: "IP guruhlari" },
  { key: "user_groups", label: "Foydalanuvchi guruhlari" },
  { key: "limits", label: "Cheklovlar" },
  { key: "panel_users", label: "Panel foydalanuvchilari", option: "panel_accounts" },
  { key: "stats_rows", label: "Statistika (soatlik yozuvlar)", option: "stats" },
];

/**
 * The rows that a restore with these options would change. A row tied to an
 * option that is off stays as it is, whatever the backup holds.
 */
export function changedRows(p: BackupPreview, opts: RestoreOptions) {
  return countRows.filter((r) => (!r.option || opts[r.option]) && p.current[r.key] !== p.backup[r.key]);
}

/** squid.conf change summary, e.g. "+3 / −12 qator" or "o'zgarmaydi". */
export function confDelta(p: Pick<BackupPreview, "conf_added" | "conf_removed">): string {
  if (p.conf_added === 0 && p.conf_removed === 0) return "o'zgarmaydi";
  return `+${p.conf_added} / −${p.conf_removed} qator`;
}

export function unixToISO(sec: number): string {
  return new Date(sec * 1000).toISOString();
}
