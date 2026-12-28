import { t } from "./i18n.svelte";
import { toast } from "./toast.svelte";
import type { OperationResult, Profile } from "./types";

export function profileName(p: Profile): string {
  return p.nickname || p.profile_name || p.service_provider_name || p.iccid;
}

/** 門號操作後，依通知回報結果提示使用者。 */
export function reportNotifications(r: OperationResult | null) {
  if (!r) return;
  const failed = r.notifications.filter((n) => !n.sent);
  const err = r.notification_error ?? failed[0]?.error;
  if (err) toast("warning", t("profiles.notifFailed", { err }));
  else if (r.notifications.length) toast("info", t("profiles.notifSent", { n: r.notifications.length }));
}

export function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/** 等待指定毫秒。 */
export const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** ICCID 每 4 位一組，好讀。 */
export function groupDigits(s: string, n = 4): string {
  return s.replace(new RegExp(`(.{${n}})(?=.)`, "g"), "$1 ");
}
