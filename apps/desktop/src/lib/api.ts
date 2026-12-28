import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { settings } from "./settings.svelte";
import type { Backend, Request, RlpaEvent } from "./types";

type Envelope<T> = { ok: true; data: T } | { ok: false; error: string; code?: string };

/** `code` 是不隨語言改變的錯誤代碼，例如 `access_denied`（卡片不允許本 App 存取） */
export class RlpaError extends Error {
  constructor(message: string, readonly code?: string) {
    super(message);
  }
}

function unwrap<T>(e: Envelope<T>): T {
  if (e.ok) return e.data;
  throw new RlpaError(e.error, e.code);
}

export interface Environment {
  version: string;
  backends: Backend[];
  os: string;
}

export const environment = () => invoke<Environment>("environment");

/** 讓 Rust 核心與 Android 外掛的訊息跟著介面語言 */
export const setLang = (lang: string) => invoke("set_lang", { lang });

export async function listReaders(backend: Backend = "pcsc"): Promise<string[]> {
  return unwrap(await invoke<Envelope<string[]>>("list_readers", { backend }));
}

/** 是否在手機上執行（Android WebView） */
export const isMobile = /Android|iPhone|iPad/i.test(navigator.userAgent);

/** 執行一個卡片指令；onEvent 會收到下載進度。 */
export async function run<T>(request: Request, onEvent?: (e: RlpaEvent) => void): Promise<T> {
  let unlisten: UnlistenFn | undefined;
  if (onEvent) unlisten = await listen<RlpaEvent>("rlpa://event", (e) => onEvent(e.payload));
  try {
    const env = await invoke<Envelope<T>>("execute", {
      device: settings.device,
      options: { ...settings.options, lang: settings.locale },
      request,
    });
    return unwrap(env);
  } finally {
    unlisten?.();
  }
}

/** 手機上能處理 LPA: 啟用碼的其他 App（EasyEUICC、卡片廠商 App）；桌面版是空清單 */
export interface LpaApp {
  pkg: string;
  name: string;
}

export async function lpaApps(): Promise<LpaApp[]> {
  if (!isMobile) return [];
  return unwrap(await invoke<Envelope<LpaApp[]>>("lpa_apps"));
}

/** 把啟用碼（LPA:1$... 或 1$...）交給指定 App 下載 */
export async function openLpaApp(pkg: string, code: string): Promise<void> {
  unwrap(await invoke<Envelope<null>>("open_lpa_app", { pkg, code }));
}

/** 從圖片解析 QR，回傳所有內容。 */
export async function decodeQr(file: Blob): Promise<string[]> {
  const buf = new Uint8Array(await file.arrayBuffer());
  return invoke<string[]>("decode_qr", buf);
}

/** 解析啟用碼：LPA:1$address$matchingId[$oid[$ccRequired]] */
export function parseActivationCode(s: string) {
  const t = s.trim().replace(/^LPA:/i, "");
  const parts = t.split("$");
  if (parts[0] !== "1" || parts.length < 3 || !parts[1]) return null;
  return {
    smdp: parts[1],
    matchingId: parts[2] || null,
    confirmationRequired: parts[4] === "1",
  };
}
