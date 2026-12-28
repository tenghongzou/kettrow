import type { DeviceSpec, Options } from "./types";

const KEY = "rlpa.settings.v1";

interface Saved {
  device: DeviceSpec;
  options: Options;
  caFileName: string | null;
  locale: "zh-TW" | "en";
}

const defaults: Saved = {
  device: {
    backend: /Android/i.test(navigator.userAgent) ? "omapi" : "pcsc",
    reader: null,
    device: null,
    slot: 1,
    baud: 115200,
  },
  options: { extra_ca_pem: null, insecure_tls: false, chunk: null },
  caFileName: null,
  locale: navigator.language.toLowerCase().startsWith("zh") ? "zh-TW" : "en",
};

function load(): Saved {
  try {
    const s = JSON.parse(localStorage.getItem(KEY) ?? "null");
    if (s) return { ...defaults, ...s, device: { ...defaults.device, ...s.device }, options: { ...defaults.options, ...s.options } };
  } catch {
    /* 壞掉的設定就用預設值 */
  }
  return structuredClone(defaults);
}

export const settings = $state<Saved>(load());

export function saveSettings() {
  localStorage.setItem(KEY, JSON.stringify(settings));
}

/** 裝置設定變更的版本號；頁面用它判斷是否要重新讀卡。 */
export const deviceVersion = $state({ n: 0 });
export function deviceChanged() {
  saveSettings();
  deviceVersion.n++;
}
