<script lang="ts">
  import mark from "./assets/mark.svg";
  import { onMount } from "svelte";
  import Icon from "./lib/Icon.svelte";
  import { environment, setLang, type Environment } from "./lib/api";
  import { installBackHandler } from "./lib/back.svelte";
  import { t } from "./lib/i18n.svelte";
  import { settings } from "./lib/settings.svelte";
  import { toasts, dismiss } from "./lib/toast.svelte";
  import Profiles from "./pages/Profiles.svelte";
  import Chip from "./pages/Chip.svelte";
  import Notifications from "./pages/Notifications.svelte";
  import Settings from "./pages/Settings.svelte";

  type Page = "profiles" | "chip" | "notifications" | "settings";
  let page = $state<Page>("profiles");
  let env = $state<Environment | null>(null);

  $effect(() => {
    setLang(settings.locale);
  });

  onMount(async () => {
    installBackHandler(() => {
      if (page === "profiles") return false;
      page = "profiles";
      return true;
    });
    env = await environment();
    // 這台機器不支援已儲存的連接方式（例如 Linux 設定搬到 Windows）就退回讀卡機
    if (env && !env.backends.includes(settings.device.backend)) settings.device.backend = "pcsc";
  });

  const nav: { id: Page; icon: string; key: "nav.profiles" | "nav.chip" | "nav.notifications" | "nav.settings" }[] = [
    { id: "profiles", icon: "sim", key: "nav.profiles" },
    { id: "chip", icon: "chip", key: "nav.chip" },
    { id: "notifications", icon: "bell", key: "nav.notifications" },
    { id: "settings", icon: "gear", key: "nav.settings" },
  ];

  const deviceLabel = $derived.by(() => {
    const d = settings.device;
    if (d.backend === "pcsc") return d.reader || t("device.firstReader");
    if (d.backend === "sim") return "Kettrow demo eUICC";
    if (d.backend === "omapi") return d.reader || t("settings.autoSlot");
    if (d.backend === "usb") return d.reader || t("settings.autoUsb");
    return d.device || (d.backend === "at" ? t("device.none") : "/dev/cdc-wdm0");
  });
</script>

<div class="shell">
  <aside>
    <div class="brand">
      <img class="mark" src={mark} alt="" width="26" height="26" />
      <span>Kettrow</span>
    </div>
    <nav>
      {#each nav as item}
        <button class="nav-item" class:active={page === item.id} onclick={() => (page = item.id)}>
          <Icon name={item.icon} />
          {t(item.key)}
        </button>
      {/each}
    </nav>
    <button class="device" onclick={() => (page = "settings")} title={t("nav.settings")}>
      <Icon name="reader" size={16} />
      <span class="device-text">
        <span class="device-kind">{t(`settings.backend.${settings.device.backend}`)}</span>
        <span class="device-name">{deviceLabel}</span>
      </span>
    </button>
  </aside>

  <main>
    {#if page === "profiles"}
      <Profiles />
    {:else if page === "chip"}
      <Chip />
    {:else if page === "notifications"}
      <Notifications />
    {:else}
      <Settings {env} />
    {/if}
  </main>
</div>

<div class="toasts" aria-live="polite">
  {#each toasts as toast (toast.id)}
    <div class="toast {toast.kind}">
      <span class="dot"></span>
      <span class="toast-text selectable">{toast.text}</span>
      <button class="ghost icon small" onclick={() => dismiss(toast.id)} aria-label="close"><Icon name="x" size={14} /></button>
    </div>
  {/each}
</div>

<style>
  .shell { display: grid; grid-template-columns: 216px 1fr; height: 100%; }
  aside {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 16px 12px;
    background: var(--surface);
    border-right: 1px solid var(--border);
  }
  .brand { display: flex; align-items: center; gap: 10px; padding: 4px 8px 18px; font-weight: 650; font-size: 16px; }
  .mark { width: 26px; height: 26px; flex-shrink: 0; }
  nav { display: grid; gap: 2px; }
  .nav-item {
    justify-content: flex-start;
    gap: 10px;
    height: 36px;
    border: none;
    background: transparent;
    color: var(--text-2);
    font-weight: 500;
  }
  .nav-item.active { background: var(--accent-soft); color: var(--accent); }
  .device {
    margin-top: auto;
    height: auto;
    padding: 10px;
    justify-content: flex-start;
    align-items: flex-start;
    gap: 9px;
    text-align: left;
    background: var(--surface-2);
    border-color: transparent;
    color: var(--text-2);
  }
  .device :global(svg) { margin-top: 2px; flex: none; }
  .device-text { display: grid; min-width: 0; }
  .device-kind { font-size: 11.5px; color: var(--text-3); }
  .device-name { font-size: 12.5px; color: var(--text); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  main { overflow: auto; }

  /* 手機：側欄改成底部分頁列 */
  @media (max-width: 640px) {
    .shell { grid-template-columns: 1fr; grid-template-rows: 1fr auto; }
    main { grid-row: 1; padding-top: env(safe-area-inset-top); }
    aside {
      grid-row: 2;
      flex-direction: row;
      padding: 6px 8px calc(6px + env(safe-area-inset-bottom));
      border-right: none;
      border-top: 1px solid var(--border);
      background: var(--bg);
    }
    .brand, .device { display: none; }
    nav { grid-auto-flow: column; grid-auto-columns: 1fr; width: 100%; }
    .nav-item { flex-direction: column; height: 52px; gap: 2px; font-size: 11.5px; padding: 0; justify-content: center; }
  }

  .toasts { position: fixed; right: 18px; bottom: 18px; display: grid; gap: 8px; z-index: 100; width: min(400px, calc(100vw - 36px)); }
  .toast {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 11px 8px 11px 14px;
    border-radius: var(--radius);
    background: var(--surface);
    border: 1px solid var(--border);
    box-shadow: var(--shadow-lg);
    animation: slide 0.16s ease-out;
  }
  .toast-text { flex: 1; font-size: 13px; padding-top: 2px; word-break: break-word; }
  .dot { width: 8px; height: 8px; border-radius: 50%; margin-top: 8px; flex: none; background: var(--accent); }
  .toast.error .dot { background: var(--danger); }
  .toast.warning .dot { background: var(--warning); }
  .toast.success .dot { background: var(--success); }
  @keyframes slide { from { opacity: 0; transform: translateY(8px); } }
  /* 手機：從頂部出現，避免蓋住底部面板的按鈕（需放在 .toasts 基本規則之後） */
  @media (max-width: 640px) {
    .toasts { left: 12px; right: 12px; top: 12px; bottom: auto; width: auto; }
  }
</style>
