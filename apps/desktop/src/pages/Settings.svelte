<script lang="ts">
  import Icon from "../lib/Icon.svelte";
  import { listReaders, type Environment } from "../lib/api";
  import { t } from "../lib/i18n.svelte";
  import { deviceChanged, saveSettings, settings } from "../lib/settings.svelte";
  import { errorText } from "../lib/util";
  import type { Backend } from "../lib/types";

  let { env }: { env: Environment | null } = $props();

  let readers = $state<string[] | null>(null);
  let readerError = $state<string | null>(null);
  let loadingReaders = $state(false);


  const listsReaders = $derived(["pcsc", "omapi", "usb"].includes(settings.device.backend));

  async function refreshReaders() {
    loadingReaders = true;
    readerError = null;
    try {
      readers = await listReaders(settings.device.backend);
    } catch (e) {
      readerError = errorText(e);
      readers = [];
    } finally {
      loadingReaders = false;
    }
  }

  $effect(() => {
    if (listsReaders && readers === null) refreshReaders();
  });

  function setBackend(b: Backend) {
    if (b !== settings.device.backend) {
      settings.device.reader = null;
      readers = null;
    }
    settings.device.backend = b;
    deviceChanged();
  }

  const autoLabel = $derived(
    settings.device.backend === "omapi" ? t("settings.autoSlot")
      : settings.device.backend === "usb" ? t("settings.autoUsb")
      : t("device.firstReader"),
  );

  async function loadCa(e: Event & { currentTarget: HTMLInputElement }) {
    const f = e.currentTarget.files?.[0];
    if (!f) return;
    settings.options.extra_ca_pem = await f.text();
    settings.caFileName = f.name;
    saveSettings();
    e.currentTarget.value = "";
  }

  function clearCa() {
    settings.options.extra_ca_pem = null;
    settings.caFileName = null;
    saveSettings();
  }

  const backends = $derived(env?.backends ?? (["pcsc"] as Backend[]));
</script>

<div class="page">
  <div class="page-head"><h1>{t("settings.title")}</h1></div>

  <section class="card">
    <h2>{t("settings.device")}</h2>
    <div class="segmented">
      {#each backends as b}
        <button class:active={settings.device.backend === b} onclick={() => setBackend(b)}>{t(`settings.backend.${b}`)}</button>
      {/each}
    </div>

    {#if settings.device.backend === "omapi"}
      <p class="muted sim-hint">{t("settings.omapiHint")}</p>
    {:else if settings.device.backend === "usb"}
      <p class="muted sim-hint">{t("settings.usbHint")}</p>
    {/if}
    {#if listsReaders}
      <label class="field">
        <span>{settings.device.backend === "omapi" ? t("settings.slotReader") : t("settings.reader")}</span>
        <div class="with-btn">
          <select value={settings.device.reader ?? ""}
            onchange={(e) => { settings.device.reader = e.currentTarget.value || null; deviceChanged(); }}>
            <option value="">{autoLabel}</option>
            {#each readers ?? [] as r}<option value={r}>{r}</option>{/each}
            {#if settings.device.reader && !readers?.includes(settings.device.reader)}
              <option value={settings.device.reader}>{settings.device.reader}</option>
            {/if}
          </select>
          <button class="icon" onclick={refreshReaders} disabled={loadingReaders} title={t("common.refresh")}>
            {#if loadingReaders}<span class="spinner"></span>{:else}<Icon name="refresh" size={16} />{/if}
          </button>
        </div>
        {#if readers && readers.length === 0}
          <small class="subtle">{readerError ?? t("settings.noReaders")}</small>
        {/if}
      </label>
    {:else if settings.device.backend === "at"}
      <div class="cols">
        <label class="field">
          <span>{t("settings.serialPort")}</span>
          <input type="text" value={settings.device.device ?? ""} placeholder={t("settings.serialHint")} spellcheck="false"
            onchange={(e) => { settings.device.device = e.currentTarget.value.trim() || null; deviceChanged(); }} />
        </label>
        <label class="field narrow">
          <span>{t("settings.baud")}</span>
          <input type="number" value={settings.device.baud}
            onchange={(e) => { settings.device.baud = Number(e.currentTarget.value) || 115200; deviceChanged(); }} />
        </label>
      </div>
    {:else if settings.device.backend === "sim"}
      <p class="muted sim-hint">{t("settings.simHint")}</p>
    {:else}
      <div class="cols">
        <label class="field">
          <span>{t("settings.wdm")}</span>
          <input type="text" value={settings.device.device ?? ""} placeholder="/dev/cdc-wdm0" spellcheck="false"
            onchange={(e) => { settings.device.device = e.currentTarget.value.trim() || null; deviceChanged(); }} />
        </label>
        {#if settings.device.backend === "qmi"}
          <label class="field narrow">
            <span>{t("settings.slot")}</span>
            <input type="number" min="1" max="5" value={settings.device.slot}
              onchange={(e) => { settings.device.slot = Number(e.currentTarget.value) || 1; deviceChanged(); }} />
          </label>
        {/if}
      </div>
    {/if}
  </section>

  <section class="card">
    <h2>{t("settings.network")}</h2>
    <label class="switch">
      <input type="checkbox" bind:checked={settings.options.insecure_tls} onchange={saveSettings} />
      <span class="track"></span>
      <span>{t("settings.insecure")}</span>
    </label>
    {#if settings.options.insecure_tls}
      <div class="notice warning"><Icon name="alert" /><p>{t("settings.insecureHint")}</p></div>
    {:else}
      <p class="subtle hint">{t("settings.insecureHint")}</p>
    {/if}

    <div class="field">
      <span>{t("settings.caFile")}</span>
      <div class="ca-row">
        <span class="muted ca-name">{settings.caFileName ?? t("settings.caNone")}</span>
        {#if settings.caFileName}
          <button class="small ghost" onclick={clearCa}>{t("settings.caClear")}</button>
        {/if}
        <label class="file-btn">
          {t("settings.caChoose")}
          <input type="file" accept=".pem,.crt,.cer" hidden onchange={loadCa} />
        </label>
      </div>
    </div>
  </section>

  <section class="card">
    <h2>{t("settings.advanced")}</h2>
    <div class="cols">
      <label class="field">
        <span>{t("settings.language")}</span>
        <select bind:value={settings.locale} onchange={saveSettings}>
          <option value="zh-TW">繁體中文</option>
          <option value="en">English</option>
        </select>
      </label>
      <label class="field">
        <span>{t("settings.chunk")}</span>
        <input type="number" min="16" max="255" placeholder="120" value={settings.options.chunk ?? ""}
          onchange={(e) => { const v = Number(e.currentTarget.value); settings.options.chunk = v >= 16 && v <= 255 ? v : null; saveSettings(); }} />
        <small class="subtle">{t("settings.chunkHint")}</small>
      </label>
    </div>
  </section>

  <section class="card about">
    <h2>{t("settings.about")}</h2>
    <p>Kettrow {env?.version ?? ""} · {env?.os ?? ""}</p>
    <p class="subtle">{t("settings.license")}</p>
  </section>
</div>

<style>
  section { padding: 18px 20px; margin-bottom: 14px; display: grid; gap: 14px; }
  section h2 { margin: 0; }
  section > :global(*) { min-width: 0; }
  .segmented { display: flex; flex-wrap: wrap; gap: 4px; padding: 3px; background: var(--surface-2); border-radius: var(--radius-sm); justify-self: start; }
  .segmented button { border: none; background: transparent; height: 30px; color: var(--text-2); }
  .segmented button.active { background: var(--surface); color: var(--text); box-shadow: var(--shadow); font-weight: 500; }
  .with-btn { display: flex; gap: 6px; }
  .with-btn select { flex: 1; }
  .cols { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
  .cols .narrow { max-width: 160px; }
  .field { display: grid; gap: 6px; }
  .field > span { font-size: 13px; font-weight: 500; color: var(--text-2); }
  .switch { display: flex; align-items: center; gap: 10px; cursor: pointer; justify-self: start; }
  .switch input { position: absolute; opacity: 0; }
  .track { width: 34px; height: 20px; border-radius: 999px; background: var(--border); position: relative; transition: background 0.15s; flex: none; }
  .track::after { content: ""; position: absolute; top: 2px; left: 2px; width: 16px; height: 16px; border-radius: 50%; background: #fff; transition: transform 0.15s; box-shadow: 0 1px 2px rgb(0 0 0 / 0.2); }
  .switch input:checked + .track { background: var(--warning); }
  .switch input:checked + .track::after { transform: translateX(14px); }
  .switch input:focus-visible + .track { box-shadow: 0 0 0 3px var(--accent-soft); }
  .hint { margin-top: -8px; }
  .ca-row { display: flex; align-items: center; gap: 8px; min-width: 0; }
  .field > * { min-width: 0; }
  .file-btn { flex: none; }
  .ca-name { flex: 1; font-size: 13px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .file-btn { display: inline-flex; align-items: center; height: 28px; padding: 0 10px; font-size: 13px; border: 1px solid var(--border); border-radius: var(--radius-sm); cursor: pointer; background: var(--surface); }
  .file-btn:hover { background: var(--surface-2); }
  .about { gap: 4px; }
  .sim-hint { font-size: 13px; }
  @media (max-width: 640px) {
    section { padding: 16px; }
    .cols { grid-template-columns: 1fr; }
    .cols .narrow { max-width: none; }
    .segmented { display: grid; justify-self: stretch; }
    .segmented button { justify-content: flex-start; height: 40px; }
  }
</style>
