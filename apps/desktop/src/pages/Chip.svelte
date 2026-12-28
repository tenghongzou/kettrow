<script lang="ts">
  import Icon from "../lib/Icon.svelte";
  import Modal from "../lib/Modal.svelte";
  import { run } from "../lib/api";
  import { t } from "../lib/i18n.svelte";
  import { deviceVersion } from "../lib/settings.svelte";
  import { toast } from "../lib/toast.svelte";
  import { errorText, groupDigits } from "../lib/util";
  import type { ChipInfo } from "../lib/types";

  // GSMA eSIM CI 的 Subject Key ID（前 8 碼）→ 名稱
  const KNOWN_CI: Record<string, string> = {
    "81370F51": "GSMA RSP2 Root CI1",
    "4C27967A": "OISTE GSMA CI G1",
    F54172BD: "GSMA Test CI",
  };

  let info = $state<ChipInfo | null>(null);
  let loadError = $state<string | null>(null);
  let copied = $state(false);
  let editingDp = $state(false);
  let dp = $state("");
  let saving = $state(false);

  async function load() {
    loadError = null;
    try {
      info = await run<ChipInfo>({ cmd: "chip.info" });
    } catch (e) {
      loadError = errorText(e);
      info = null;
    }
  }

  $effect(() => {
    void deviceVersion.n;
    load();
  });

  async function copyEid() {
    await navigator.clipboard.writeText(info!.eid);
    copied = true;
    setTimeout(() => (copied = false), 1500);
  }

  async function saveDp() {
    saving = true;
    try {
      await run({ cmd: "chip.set_default_dp", address: dp.trim() });
      toast("success", t("chip.dpSaved"));
      editingDp = false;
      await load();
    } catch (e) {
      toast("error", errorText(e));
    } finally {
      saving = false;
    }
  }

  function kb(n: number | null | undefined) {
    if (n == null) return "—";
    return n >= 1024 * 1024 ? `${(n / 1024 / 1024).toFixed(2)} MB` : `${(n / 1024).toFixed(1)} KB`;
  }

  function ciName(id: string) {
    return KNOWN_CI[id.slice(0, 8).toUpperCase()] ?? `${id.slice(0, 8)}…`;
  }

  const e2 = $derived(info?.euicc_info2);
  const ciList = $derived([...new Set(e2?.ci_pkid_verification ?? [])]);
</script>

<div class="page">
  <div class="page-head">
    <h1>{t("chip.title")}</h1>
    <button class="ghost icon" onclick={load} title={t("common.refresh")}><Icon name="refresh" /></button>
  </div>

  {#if loadError}
    <div class="notice error"><Icon name="alert" /><p class="selectable">{loadError}</p></div>
  {:else if !info}
    <div class="skeleton" style="height: 96px; margin-bottom: 12px"></div>
    <div class="skeleton" style="height: 240px"></div>
  {:else}
    <div class="eid card">
      <div class="label">{t("chip.eid")}</div>
      <div class="eid-row">
        <span class="mono selectable eid-value">{groupDigits(info.eid)}</span>
        <button class="small" onclick={copyEid}>
          <Icon name={copied ? "check" : "copy"} size={15} />{copied ? t("common.copied") : t("common.copy")}
        </button>
      </div>
    </div>

    <div class="card rows">
      <div class="row">
        <div class="label">{t("chip.defaultDp")}</div>
        <div class="value-row">
          <span class="selectable" class:unset={!info.default_dp_address}>{info.default_dp_address || t("chip.notSet")}</span>
          <button class="ghost small" onclick={() => { dp = info?.default_dp_address ?? ""; editingDp = true; }}>
            <Icon name="edit" size={14} />{t("chip.editDp")}
          </button>
        </div>
      </div>
      <div class="row">
        <div class="label">{t("chip.rootDs")}</div>
        <span class="selectable" class:unset={!info.root_ds_address}>{info.root_ds_address || t("chip.notSet")}</span>
      </div>
    </div>

    {#if e2}
      <div class="card stats">
        <div class="stat"><div class="label">{t("chip.freeMemory")}</div><span class="big">{kb(e2.free_nonvolatile_memory)}</span></div>
        <div class="stat"><div class="label">{t("chip.installedApps")}</div><span class="big">{e2.installed_applications ?? "—"}</span></div>
        <div class="stat"><div class="label">{t("chip.svn")}</div><span class="big">{e2.svn ?? "—"}</span></div>
        <div class="stat"><div class="label">{t("chip.profileVersion")}</div><span>{e2.profile_version ?? "—"}</span></div>
        <div class="stat"><div class="label">{t("chip.firmware")}</div><span>{e2.firmware_version ?? "—"}</span></div>
        <div class="stat"><div class="label">{t("chip.ppVersion")}</div><span>{e2.pp_version ?? "—"}</span></div>
      </div>

      <div class="card rows">
        <div class="row">
          <div class="label">{t("chip.sas")}</div>
          <span class="selectable" class:unset={!e2.sas_accreditation_number}>{e2.sas_accreditation_number ?? "—"}</span>
        </div>
        <div class="row">
          <div class="label">{t("chip.ci")}</div>
          <div class="ci">
            {#each ciList as id}<span class="badge" title={id}>{ciName(id)}</span>{/each}
          </div>
        </div>
      </div>
    {/if}
  {/if}
</div>

{#if editingDp}
  <Modal title={t("chip.dpTitle")} onclose={() => (editingDp = false)} closable={!saving}>
    <!-- svelte-ignore a11y_autofocus -->
    <input type="text" bind:value={dp} placeholder="smdp.example.com" spellcheck="false" autofocus
      onkeydown={(e) => e.key === "Enter" && saveDp()} />
    <p class="subtle">{t("chip.dpHint")}</p>
    {#snippet footer()}
      <button onclick={() => (editingDp = false)} disabled={saving}>{t("common.cancel")}</button>
      <button class="primary" onclick={saveDp} disabled={saving}>
        {#if saving}<span class="spinner"></span>{/if}{t("common.save")}
      </button>
    {/snippet}
  </Modal>
{/if}

<style>
  .eid { padding: 18px 20px; margin-bottom: 12px; }
  .eid-row { display: flex; align-items: center; gap: 12px; margin-top: 4px; }
  .eid-value { font-size: 19px; flex: 1; letter-spacing: 0.04em; word-break: break-all; }
  .label { font-size: 12px; color: var(--text-3); margin-bottom: 3px; }
  .rows { margin-bottom: 12px; }
  .row { padding: 14px 20px; word-break: break-word; }
  .row + .row { border-top: 1px solid var(--border); }
  .value-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
  .stats { display: grid; grid-template-columns: repeat(3, 1fr); margin-bottom: 12px; }
  .stat { padding: 14px 20px; min-width: 0; word-break: break-word; }
  .stat:nth-child(n + 4) { border-top: 1px solid var(--border); }
  .stat:not(:nth-child(3n + 1)) { border-left: 1px solid var(--border); }
  @media (max-width: 640px) {
    .eid-row { flex-wrap: wrap; }
    .eid-value { font-size: 17px; flex-basis: 100%; }
    .stats { grid-template-columns: repeat(2, 1fr); }
    .stat:nth-child(n) { border-left: none; border-top: none; }
    .stat:nth-child(n + 3) { border-top: 1px solid var(--border); }
    .stat:nth-child(2n) { border-left: 1px solid var(--border); }
  }
  .big { font-size: 17px; font-weight: 600; }
  .unset { color: var(--text-3); }
  .ci { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 2px; }
</style>
