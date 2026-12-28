<script lang="ts">
  import Icon from "../lib/Icon.svelte";
  import Modal from "../lib/Modal.svelte";
  import AddProfile from "./AddProfile.svelte";
  import { isMobile, run, RlpaError } from "../lib/api";
  import { t } from "../lib/i18n.svelte";
  import { deviceVersion } from "../lib/settings.svelte";
  import { toast } from "../lib/toast.svelte";
  import { errorText, groupDigits, profileName, reportNotifications, sleep } from "../lib/util";
  import type { DiscoveredEvent, OperationResult, Profile } from "../lib/types";

  let profiles = $state<Profile[] | null>(null);
  let loading = $state(false);
  let loadError = $state<string | null>(null);
  let loadErrorCode = $state<string | undefined>(undefined);
  // 卡片不允許本 App 存取：仍可新增門號，但只能把啟用碼轉交給其他 App
  const denied = $derived(isMobile && loadErrorCode === "access_denied");
  let busy = $state<string | null>(null); // 正在操作的 ICCID

  let adding = $state<{ code?: string } | null>(null);
  let renaming = $state<Profile | null>(null);
  let newName = $state("");
  let deleting = $state<Profile | null>(null);
  let deleteAck = $state(false);
  let discovering = $state(false);
  let discovered = $state<DiscoveredEvent[] | null>(null);

  // 啟用/停用會送 REFRESH 讓數據機重設卡片，重設期間 OMAPI 短暫開不了通道（找不到 ISD-R）。
  // 這類操作後的重讀用 afterRefresh，撞到暫時性失敗時靜默重試幾次，不要直接跳錯誤畫面。
  const REFRESH_RETRIES = 5;
  const REFRESH_RETRY_DELAY = 1200;

  async function load(afterRefresh = false) {
    loading = true;
    loadError = null;
    loadErrorCode = undefined;
    try {
      for (let attempt = 0; ; attempt++) {
        try {
          profiles = await run<Profile[]>({ cmd: "profile.list" });
          loadError = null;
          loadErrorCode = undefined;
          return;
        } catch (e) {
          const code = e instanceof RlpaError ? e.code : undefined;
          // access_denied 是持續性的（卡片不允許本 App），重試無益；其餘在 REFRESH 後多半是暫時性
          const retryable = afterRefresh && code !== "access_denied" && attempt < REFRESH_RETRIES;
          if (!retryable) throw e;
          await sleep(REFRESH_RETRY_DELAY);
        }
      }
    } catch (e) {
      loadError = errorText(e);
      loadErrorCode = e instanceof RlpaError ? e.code : undefined;
      profiles = null;
    } finally {
      loading = false;
    }
  }

  // 首次進入與裝置設定變更時重新讀卡
  $effect(() => {
    void deviceVersion.n;
    load();
  });

  async function toggle(p: Profile) {
    busy = p.iccid;
    const enable = p.state !== "enabled";
    try {
      const r = await run<OperationResult>({ cmd: enable ? "profile.enable" : "profile.disable", iccid: p.iccid });
      toast("success", t(enable ? "profiles.enabledOk" : "profiles.disabledOk", { name: profileName(p) }));
      reportNotifications(r);
      await load(true);
    } catch (e) {
      toast("error", errorText(e));
    } finally {
      busy = null;
    }
  }

  async function saveName() {
    const p = renaming!;
    busy = p.iccid;
    renaming = null;
    try {
      await run({ cmd: "profile.nickname", iccid: p.iccid, nickname: newName.trim() });
      toast("success", t("profiles.renamedOk"));
      await load();
    } catch (e) {
      toast("error", errorText(e));
    } finally {
      busy = null;
    }
  }

  async function confirmDelete() {
    const p = deleting!;
    deleting = null;
    busy = p.iccid;
    try {
      const r = await run<OperationResult>({ cmd: "profile.delete", iccid: p.iccid, confirm: true });
      toast("success", t("profiles.deletedOk", { name: profileName(p) }));
      reportNotifications(r);
      await load();
    } catch (e) {
      toast("error", errorText(e));
    } finally {
      busy = null;
    }
  }

  async function discover() {
    discovering = true;
    try {
      const events = await run<DiscoveredEvent[]>({ cmd: "profile.discovery" });
      if (events.length === 0) toast("info", t("profiles.discoverNone"));
      else discovered = events;
    } catch (e) {
      toast("error", errorText(e));
    } finally {
      discovering = false;
    }
  }

  function classLabel(c: Profile["profile_class"]) {
    return c ? t(`profiles.class.${c}`) : "";
  }
</script>

<div class="page">
  <div class="page-head">
    <h1>{t("profiles.title")}</h1>
    <button class="ghost icon" onclick={() => load()} disabled={loading} title={t("common.refresh")}><Icon name="refresh" /></button>
    <button onclick={discover} disabled={discovering || !!loadError}>
      {#if discovering}<span class="spinner"></span>{:else}<Icon name="search" size={16} />{/if}
      {t("profiles.discover")}
    </button>
    <button class="primary" onclick={() => (adding = {})} disabled={!!loadError && !denied}>
      <Icon name="plus" size={16} />{t("profiles.add")}
    </button>
  </div>

  {#if loadError}
    <div class="notice error">
      <Icon name="alert" />
      <div class="grow">
        <p class="selectable">{loadError}</p>
        {#if denied}<p>{t("profiles.deniedHint")}</p>{/if}
        <div class="row"><button class="small" onclick={() => load()}>{t("common.retry")}</button></div>
      </div>
    </div>
  {:else if profiles === null}
    <div class="list">
      {#each [0, 1] as _}<div class="skeleton" style="height: 76px"></div>{/each}
    </div>
  {:else if profiles.length === 0}
    <div class="empty card">
      <div class="empty-icon"><Icon name="sim" size={28} /></div>
      <h2>{t("profiles.empty")}</h2>
      <p class="muted">{t("profiles.emptyHint")}</p>
      <button class="primary" onclick={() => (adding = {})}><Icon name="plus" size={16} />{t("profiles.add")}</button>
    </div>
  {:else}
    <div class="list">
      {#each profiles as p (p.iccid)}
        {@const on = p.state === "enabled"}
        <div class="profile card" class:on>
          <div class="sim-icon"><Icon name="sim" size={22} /></div>
          <div class="info">
            <div class="title">
              <span class="name">{profileName(p)}</span>
              <span class="badge" class:on>{on ? t("profiles.enabled") : t("profiles.disabled")}</span>
              {#if classLabel(p.profile_class)}<span class="badge warn">{classLabel(p.profile_class)}</span>{/if}
            </div>
            <div class="meta">
              {#if p.service_provider_name && profileName(p) !== p.service_provider_name}<span>{p.service_provider_name}</span>{/if}
              <span class="mono selectable">{groupDigits(p.iccid)}</span>
            </div>
          </div>
          <div class="actions">
            {#if busy === p.iccid}
              <span class="spinner"></span>
            {/if}
            <button class="small" class:primary={!on} onclick={() => toggle(p)} disabled={!!busy}>
              {on ? t("profiles.disable") : t("profiles.enable")}
            </button>
            <button class="ghost icon small" title={t("profiles.rename")} disabled={!!busy}
              onclick={() => { renaming = p; newName = p.nickname ?? ""; }}>
              <Icon name="edit" size={16} />
            </button>
            <button class="ghost icon small danger" disabled={!!busy || on}
              title={on ? t("profiles.deleteNeedDisable") : t("profiles.delete")}
              onclick={() => { deleting = p; deleteAck = false; }}>
              <Icon name="trash" size={16} />
            </button>
          </div>
        </div>
      {/each}
    </div>
  {/if}
</div>

{#if adding}
  <AddProfile initialCode={adding.code} {denied} onclose={() => (adding = null)} ondone={load} />
{/if}

{#if renaming}
  <Modal title={t("profiles.renameTitle")} onclose={() => (renaming = null)}>
    <p class="muted mono">{groupDigits(renaming.iccid)}</p>
    <!-- svelte-ignore a11y_autofocus -->
    <input type="text" bind:value={newName} placeholder={t("profiles.renamePlaceholder")} maxlength="64" autofocus
      onkeydown={(e) => e.key === "Enter" && saveName()} />
    {#snippet footer()}
      <button onclick={() => (renaming = null)}>{t("common.cancel")}</button>
      <button class="primary" onclick={saveName}>{t("common.save")}</button>
    {/snippet}
  </Modal>
{/if}

{#if deleting}
  <Modal title={t("profiles.deleteTitle")} onclose={() => (deleting = null)}>
    <div>
      <p class="del-name">{profileName(deleting)}</p>
      <p class="muted mono">{groupDigits(deleting.iccid)}</p>
    </div>
    <div class="notice warning"><Icon name="alert" /><p>{t("profiles.deleteBody")}</p></div>
    <label class="ack"><input type="checkbox" bind:checked={deleteAck} />{t("profiles.deleteAck")}</label>
    {#snippet footer()}
      <button onclick={() => (deleting = null)}>{t("common.cancel")}</button>
      <button class="danger solid" disabled={!deleteAck} onclick={confirmDelete}>{t("profiles.delete")}</button>
    {/snippet}
  </Modal>
{/if}

{#if discovered}
  <Modal title={t("profiles.discoverTitle")} onclose={() => (discovered = null)} width={520}>
    {#each discovered as ev}
      <div class="event">
        <div class="grow">
          <div>{ev.rsp_server_address}</div>
          <div class="subtle mono selectable">{ev.event_id}</div>
        </div>
        <button class="primary small" onclick={() => { adding = { code: ev.activation_code }; discovered = null; }}>
          {t("profiles.discoverUse")}
        </button>
      </div>
    {/each}
  </Modal>
{/if}

<style>
  .list { display: grid; gap: 10px; }
  .profile { display: flex; align-items: center; gap: 14px; padding: 14px 16px; }
  .profile.on { border-color: color-mix(in srgb, var(--accent) 45%, var(--border)); }
  .sim-icon { width: 42px; height: 42px; border-radius: 10px; display: grid; place-items: center; background: var(--surface-2); color: var(--text-3); flex: none; }
  .profile.on .sim-icon { background: var(--accent-soft); color: var(--accent); }
  .info { flex: 1; min-width: 0; display: grid; gap: 3px; }
  .title { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .name { font-weight: 600; font-size: 15px; }
  .meta { display: flex; gap: 12px; color: var(--text-2); font-size: 13px; flex-wrap: wrap; }
  .actions { display: flex; align-items: center; gap: 4px; }
  .actions .danger:not(:disabled) { color: var(--danger); }
  .empty { display: grid; justify-items: center; gap: 8px; padding: 48px 24px; text-align: center; }
  .empty h2 { margin: 6px 0 0; }
  .empty p { max-width: 380px; margin-bottom: 12px; }
  .empty-icon { width: 56px; height: 56px; border-radius: 14px; display: grid; place-items: center; background: var(--accent-soft); color: var(--accent); }
  .grow { flex: 1; min-width: 0; }
  .row { margin-top: 10px; }
  .notice p { word-break: break-word; }
  .del-name { font-weight: 600; font-size: 15px; }
  .ack { display: flex; align-items: center; gap: 8px; cursor: pointer; }
  @media (max-width: 640px) {
    .profile { flex-wrap: wrap; padding: 14px; }
    .sim-icon { width: 38px; height: 38px; }
    .actions { width: 100%; justify-content: flex-end; padding-top: 6px; border-top: 1px solid var(--border); }
    .actions button.small:not(.icon) { flex: 1; }
  }
  .event { display: flex; align-items: center; gap: 12px; padding: 10px 12px; border: 1px solid var(--border); border-radius: var(--radius-sm); }
</style>
