<script lang="ts">
  import Icon from "../lib/Icon.svelte";
  import Modal from "../lib/Modal.svelte";
  import { run } from "../lib/api";
  import { t, type Key } from "../lib/i18n.svelte";
  import { deviceVersion } from "../lib/settings.svelte";
  import { toast } from "../lib/toast.svelte";
  import { errorText, groupDigits } from "../lib/util";
  import type { Notification, NotificationResult } from "../lib/types";

  let list = $state<Notification[] | null>(null);
  let loadError = $state<string | null>(null);
  let busy = $state(false);
  let removing = $state<Notification | null>(null);

  async function load() {
    loadError = null;
    try {
      list = await run<Notification[]>({ cmd: "notification.list" });
    } catch (e) {
      loadError = errorText(e);
      list = null;
    }
  }

  $effect(() => {
    void deviceVersion.n;
    load();
  });

  async function send(seq: number[]) {
    busy = true;
    try {
      const r = await run<NotificationResult[]>({ cmd: "notification.process", seq });
      const failed = r.filter((x) => !x.sent);
      if (failed.length)
        toast("warning", t("notif.sentPartial", { ok: r.length - failed.length, fail: failed.length, err: failed[0].error ?? "" }));
      else toast("success", t("notif.sentOk", { n: r.length }));
      await load();
    } catch (e) {
      toast("error", errorText(e));
    } finally {
      busy = false;
    }
  }

  async function remove() {
    const n = removing!;
    removing = null;
    busy = true;
    try {
      await run({ cmd: "notification.remove", seq: [n.seq_number], confirm: true });
      toast("success", t("notif.removedOk"));
      await load();
    } catch (e) {
      toast("error", errorText(e));
    } finally {
      busy = false;
    }
  }

  function opLabel(op: string) {
    const key = `notif.op.${op}` as Key;
    return ["install", "enable", "disable", "delete"].includes(op) ? t(key) : op;
  }
</script>

<div class="page">
  <div class="page-head">
    <h1>{t("notif.title")}</h1>
    <button class="ghost icon" onclick={load} title={t("common.refresh")} disabled={busy}><Icon name="refresh" /></button>
    <button class="primary" onclick={() => send([])} disabled={busy || !list?.length}>
      {#if busy}<span class="spinner"></span>{:else}<Icon name="send" size={15} />{/if}{t("notif.sendAll")}
    </button>
  </div>
  <p class="muted intro">{t("notif.intro")}</p>

  {#if loadError}
    <div class="notice error"><Icon name="alert" /><p class="selectable">{loadError}</p></div>
  {:else if !list}
    <div class="skeleton" style="height: 120px"></div>
  {:else if list.length === 0}
    <div class="empty card"><Icon name="check" size={20} /><span>{t("notif.empty")}</span></div>
  {:else}
    <div class="card table">
      <div class="tr th">
        <span>{t("notif.seq")}</span><span>{t("notif.op")}</span><span>{t("notif.server")}</span><span></span>
      </div>
      {#each list as n (n.seq_number)}
        <div class="tr">
          <span class="mono">{n.seq_number}</span>
          <span><span class="badge">{opLabel(n.operation)}</span></span>
          <span class="server">
            <span class="selectable">{n.address}</span>
            {#if n.iccid}<span class="subtle mono">{groupDigits(n.iccid)}</span>{/if}
          </span>
          <span class="row-actions">
            <button class="small" disabled={busy} onclick={() => send([n.seq_number])}>{t("notif.send")}</button>
            <button class="ghost small danger" disabled={busy} onclick={() => (removing = n)}>{t("notif.remove")}</button>
          </span>
        </div>
      {/each}
    </div>
  {/if}
</div>

{#if removing}
  <Modal title={t("notif.removeTitle")} onclose={() => (removing = null)}>
    <div class="notice warning"><Icon name="alert" /><p>{t("notif.removeBody")}</p></div>
    <p class="muted">#{removing.seq_number} · {opLabel(removing.operation)} · {removing.address}</p>
    {#snippet footer()}
      <button onclick={() => (removing = null)}>{t("common.cancel")}</button>
      <button class="danger solid" onclick={remove}>{t("notif.remove")}</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .intro { margin: -8px 0 18px; font-size: 13px; max-width: 640px; }
  .table { overflow: hidden; }
  .tr { display: grid; grid-template-columns: 64px 92px 1fr auto; align-items: center; gap: 12px; padding: 11px 16px; border-top: 1px solid var(--border); }
  .th { border-top: none; background: var(--surface-2); font-size: 12px; color: var(--text-3); padding: 8px 16px; }
  @media (max-width: 640px) {
    .th { display: none; }
    .tr { grid-template-columns: auto 1fr; border-top: none; }
    .tr + .tr { border-top: 1px solid var(--border); }
    .server { grid-column: 1 / -1; }
    .row-actions { grid-column: 1 / -1; justify-content: flex-end; }
  }
  .server { display: grid; min-width: 0; word-break: break-all; }
  .row-actions { display: flex; gap: 4px; }
  .danger { color: var(--danger); }
  .empty { display: flex; align-items: center; gap: 10px; padding: 20px; color: var(--text-2); }
  .empty :global(svg) { color: var(--success); }
</style>
