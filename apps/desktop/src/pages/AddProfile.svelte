<script lang="ts">
  import Icon from "../lib/Icon.svelte";
  import Modal from "../lib/Modal.svelte";
  import { decodeQr, isMobile, lpaApps, openLpaApp, parseActivationCode, run, RlpaError, type LpaApp } from "../lib/api";
  import { toast } from "../lib/toast.svelte";
  import { t } from "../lib/i18n.svelte";
  import { errorText, groupDigits } from "../lib/util";
  import type { DownloadResult, Profile, RlpaEvent } from "../lib/types";

  let {
    initialCode = "",
    denied = false,
    onclose,
    ondone,
  }: { initialCode?: string; denied?: boolean; onclose: () => void; ondone: () => void } = $props();

  type Phase = "input" | "running" | "done" | "failed";
  let phase = $state<Phase>("input");

  // svelte-ignore state_referenced_locally
  let code = $state(initialCode);
  let manual = $state(false);
  let smdp = $state("");
  let matchingId = $state("");
  let cc = $state("");

  let decoding = $state(false);
  let qrError = $state<string | null>(null);
  let dragOver = $state(false);
  let fileInput = $state<HTMLInputElement>();

  let steps = $state<string[]>([]);
  let meta = $state<Profile | null>(null);
  let result = $state<DownloadResult | null>(null);
  let failure = $state<string | null>(null);
  let failureCode = $state<string | undefined>(undefined);

  // 手機上能處理 LPA: 啟用碼的其他 App；卡片不允許本 App 存取時可以轉交
  let apps = $state<LpaApp[]>([]);
  $effect(() => {
    if (isMobile) lpaApps().then((a) => (apps = a), () => (apps = []));
  });

  const parsed = $derived(code.trim() ? parseActivationCode(code) : null);
  const codeInvalid = $derived(!manual && code.trim() !== "" && parsed === null);
  /** 要轉交的啟用碼（確認碼不轉交，由對方 App 詢問） */
  const handOffCode = $derived(
    manual
      ? smdp.trim() ? `1$${smdp.trim()}$${matchingId.trim()}` : null
      : parsed ? code.trim() : null,
  );
  const ccNeeded = $derived(manual ? cc.trim() !== "" : !!parsed?.confirmationRequired);

  async function handOff(app: LpaApp) {
    if (!handOffCode) return;
    try {
      await openLpaApp(app.pkg, handOffCode);
      toast("info", t("add.handedOff", { app: app.name }));
      onclose();
    } catch (e) {
      toast("error", errorText(e));
    }
  }

  const canSubmit = $derived(manual ? smdp.trim() !== "" : parsed !== null && (!parsed.confirmationRequired || cc.trim() !== ""));

  async function readImage(file: Blob) {
    decoding = true;
    qrError = null;
    try {
      const found = await decodeQr(file);
      const lpa = found.find((s) => /^LPA:/i.test(s));
      if (lpa) {
        code = lpa;
        manual = false;
      } else if (found.length) {
        qrError = t("add.notLpa", { text: found[0].slice(0, 80) });
      } else {
        qrError = t("add.noQr");
      }
    } catch (e) {
      qrError = errorText(e);
    } finally {
      decoding = false;
    }
  }

  /** 手機：開相機掃 QR（Tauri barcode-scanner 外掛） */
  async function scanCamera() {
    qrError = null;
    try {
      const bs = await import("@tauri-apps/plugin-barcode-scanner");
      let perm = await bs.checkPermissions();
      if (perm !== "granted") perm = await bs.requestPermissions();
      if (perm !== "granted") return;
      const r = await bs.scan({ windowed: false, formats: [bs.Format.QRCode] });
      if (/^LPA:/i.test(r.content)) {
        code = r.content.trim();
        manual = false;
      } else {
        qrError = t("add.notLpa", { text: r.content.slice(0, 80) });
      }
    } catch (e) {
      // 使用者取消掃描時不顯示錯誤
      const m = errorText(e);
      if (!/cancel/i.test(m)) qrError = m;
    }
  }

  function onpaste(e: ClipboardEvent) {
    if (phase !== "input") return;
    const item = [...(e.clipboardData?.items ?? [])].find((i) => i.kind === "file" && i.type.startsWith("image/"));
    const file = item?.getAsFile();
    if (file) {
      e.preventDefault();
      readImage(file);
    }
  }

  function ondrop(e: DragEvent) {
    e.preventDefault();
    dragOver = false;
    const file = [...(e.dataTransfer?.files ?? [])].find((f) => f.type.startsWith("image/"));
    if (file) readImage(file);
  }

  async function submit() {
    phase = "running";
    steps = [];
    meta = null;
    failure = null;
    failureCode = undefined;
    const onEvent = (ev: RlpaEvent) => {
      if (ev.type === "step") steps.push(ev.message);
      else meta = ev.profile;
    };
    try {
      result = await run<DownloadResult>(
        manual
          ? { cmd: "profile.download", smdp: smdp.trim(), matching_id: matchingId.trim() || undefined, confirmation_code: cc.trim() || undefined }
          : { cmd: "profile.download", activation_code: code.trim(), confirmation_code: cc.trim() || undefined },
        onEvent,
      );
      phase = "done";
      ondone();
    } catch (e) {
      failure = errorText(e);
      failureCode = e instanceof RlpaError ? e.code : undefined;
      if (failureCode === "access_denied") denied = true;
      phase = "failed";
    }
  }

  const installed = $derived(result?.profile ?? meta);
</script>

<svelte:window {onpaste} />

{#snippet deniedNotice()}
  {#if apps.length}
    <div class="notice warning">
      <Icon name="alert" />
      <div>
        <p>{t("add.handOffDenied")}</p>
        <div class="handoff">
          {#each apps as app (app.pkg)}
            <button class="small primary" disabled={!handOffCode} onclick={() => handOff(app)}>{app.name}</button>
          {/each}
        </div>
        {#if ccNeeded}<small>{t("add.handOffCc")}</small>{/if}
      </div>
    </div>
  {:else}
    <div class="notice warning"><Icon name="alert" /><p>{t("add.handOffNone")}</p></div>
  {/if}
{/snippet}

<Modal title={t("add.title")} {onclose} closable={phase !== "running"} width={540}>
  {#if phase === "input"}
    {#if denied && isMobile}{@render deniedNotice()}{/if}
    {#if !manual}
      <label class="field">
        <span>{t("add.codeLabel")}</span>
        <textarea rows="2" bind:value={code} placeholder={t("add.codePlaceholder")} spellcheck="false"></textarea>
      </label>
      {#if parsed}
        <p class="parsed"><Icon name="check" size={15} />{t("add.parsed", { smdp: parsed.smdp })}</p>
      {:else if codeInvalid}
        <p class="bad">{t("add.invalid")}</p>
      {/if}

      <!-- svelte-ignore a11y_no_static_element_interactions -->
      <div class="drop" class:over={dragOver}
        ondragover={(e) => { e.preventDefault(); dragOver = true; }}
        ondragleave={() => (dragOver = false)} {ondrop}>
        {#if decoding}
          <span class="spinner"></span><span>{t("add.decoding")}</span>
        {:else}
          <Icon name="image" size={22} />
          <span class="muted">{isMobile ? t("add.dropMobile") : t("add.drop")}</span>
          <div class="drop-actions">
            {#if isMobile}
              <button class="small primary" onclick={scanCamera}>{t("add.scan")}</button>
            {/if}
            <button class="small" onclick={() => fileInput?.click()}>{t("add.chooseImage")}</button>
          </div>
        {/if}
        <input bind:this={fileInput} type="file" accept="image/*" hidden
          onchange={(e) => { const f = e.currentTarget.files?.[0]; if (f) readImage(f); e.currentTarget.value = ""; }} />
      </div>
      {#if qrError}<p class="bad selectable">{qrError}</p>{/if}
    {:else}
      <label class="field"><span>{t("add.smdp")}</span>
        <input type="text" bind:value={smdp} placeholder="smdp.example.com" spellcheck="false" /></label>
      <label class="field"><span>{t("add.matchingId")}</span>
        <input type="text" bind:value={matchingId} spellcheck="false" /></label>
    {/if}

    {#if manual || parsed?.confirmationRequired}
      <label class="field">
        <span>{t("add.cc")}</span>
        <input type="text" bind:value={cc} autocomplete="off" spellcheck="false" />
        {#if parsed?.confirmationRequired && !manual}<small class="subtle">{t("add.ccRequired")}</small>{/if}
      </label>
    {/if}

    <button class="link" onclick={() => (manual = !manual)}>
      {manual ? t("add.codeLabel") : t("add.advanced")}
    </button>

    {#if apps.length && handOffCode && !denied}
      <div class="handoff">
        <span class="subtle">{t("add.handOff")}</span>
        {#each apps as app (app.pkg)}
          <button class="small" onclick={() => handOff(app)}>{app.name}</button>
        {/each}
      </div>
    {/if}
  {:else}
    {#if installed}
      <div class="meta card">
        <div class="meta-icon"><Icon name="sim" size={22} /></div>
        <div>
          <div class="meta-name">{installed.profile_name || installed.service_provider_name || "—"}</div>
          <div class="subtle">
            {#if installed.service_provider_name}{installed.service_provider_name} · {/if}
            <span class="mono">{groupDigits(installed.iccid)}</span>
          </div>
        </div>
      </div>
    {/if}

    <ol class="steps">
      {#each steps as s, i}
        {@const current = phase === "running" && i === steps.length - 1}
        {@const failedHere = phase === "failed" && i === steps.length - 1}
        <li class:current class:failed={failedHere}>
          <span class="mark">
            {#if current}<span class="spinner"></span>
            {:else if failedHere}<Icon name="x" size={14} />
            {:else}<Icon name="check" size={14} />{/if}
          </span>
          {s}
        </li>
      {/each}
    </ol>

    {#if phase === "running"}
      <p class="subtle">{t("add.downloading")}</p>
    {:else if phase === "done"}
      <div class="notice success"><Icon name="check" /><div><b>{t("add.success")}</b><p>{t("add.successHint")}</p></div></div>
      {#if result && result.notification_seq !== null && !result.notification_sent}
        <div class="notice warning"><Icon name="alert" /><p>{t("add.notifPending")}</p></div>
      {/if}
    {:else if phase === "failed"}
      <div class="notice error"><Icon name="alert" /><div><b>{t("add.failed")}</b><p class="selectable">{failure}</p></div></div>
      {#if failureCode === "access_denied" && isMobile}{@render deniedNotice()}{/if}
    {/if}
  {/if}

  {#snippet footer()}
    {#if phase === "input"}
      <button onclick={onclose}>{t("common.cancel")}</button>
      <!-- 卡片拒絕本 App 時下載一定失敗，只留轉交 -->
      {#if !(denied && isMobile)}
        <button class="primary" disabled={!canSubmit || decoding} onclick={submit}>{t("add.download")}</button>
      {/if}
    {:else if phase === "failed"}
      <button onclick={onclose}>{t("common.close")}</button>
      <button class="primary" onclick={() => (phase = "input")}>{t("common.retry")}</button>
    {:else if phase === "done"}
      <button class="primary" onclick={onclose}>{t("common.done")}</button>
    {:else}
      <button disabled aria-label={t("add.downloading")}><span class="spinner"></span></button>
    {/if}
  {/snippet}
</Modal>

<style>
  .parsed { display: flex; align-items: center; gap: 6px; color: var(--accent); font-size: 13px; margin-top: -6px; }
  .bad { color: var(--danger); font-size: 13px; margin-top: -6px; word-break: break-word; }
  .drop {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 8px;
    padding: 20px;
    border: 1.5px dashed var(--border);
    border-radius: var(--radius);
    color: var(--text-3);
    text-align: center;
    font-size: 13px;
    transition: border-color 0.12s, background 0.12s;
  }
  .drop-actions { display: flex; gap: 8px; }
  .drop.over { border-color: var(--accent); background: var(--accent-soft); }
  .link { border: none; background: none; height: auto; padding: 0; color: var(--accent); justify-self: start; font-size: 13px; }
  .link:hover:not(:disabled) { background: none; text-decoration: underline; }
  .handoff { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; font-size: 13px; margin-top: 6px; }
  .meta { display: flex; align-items: center; gap: 12px; padding: 12px 14px; }
  .meta-icon { width: 40px; height: 40px; border-radius: 10px; display: grid; place-items: center; background: var(--accent-soft); color: var(--accent); }
  .meta-name { font-weight: 600; }
  .steps { list-style: none; padding: 0; margin: 0; display: grid; gap: 9px; }
  .steps li { display: flex; align-items: center; gap: 10px; color: var(--text-2); }
  .steps li.current { color: var(--text); font-weight: 500; }
  .steps li.failed { color: var(--danger); }
  .mark { width: 22px; height: 22px; border-radius: 50%; display: grid; place-items: center; background: var(--accent-soft); color: var(--accent); flex: none; }
  .current .mark { background: transparent; }
  .failed .mark { background: var(--danger-soft); color: var(--danger); }
  .notice.success { background: var(--accent-soft); color: var(--accent); }
  .notice b { display: block; margin-bottom: 2px; }
  .notice p { word-break: break-word; }
</style>
