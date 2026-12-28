<script lang="ts">
  import type { Snippet } from "svelte";
  import Icon from "./Icon.svelte";
  import { pushBack } from "./back.svelte";

  let {
    title,
    onclose,
    closable = true,
    width = 460,
    children,
    footer,
  }: {
    title: string;
    onclose: () => void;
    closable?: boolean;
    width?: number;
    children: Snippet;
    footer?: Snippet;
  } = $props();

  // Android 返回鍵關閉對話框（下載中等不可關閉時忽略）
  $effect(() => pushBack(() => closable && onclose()));

  function onkeydown(e: KeyboardEvent) {
    if (e.key === "Escape" && closable) onclose();
  }
</script>

<svelte:window {onkeydown} />

<!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
<div class="backdrop" onclick={(e) => e.target === e.currentTarget && closable && onclose()}>
  <div class="modal card" style:width="{width}px" role="dialog" aria-modal="true" aria-label={title}>
    <header>
      <h2>{title}</h2>
      {#if closable}
        <button class="ghost icon" onclick={onclose} aria-label="close"><Icon name="x" /></button>
      {/if}
    </header>
    <div class="body">{@render children()}</div>
    {#if footer}<footer>{@render footer()}</footer>{/if}
  </div>
</div>

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    background: rgb(10 14 16 / 0.45);
    display: grid;
    place-items: center;
    z-index: 50;
    animation: fade 0.12s ease-out;
  }
  .modal {
    max-width: calc(100vw - 48px);
    max-height: calc(100vh - 48px);
    display: flex;
    flex-direction: column;
    box-shadow: var(--shadow-lg);
    animation: pop 0.14s ease-out;
  }
  header { display: flex; align-items: center; padding: 18px 20px 4px; }
  header h2 { flex: 1; margin: 0; font-size: 16px; }
  .body { padding: 12px 20px 20px; overflow: auto; display: grid; gap: 14px; }
  footer { display: flex; justify-content: flex-end; gap: 8px; padding: 14px 20px; border-top: 1px solid var(--border); }
  /* 手機：從底部滑出的面板 */
  @media (max-width: 640px) {
    .backdrop { place-items: end stretch; }
    .modal { width: 100% !important; max-width: 100%; max-height: 92vh; border-radius: 16px 16px 0 0; border-bottom: none; }
    footer { padding-bottom: calc(14px + env(safe-area-inset-bottom)); }
    footer :global(button) { flex: 1; }
  }
  @keyframes fade { from { opacity: 0; } }
  @keyframes pop { from { opacity: 0; transform: translateY(6px) scale(0.98); } }
</style>
