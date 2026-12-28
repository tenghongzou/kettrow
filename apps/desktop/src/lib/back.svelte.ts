// Android 返回鍵：先關最上層的對話框，再回首頁，最後才把 App 退到背景。
import { onBackButtonPress } from "@tauri-apps/api/app";
import { invoke } from "@tauri-apps/api/core";

type Handler = () => void;
const stack: Handler[] = [];

/** 對話框開啟時註冊（handler 是關閉動作），回傳取消註冊的函式。 */
export function pushBack(h: Handler): () => void {
  stack.push(h);
  return () => {
    const i = stack.lastIndexOf(h);
    if (i >= 0) stack.splice(i, 1);
  };
}

/** 在 App 啟動時呼叫一次；goHome 回傳 false 代表已經在首頁。 */
export async function installBackHandler(goHome: () => boolean) {
  if (!/Android/i.test(navigator.userAgent)) return;
  await onBackButtonPress(() => {
    const top = stack[stack.length - 1];
    if (top) top();
    else if (!goHome()) invoke("move_to_back").catch(() => {});
  });
}
