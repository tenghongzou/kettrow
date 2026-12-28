"""產生 THIRD-PARTY-NOTICES.md：列出 Android 版連結的 Rust 套件與授權全文。

用法：python tools/release/notices.py > THIRD-PARTY-NOTICES.md
"""
import collections, json, pathlib, subprocess, sys

sys.stdout.reconfigure(encoding="utf-8", newline="\n")
meta = json.loads(subprocess.run(
    ["cargo", "metadata", "--format-version", "1", "--locked",
     "--filter-platform", "aarch64-linux-android"],
    check=True, capture_output=True).stdout)
ours = set(meta["workspace_members"])
pkgs = sorted((p for p in meta["packages"] if p["id"] not in ours),
              key=lambda p: (p["name"], p["version"]))
texts = collections.defaultdict(list)
print("# 第三方元件授權 / Third-party notices\n")
print("由 `tools/release/notices.py` 產生。Rust 清單含建置期套件，因此可能多於實際連結的元件。\n")
print("## Android 與前端元件\n")
print("""| 元件 | 授權 |
|---|---|
| AndroidX（含 CameraX）、Material Components、Kotlin | Apache-2.0 |
| Google ML Kit 條碼掃描 | [ML Kit 服務條款](https://developers.google.com/ml-kit/terms) |
| Tauri（@tauri-apps/api、plugin-barcode-scanner） | Apache-2.0 OR MIT |
| Svelte | MIT |
""")
print("## Rust 套件\n\n| 套件 | 版本 | 授權 | 原始碼 |\n|---|---|---|---|")
for p in pkgs:
    print(f"| {p['name']} | {p['version']} | {p['license'] or '見全文'} | {p['repository'] or ''} |")
    root = pathlib.Path(p["manifest_path"]).parent
    for f in sorted(root.iterdir()):
        if f.is_file() and f.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE")):
            t = "\n".join(l.rstrip() for l in f.read_text("utf-8", "replace").splitlines()).strip()
            if t and f"{p['name']} {p['version']}" not in texts[t]:
                texts[t].append(f"{p['name']} {p['version']}")
print("\n## 授權全文\n")
for t, names in texts.items():
    print(f"### {', '.join(names)}\n\n~~~~text\n{t}\n~~~~\n")
