"""檢查 APK 內沒有指定字串（例如使用者名稱），找到就以錯誤結束。

用法：python tools/release/check_apk.py <APK> <字串>...
"""
import sys, zipfile

apk, *words = sys.argv[1:]
if not words or not all(words):
    sys.exit("請指定要檢查的字串")
bad = 0
with zipfile.ZipFile(apk) as z:
    names = z.namelist()
    for n in names:
        data = z.read(n).lower()
        for w in words:
            hits = sum(data.count(w.lower().encode(e)) for e in ("utf-8", "utf-16-le"))
            if hits:
                bad += hits
                print(f"{apk}: {n} 含有 {w!r} {hits} 處")
print(f"{apk}: 檢查 {len(names)} 個檔案，找到 {bad} 處")
sys.exit(bool(bad))
