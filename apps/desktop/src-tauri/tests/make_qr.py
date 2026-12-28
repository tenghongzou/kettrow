"""產生 QR 解析測試圖：uv run --with segno --with pillow python tests/make_qr.py
模擬電信商信件截圖：QR 放在有文字雜訊的白底大圖中間。"""
import io
import segno
from PIL import Image, ImageDraw

buf = io.BytesIO()
segno.make("LPA:1$smdp.example.com$TEST-MATCHING-ID", error="m").save(buf, kind="png", scale=6, border=4)
qr = Image.open(buf).convert("RGB")
canvas = Image.new("RGB", (900, 700), "white")
d = ImageDraw.Draw(canvas)
for i in range(12):
    d.text((30, 20 + i * 14), "Your eSIM is ready. Scan the code below with your device. " * 2, fill=(90, 90, 90))
canvas.paste(qr, ((900 - qr.width) // 2, 260))
canvas.save("tests/qr-lpa.png", optimize=True)
print("tests/qr-lpa.png", canvas.size)
