"""最小的測試用 eIM：以 SGP.32 ASN.1（asn1tools）解碼 IPAd 送來的每個 ESipa 訊息，
依序派出套件，並確認 eUICC 套件結果。只用於互通測試，不驗證簽章。

    uv run --with asn1tools python tools/sgp32/mini_eim.py <asn1 目錄> [port] [rollback]

加上 rollback：第一個套件允許回滾，且第一次回報直接切斷連線（模擬新門號不通）
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

import asn1tools

asn1_dir = sys.argv[1]
port = int(sys.argv[2]) if len(sys.argv) > 2 else 8765
drop_result = [len(sys.argv) > 3 and sys.argv[3] == "rollback"]
files = ["PEStub.asn1", "PKIX1Explicit88.asn1", "PKIX1Implicit88.asn1", "RSPDefinitions.asn1", "SGP32Definitions.asn1"]
spec = asn1tools.compile_files([os.path.join(asn1_dir, f) for f in files], "der")


def iccid(s):
    s = s + "F" * (20 - len(s))
    return bytes(int(s[i + 1] + s[i], 16) for i in range(0, 20, 2))


counter = [0]


def psmo(items):
    counter[0] += 1
    return ("euiccPackageRequest", {
        "euiccPackageSigned": {"eimId": "eim1", "eidValue": b"\x89" * 16, "counterValue": counter[0],
                               "transactionId": b"\x7a" * 16, "euiccPackage": ("psmoList", items)},
        "eimSignature": b"\x51" * 64})


queue = [
    psmo([("enable", {"iccid": iccid("8988600000000000002")})]),
    psmo([("listProfileInfo", {})]),
    ("ipaEuiccDataRequest", {"tagList": bytes.fromhex("80A8A9")}),
]
if drop_result[0]:
    queue = [psmo([("enable", {"iccid": iccid("8988600000000000002"), "rollbackFlag": None})])]
log = []


def show(v):
    return json.dumps(v, default=lambda o: o.hex() if isinstance(o, bytes) else str(o), ensure_ascii=False)


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        assert self.path == "/gsma/rsp2/asn1", self.path
        assert self.headers["Content-Type"] == "application/x-gsma-rsp-asn1", self.headers["Content-Type"]
        # 與 onomondo-eim 相同：X-Admin-Protocol 不是 v2.1.0 就拒絕
        if self.headers["X-Admin-Protocol"] != "gsma/rsp/v2.1.0":
            print("拒絕：X-Admin-Protocol =", self.headers["X-Admin-Protocol"], flush=True)
            self.send_response(400)
            self.end_headers()
            return
        assert self.headers["User-Agent"] == "gsma-rsp-ipad", self.headers["User-Agent"]
        body = self.rfile.read(int(self.headers["Content-Length"]))
        kind, msg = spec.decode("EsipaMessageFromIpaToEim", body)  # 解不開會拋例外 → 500
        print("IPA →", kind, show(msg), flush=True)
        log.append(kind)
        if kind == "provideEimPackageResult" and drop_result[0]:
            drop_result[0] = False
            print("切斷連線", flush=True)
            self.close_connection = True
            return
        if kind == "getEimPackageRequest":
            resp = spec.encode("GetEimPackageResponse", queue.pop(0) if queue else ("eimPackageError", 1))
        elif kind == "provideEimPackageResult":
            acks = []
            if msg[0] == "euiccPackageResult" and msg[1][0] == "euiccPackageResultSigned":
                acks = [msg[1][1]["euiccPackageResultDataSigned"]["seqNumber"]]
            resp = spec.encode("ProvideEimPackageResultResponse", {"eimAcknowledgements": acks})
        else:
            self.send_response(400)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/x-gsma-rsp-asn1")
        self.send_header("X-Admin-Protocol", "gsma/rsp/v2.1.0")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

    def log_message(self, *a):
        pass


print(f"mini eIM on http://127.0.0.1:{port}", flush=True)
HTTPServer(("127.0.0.1", port), H).serve_forever()
