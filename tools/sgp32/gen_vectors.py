"""用 GSMA SGP.32 ASN.1 定義（asn1tools 編譯）產生 ESipa／eUICC 套件的標準編碼，
輸出 crates/rlpa-core/tests/data/sgp32_vectors.rs（sgp32 單元測試以 include! 讀入），確認 rlpa 的手寫編解碼與規格一致。

用法（ASN.1 檔取自 onomondo-eim 的 asn1/ 目錄，見 README.md 的修補說明）：
    uv run --with asn1tools python tools/sgp32/gen_vectors.py <asn1 目錄> crates/rlpa-core/tests/data/sgp32_vectors.rs
"""
import os
import sys

import asn1tools

asn1_dir, out_path = sys.argv[1], sys.argv[2]
files = ["PEStub.asn1", "PKIX1Explicit88.asn1", "PKIX1Implicit88.asn1", "RSPDefinitions.asn1", "SGP32Definitions.asn1"]
spec = asn1tools.compile_files([os.path.join(asn1_dir, f) for f in files], "der")


def iccid(s: str) -> bytes:
    s = s + "F" * (20 - len(s))
    return bytes(int(s[i + 1] + s[i], 16) for i in range(0, 20, 2))


EID = b"\x89" * 16
TID = b"\x7a" * 16
SPKI = spec.encode("SubjectPublicKeyInfo", {
    "algorithm": {"algorithm": "1.2.840.10045.2.1", "parameters": bytes.fromhex("06082a8648ce3d030107")},
    "subjectPublicKey": (b"\x04" + bytes(range(64)), 520),
})
EIM_CFG = {
    "eimId": "eim1",
    "eimFqdn": "eim.example.com",
    "eimIdType": 2,
    "counterValue": 1,
    "eimPublicKeyData": ("eimPublicKey", spec.decode("SubjectPublicKeyInfo", SPKI)),
    "eimSupportedProtocol": (b"\x80", 1),
}
UP = lambda m: spec.encode("EsipaMessageFromIpaToEim", m)  # IPA → eIM
DOWN = lambda m: spec.encode("EsipaMessageFromEimToIpa", m)  # eIM → IPA


def psmo_package(psmos, counter=5):
    return spec.encode("EuiccPackageRequest", {
        "euiccPackageSigned": {"eimId": "eim1", "eidValue": EID, "counterValue": counter,
                               "transactionId": TID, "euiccPackage": psmos},
        "eimSignature": b"\x51" * 64,
    })


v = {}
v["GET_EIM_PACKAGE"] = UP(("getEimPackageRequest", {"eidValue": EID, "notifyStateChange": None}))
v["SPKI"] = SPKI
v["EIM_CONFIG"] = spec.encode("EimConfigurationData", EIM_CFG)
v["PKG_PSMO"] = psmo_package(("psmoList", [
    ("enable", {"iccid": iccid("8988600000000000002"), "rollbackFlag": None}),
    ("listProfileInfo", {}),
    ("delete", {"iccid": iccid("8988600000000000001")}),
]))
v["PKG_ECO"] = psmo_package(("ecoList", [
    ("addEim", EIM_CFG),
    ("deleteEim", {"eimId": "old"}),
    ("listEim", {}),
]))
v["RESP_PKG"] = DOWN(("getEimPackageResponse", ("euiccPackageRequest", spec.decode("EuiccPackageRequest", v["PKG_PSMO"]))))
v["RESP_NONE"] = DOWN(("getEimPackageResponse", ("eimPackageError", 1)))
v["RESP_TRIGGER_AC"] = DOWN(("getEimPackageResponse", ("profileDownloadTriggerRequest", {
    "profileDownloadData": ("activationCode", "LPA:1$smdp.example.com$M1"), "eimTransactionId": b"\x7b" * 16})))
v["RESP_TRIGGER_SMDS"] = DOWN(("getEimPackageResponse", ("profileDownloadTriggerRequest", {
    "profileDownloadData": ("contactSmds", {"smdsAddress": "ds.example.com"})})))
v["RESP_TRIGGER_DP"] = DOWN(("getEimPackageResponse", ("profileDownloadTriggerRequest", {
    "profileDownloadData": ("contactDefaultSmdp", None)})))
v["RESP_IPA_DATA"] = DOWN(("getEimPackageResponse", ("ipaEuiccDataRequest", {
    "tagList": bytes.fromhex("80a8"), "searchCriteria": ("euiccPackageResults", None)})))
v["PROVIDE_EPR"] = UP(("provideEimPackageResult", ("euiccPackageResult", ("euiccPackageResultSigned", {
    "euiccPackageResultDataSigned": {
        "eimId": "eim1", "counterValue": 5, "transactionId": TID, "seqNumber": 12,
        "euiccResult": [
            ("enableResult", 0),
            ("deleteResult", 2),
            ("listProfileInfoResult", ("profileInfoListOk", [
                {"iccid": iccid("8988600000000000002"), "profileState": 1, "profileName": "P2"}])),
            ("listEimResult", ("eimIdList", [{"eimId": "eim1", "eimIdType": 2}])),
            ("addEimResult", ("addEimResultCode", 0)),
            ("processingTerminated", 3),
        ]},
    "euiccSignEPR": b"\xee" * 64}))))
v["PROVIDE_EPE"] = UP(("provideEimPackageResult", ("euiccPackageResult", ("euiccPackageErrorSigned", {
    "euiccPackageErrorDataSigned": {"eimId": "eim1", "counterValue": 5, "euiccPackageErrorCode": 4},
    "euiccSignEPE": b"\xee" * 64}))))
v["PROVIDE_DL_ERROR"] = UP(("provideEimPackageResult", ("profileDownloadTriggerResult", {
    "eimTransactionId": b"\x7b" * 16, "profileDownloadTriggerResultData": ("profileDownloadError", {})})))
v["PROVIDE_IPA_DATA"] = UP(("provideEimPackageResult", ("ipaEuiccDataResponse", ("ipaEuiccData", {
    "defaultSmdpAddress": "default.example.com",
    "ipaCapabilities": {"ipaFeatures": (b"\x80", 1), "ipaSupportedProtocols": (b"\x80", 1)}}))))
v["PROVIDE_ERROR"] = UP(("provideEimPackageResult", ("eimPackageError", 2)))
v["PROVIDE_RESP"] = DOWN(("provideEimPackageResultResponse", {"eimAcknowledgements": [12, 13]}))
v["PROVIDE_RESP_EMPTY"] = DOWN(("provideEimPackageResultResponse", {}))

with open(out_path, "w", encoding="utf-8", newline="\n") as f:
    f.write("// 由 tools/sgp32/gen_vectors.py 以 SGP.32 ASN.1（asn1tools）產生的標準編碼，請勿手改。\n\n")
    for k, b in v.items():
        f.write(f'pub const {k}: &str = "{b.hex().upper()}";\n')
print(len(v), "vectors")
