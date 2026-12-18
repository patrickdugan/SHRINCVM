"""Verify the frozen C08 hosted receipt, and optionally a fresh exact replay."""
import hashlib
import json
import sys
import zipfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
ZIP_HASH="9dd6fc0e09967f69bbd70869dfcda6a077faeadac0e0698884a2615378e4d42f"
RECEIPT_HASH="925190e2890ce52743a8082a5e193c99650ec1ea3e27daca93b68a56377f8c6d"
def sha(b): return hashlib.sha256(b).hexdigest()
raw=(HERE/"hosted-receipt.zip").read_bytes()
assert sha(raw)==ZIP_HASH
with zipfile.ZipFile(HERE/"hosted-receipt.zip") as z:
    assert z.namelist()==["receipt.json"]
    receipt=z.read("receipt.json")
assert sha(receipt)==RECEIPT_HASH
if len(sys.argv)>1:
    assert Path(sys.argv[1]).read_bytes()==receipt, "regenerated receipt differs"
d=json.loads(receipt)
assert d["status"]=="PASS_SHA_COMPONENT_HOST_COMPOSITION"
assert len(d["positives"])==6 and all(x["accepted"] for x in d["positives"])
assert len(d["negatives"])==48 and not any(x["accepted"] for x in d["negatives"])
assert sum(x["gate_evaluated_blocks"] for x in d["positives"])==8109
assert sum(x["gate_evaluated_blocks"] for x in d["negatives"])==2847
for x in d["positives"]:
    n=x["compression_blocks"]
    assert x["gate_evaluated_blocks"]==n
    assert sum(c["blocks"] for c in x["calls"])==n
    assert x["xor_gates"]==156928*n and x["and_gates"]==217344*n
assert d["qualification"]["full_boolean_verifier"] is False
assert d["qualification"]["consensus_enforcement"] is False
print("C08 archived receipt verified", RECEIPT_HASH)
