"""Verify every manifested source byte in the self-contained campaign archive."""
import json
import hashlib
from pathlib import Path
HERE=Path(__file__).resolve().parent
d=json.loads((HERE/"bundle.json").read_text())
assert set(d["manifest"])==set(d["files"])
for name,s in d["files"].items():
    assert Path(name).name==name and name!="bundle.json"
    b=s.encode("utf-8")
    assert hashlib.sha256(b).hexdigest()==d["manifest"][name]["sha256"]
    assert len(b)==d["manifest"][name]["bytes"]
    assert b==(HERE/name).read_bytes(),name
print("verified",len(d["files"]),"campaign-04 source members")
