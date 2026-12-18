"""Verify the two-part C07 review bundle and execute its bounded replay."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
ZIP_SHA="cdafda3d16d74227730d2dbd11d51eb3b3014a88688b36238777d8c0167be69d"
NATIVE_SHA="18537602cfba9178a79be271dedc9421902561bdac3b35fcede226a283e3db96"
def sha(b): return hashlib.sha256(b).hexdigest()
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--real",type=Path)
    args=p.parse_args()
    zpath=HERE/"review-replay.zip"
    npath=HERE/"native-hosted.zip"
    assert sha(zpath.read_bytes())==ZIP_SHA
    assert sha(npath.read_bytes())==NATIVE_SHA
    with tempfile.TemporaryDirectory() as tmp:
        tmp=Path(tmp)
        with zipfile.ZipFile(zpath) as z:
            manifest=json.loads(z.read("MANIFEST.json"))
            names=set(manifest["files"])|{"MANIFEST.json"}
            assert len(z.namelist())==len(names) and set(z.namelist())==names
            for name in names:
                assert Path(name).name==name
                data=z.read(name)
                if name!="MANIFEST.json":
                    expected=manifest["files"][name]
                    assert len(data)==expected["bytes"] and sha(data)==expected["sha256"]
                (tmp/name).write_bytes(data)
            assert manifest["external"]["native-hosted.zip"]=={"bytes":npath.stat().st_size,"sha256":NATIVE_SHA}
        shutil.copyfile(npath,tmp/"native-hosted.zip")
        subprocess.run([sys.executable,"-B",str(tmp/"audit.py"),"--check"],check=True,timeout=30)
        got=subprocess.check_output([sys.executable,"-B",str(tmp/"authority_model.py")],timeout=30)
        assert got==(tmp/"model.json").read_bytes()
        print("44 typed authority checks matched; proposed host model only",flush=True)
        if args.real:
            subprocess.run([sys.executable,"-B",str(tmp/"real_reference.py"),str(ROOT),str(args.real.resolve())],check=True,timeout=180)
if __name__=="__main__": main()
