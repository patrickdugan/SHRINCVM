"""C08: instrument the byte-pinned upstream verifier with a real Boolean SHA component.

Host parser, chain scheduling, addressing, index selection and equality remain host
operations. The resulting counts measure the SHA component and executed hash path.
"""
import argparse
import hashlib
import json
import sys
import time
import zipfile
from collections import Counter
from pathlib import Path
from circuit import GateSHA, XOR_PER_BLOCK, AND_PER_BLOCK, selftest

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
sys.path.insert(0,str(ROOT/"src"))
BASE="b038776ed6a3d70688940fc1430e387004becc45"
CLAIM=b"SHRINCVM:claim:v2"
RECOVERY=b"SHRINCVM:recovery:v2"
SEEDED={"F","H","T_sf","T_sl","T_k","H_grind"}
def sha(b): return hashlib.sha256(b).hexdigest()
def blocks(n): return (n+72)//64
def flip(b,i): return b[:i]+bytes([b[i]^1])+b[i+1:]

def shape(m,s,c,k,allow_fallback):
    if len(k)!=48 or (c,len(m)) not in ((CLAIM,264),(RECOVERY,172)):
        return False
    if len(s)==564 and s[0]==253 and s[17]<4:
        return True
    return allow_fallback and len(s)==5777 and s[0]==255

def verify(ref,m,s,c,k,allow=True,gate=True,restrict=True):
    counter=Counter()
    evaluator=GateSHA()
    original=ref.sha256
    def counted(message):
        data=bytes(message)
        caller=sys._getframe(1).f_code.co_name
        counter[(caller,len(data))]+=1
        oracle=hashlib.sha256(data).digest()
        if gate:
            result=evaluator.digest(data)
            assert result==oracle, (caller,len(data))
            return result
        return oracle
    try:
        ref.sha256=counted
        accepted=bool((not restrict or shape(m,s,c,k,allow)) and ref.shrincs_verify(m,s,c,k))
    finally:
        ref.sha256=original
    calls=[{"function":f,"input_bytes":n,"calls":v,"blocks":v*blocks(n)} for (f,n),v in sorted(counter.items())]
    total=sum(x["blocks"] for x in calls)
    seeded=sum(x["calls"] for x in calls if x["function"] in SEEDED)
    if gate:
        assert evaluator.blocks==total
        assert evaluator.xors==total*XOR_PER_BLOCK
        assert evaluator.ands==total*AND_PER_BLOCK
    return {"accepted":accepted,"calls":calls,"hash_calls":sum(counter.values()),"compression_blocks":total,
            "gate_evaluated_blocks":evaluator.blocks,"xor_gates":evaluator.xors,"and_gates":evaluator.ands,
            "shared_seed_cached_blocks_projection":total-seeded+(1 if seeded else 0)}

def fixed_envelope(message_len,context_len,stateless):
    if stateless:
        # H_msg_sl inner/outer, 10 FORS leaves, 130 parents, roots, 5 WOTS-TW
        # max 35*15 steps each, 5 compressed WOTS keys and 45 XMSS parents.
        rows=[("H_msg_sl_inner",66+message_len+context_len,1),("H_msg_sl_outer",68,1),
              ("F",102,10+5*35*15),("H",118,130+45),("T_k",246,1),("T_sl",646,5)]
    else:
        # WOTS+C constant sum forces exactly 240 *executed* links on acceptance.
        # Fixed per-chain schedule reserves all 15 slots plus selection logic.
        rows=[("H_msg_sf_inner",75+message_len+context_len,1),("H_msg_sf_outer",73,1),
              ("H_grind",116,1),("F",102,32*15),("T_sf",598,1),("H",118,2)]
    total=sum(blocks(n)*count for _,n,count in rows)
    cached=total-sum(count for f,_,count in rows if f in SEEDED)+1
    return {"uncached_blocks":total,"cached_blocks_projection":cached,
            "sha_only_xor":total*XOR_PER_BLOCK,"sha_only_and":total*AND_PER_BLOCK,
            "excluded":"host parsing, comparisons, selection muxes, checksum, address generation, full relation wiring"}

def main():
    p=argparse.ArgumentParser()
    p.add_argument("vectors",type=Path)
    p.add_argument("output",type=Path)
    p.add_argument("--reference",type=Path,default=ROOT/".deps/shrincs-bip")
    p.add_argument("--fast",action="store_true",help="profiling only; skip gate-evaluation of signature hashes")
    a=p.parse_args()
    start=time.monotonic()
    if sys.platform.startswith("linux"):
        import resource
        resource.setrlimit(resource.RLIMIT_AS,(2**31,2**31))
        resource.setrlimit(resource.RLIMIT_CPU,(600,600))
    from shrincvm.reference import load_reference
    ref,provenance=load_reference(a.reference)
    frozen=json.loads((HERE/"pins.json").read_text())
    if a.vectors.suffix==".zip":
        raw=a.vectors.read_bytes()
        assert sha(raw)==frozen["hosted_artifact_zip_sha256"]
        with zipfile.ZipFile(a.vectors) as z:
            assert z.namelist()==["svm04-real.json"]
            d=json.loads(z.read("svm04-real.json"))
    else:
        d=json.loads(a.vectors.read_text())
    assert d["source"]==provenance and d["public_key"]==frozen["public_key"]
    assert d["checks"]==44 and all(c["expected"]==c["observed"] for c in d["cases"])
    k=bytes.fromhex(d["public_key"])
    positive=[]
    negative=[]
    tests=selftest()
    for v,pin in zip(d["signed_vectors"],frozen["vectors"],strict=True):
        m,s,c=(bytes.fromhex(v[x]) for x in ("message_hex","signature_hex","context_hex"))
        i=v["counter"]
        assert [i,sha(m),sha(s)]==pin and len(k)==48
        assert shape(m,s,c,k,True)
        control=ref.shrincs_verify(m,s,c,k)
        result=verify(ref,m,s,c,k,gate=not a.fast)
        assert control and result["accepted"]
        assert result["compression_blocks"]<=fixed_envelope(len(m),len(c),s[0]==255)["uncached_blocks"]
        if s[0]==253:
            assert sum(x["calls"] for x in result["calls"] if x["function"]=="F")==240
        positive.append({"counter":i,"message_bytes":len(m),"signature_bytes":len(s),"context_bytes":len(c),
                         "component":"stateful" if s[0]==253 else "stateless",
                         "fixed_envelope":fixed_envelope(len(m),len(c),s[0]==255),**result})
        # All cases exercise restricted host admission. A selected mutation in
        # each path also executes the Boolean SHA component all the way to the
        # upstream verifier's normal reject point.
        policy=json.loads(m)
        old=policy["policy"]
        policy["policy"]=("0" if old[0]!="0" else "1")+old[1:]
        changed=json.dumps(policy,sort_keys=True,separators=(",",":")).encode()
        assert len(changed)==len(m) and changed!=m
        cases=[("wrong_marker",m,bytes([254])+s[1:],c,k,True,True),
               ("truncation",m,s[:-1],c,k,True,True),
               ("appended_byte",m,s+b"\0",c,k,True,True),
               ("wrong_context",m,s,flip(c,0),k,True,False),
               ("policy_mutation",changed,s,c,k,True,True),
               ("wrong_key",m,s,c,flip(k,32),True,True),
               ("wrong_key_length",m,s,c,k[:-1],True,True)]
        if s[0]==253:
            cases.append(("out_of_profile_leaf",m,s[:17]+b"\x04"+s[18:],c,k,True,True))
        else:
            cases.append(("fallback_forbidden",m,s,c,k,False,True))
        for name,mm,ss,cc,kk,allow,restrict in cases:
            use_gate=not a.fast and name=="policy_mutation" and i in (0,4)
            neg=verify(ref,mm,ss,cc,kk,allow,gate=use_gate,restrict=restrict)
            assert not neg["accepted"],(i,name)
            negative.append({"counter":i,"id":name,"gate_mode":use_gate,"accepted":False,
                             "hash_calls":neg["hash_calls"],"compression_blocks":neg["compression_blocks"],
                             "gate_evaluated_blocks":neg["gate_evaluated_blocks"]})
    assert len(positive)==6 and len(negative)==48
    report={"campaign":"SHRINCVM-04","baseline_commit":BASE,"source":provenance,
            "status":"PASS_SHA_COMPONENT_HOST_COMPOSITION" if not a.fast else "PASS_PROFILE_ONLY",
            "component_selftest":tests,"positives":positive,"negatives":negative,
            "qualification":{"full_boolean_verifier":False,"sha_component_evaluated":True,
                             "all_positive_hashes_gate_evaluated":not a.fast,"consensus_enforcement":False,
                             "fixed_message_lengths_only":True,"production_qualified":False}}
    a.output.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    metrics={"elapsed_seconds":round(time.monotonic()-start,3)}
    if sys.platform.startswith("linux"):
        metrics["peak_rss_kib"]=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    print(json.dumps({"status":report["status"],"positives":len(positive),"negatives":len(negative),
          "per_vector":[{x:v[x] for x in ("counter","component","compression_blocks","gate_evaluated_blocks","xor_gates","and_gates","shared_seed_cached_blocks_projection","fixed_envelope")} for v in positive],
          "negative_gate_blocks":sum(x["gate_evaluated_blocks"] for x in negative),
          "report_sha256":sha(a.output.read_bytes()),"metrics":metrics},sort_keys=True),flush=True)
if __name__=="__main__": main()
