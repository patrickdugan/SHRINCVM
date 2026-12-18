"use strict";
// All keys, outpoints and witnesses are public synthetic fixtures.
const fs=require("node:fs"),path=require("node:path"),crypto=require("node:crypto");
const hash=a=>crypto.createHash("sha256").update(Buffer.from(a)).digest("hex");
function build(input,hash){
 const hex=a=>a.map(x=>x.toString(16).padStart(2,"0")).join("");
 const unhex=s=>{if(typeof s!=="string"||!/^([0-9a-f]{2})*$/.test(s))throw Error("hex");return s.match(/../g)?.map(x=>parseInt(x,16))||[]};
 const ascii=s=>Array.from(s,c=>c.charCodeAt(0));
 const le=(n,k)=>{n=BigInt(n);return Array.from({length:k},(_,i)=>Number(n>>BigInt(8*i)&255n))};
 const vi=n=>n<253?[n]:n<=65535?[253,...le(n,2)]:[254,...le(n,4)];
 const vec=a=>[...vi(a.length),...a];
 const push=a=>{if(a.length>75)throw Error("small direct push only");return [a.length,...a]};
 const t=input.transcript,checks=[];
 const check=(id,ok)=>{checks.push({id,pass:!!ok});if(!ok)throw Error(id)};
 const pk="0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
 const token=ascii("SHRINCVM03 PUBLIC REGTEST TOKEN");
 const ht=unhex(hash(token));
 const ecc=[...push(unhex(pk)),0xac];
 const hashlock=[0xa8,...push(ht),0x87];
 const timeout=[...push([200,0]),0xb1,0x75,...hashlock];
 const contract=[0x63,...ecc,0x67,...timeout,0x68];
 const drop=n=>[...Array(n).fill(0x75),0x51];
 const scripts={ecc,hashlock,timeout,contract,transport1:drop(1),transport2:drop(2),transport12:drop(12)};
 const funding=102000,fee=funding-t.amount_sat;
 function tx(script,stack,dest=t.destination_script,lock=0,seq=t.sequence,txid=t.funding_txid,vout=t.funding_vout,amount=t.amount_sat){
   const w=[...stack,script],prev=[...unhex(txid)].reverse();
   return hex([...le(2,4),0,1,1,...prev,...le(vout,4),0,...le(seq,4),1,...le(amount,8),...vec(unhex(dest)),...vi(w.length),...w.flatMap(vec),...le(lock,4)]);
 }
 function parse(raw){
   const a=unhex(raw);let i=0; const take=n=>{if(i+n>a.length)throw Error("truncation");const x=a.slice(i,i+n);i+=n;return x};
   const num=n=>take(n).reduceRight((z,b)=>z*256+b,0);const size=()=>{let v=num(1);return v===253?num(2):v===254?num(4):v===255?(()=>{throw Error("large size")})():v};
   if(num(4)!==2||num(1)!==0||num(1)!==1||size()!==1)throw Error("fixture shape");
   const txid=hex(take(32).reverse()),vout=num(4);take(size());const sequence=num(4);
   if(size()!==1)throw Error("fixture output count");const amount=num(8),destination=hex(take(size()));
   const count=size(),stack=[];for(let j=0;j<count;j++)stack.push(hex(take(size())));const locktime=num(4);if(i!==a.length)throw Error("trailing");
   return {txid,vout,sequence,amount,destination,stack,locktime};
 }
 const rows=[];
 function add(id,s,stack,dest,lock=0,seq=t.sequence,expect,txid=t.funding_txid){
   const script=scripts[s],raw=tx(script,stack,dest,lock,seq,txid),decoded=parse(raw);
   check("roundtrip:"+id,decoded.txid===txid&&decoded.vout===t.funding_vout&&decoded.sequence===seq&&decoded.amount===t.amount_sat&&decoded.destination===dest&&decoded.locktime===lock&&decoded.stack.join(":")===[...stack,script].map(hex).join(":"));
   rows.push({id,script:s,raw_hex:raw,witness:decoded.stack,expected_scope:expect,locktime:lock,sequence:seq,destination:dest});
 }
 const dest=t.destination_script,other="0014"+"33".repeat(20),chunk=n=>Array(n).fill(0x42);
 check("frozen_transcript_digest",hash(unhex(input.encoded_hex))===input.sha256);
 check("canonical_transcript",hex(ascii(JSON.stringify(t)))===input.encoded_hex);
 check("funding_conservation",fee===2000&&funding===t.amount_sat+fee);
 check("deadline_mapping",100+t.deadline===200);
 check("sequence_disables_relative_locktime",(t.sequence>>>31)===1&&t.sequence!==4294967295);
 check("known_sha256",hash(ascii("abc"))==="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
 add("hash_destination_A","hashlock",[token],dest,0,t.sequence,"hash predicate only");
 add("hash_destination_B","hashlock",[token],other,0,t.sequence,"same bearer witness; destination outside predicate");
 add("recovery_destination_A","contract",[token,[]],dest,200,t.sequence,"CLTV + hash predicate only; earliest inclusion height 201");
 add("recovery_destination_B","contract",[token,[]],other,200,t.sequence,"same delayed bearer witness; destination outside predicate");
 add("recovery_early_locktime","contract",[token,[]],dest,199,t.sequence,"CLTV target unmet");
 add("recovery_final_sequence","contract",[token,[]],dest,200,4294967295,"CLTV rejects final sequence");
 const nonuniform="0123456789abcdef".repeat(4);
 add("byte_order_control","hashlock",[token],dest,0,t.sequence,"synthetic outpoint encoding diagnostic",nonuniform);
 for(const n of [80,81,520,521,564,5777]) add("transport_"+n,"transport1",[chunk(n)],dest,0,t.sequence,n<=520?"element-size model permits; P2WSH policy separate":"element-size model rejects");
 add("transport_564_chunked","transport2",[chunk(282),chunk(282)],dest,0,t.sequence,"transport only; no signature verification");
 add("transport_5777_chunked","transport12",[...Array.from({length:11},()=>chunk(520)),chunk(57)],dest,0,t.sequence,"transport only; no signature verification");
 const get=id=>rows.find(x=>x.id===id);
 check("hash_destination_witness_unchanged",get("hash_destination_A").witness.join(":")===get("hash_destination_B").witness.join(":")&&get("hash_destination_A").raw_hex!==get("hash_destination_B").raw_hex);
 check("recovery_destination_witness_unchanged",get("recovery_destination_A").witness.join(":")===get("recovery_destination_B").witness.join(":"));
 check("byte_order_not_palindromic",get("byte_order_control").raw_hex.slice(14,78)===hex(unhex(nonuniform).reverse()));
 check("script_cltv_minimal_height",hex(timeout.slice(0,5))==="02c800b175");
 const eligible=(lock,seq,height)=>lock>=200&&lock<500000000&&seq!==4294967295&&lock<height;
 check("height_200_ineligible",!eligible(200,t.sequence,200));
 check("height_201_eligible",eligible(200,t.sequence,201));
 check("cltv_low_locktime",!eligible(199,t.sequence,201));
 check("cltv_final_sequence",!eligible(200,4294967295,201));
 for(const n of [80,81,520,521,564,5777])check("element:"+n,(get("transport_"+n).witness[0].length/2<=520)===(n<=520));
 check("chunked_564",get("transport_564_chunked").witness.slice(0,-1).reduce((n,x)=>n+x.length/2,0)===564);
 check("chunked_5777",get("transport_5777_chunked").witness.slice(0,-1).reduce((n,x)=>n+x.length/2,0)===5777&&get("transport_5777_chunked").witness.slice(0,-1).every(x=>x.length/2<=520));
 const inventory=[
 {output:"candidate P2WSH",branch:"cooperative",predicate:"OP_IF, fixed secp256k1 public key, OP_CHECKSIG (SIGHASH_ALL fixture)",actor:"funding owner/claimant in toy setup",knowledge:"public synthetic secret scalar 1; transaction",output_binding:"ECC signature for selected ALL hash type; no native SHRINCS requirement",time:"any",consensus:"SegWit v0",gate:"BLOCKED_CONSENSUS_AUTHORITY"},
 {output:"candidate P2WSH",branch:"recovery/timeout",predicate:"OP_ELSE, height 200 CLTV, DROP, SHA256(token) equality",actor:"recovery actor or any holder of bearer token",knowledge:"public synthetic token and script",output_binding:"none in branch",time:"nLockTime >= 200, nonfinal sequence; earliest block 201 for locktime 200",consensus:"SegWit v0 + CLTV",gate:"BLOCKED_CONSENSUS_AUTHORITY"},
 {output:"candidate P2WSH",branch:"challenge/fraud",predicate:"absent",actor:"watcher",knowledge:"campaign-02 trace witness",output_binding:"absent",time:"host deadline only",consensus:"no construction",gate:"BLOCKED_CONSENSUS_AUTHORITY"},
 {output:"ecc comparator P2WSH",branch:"single ECC spend",predicate:"fixed pubkey CHECKSIG",actor:"fixture owner",knowledge:"public synthetic key",output_binding:"SIGHASH_ALL in intended native test",time:"any",consensus:"SegWit v0",gate:"NATIVE_PENDING"},
 {output:"hashlock comparator P2WSH",branch:"bearer",predicate:"SHA256(token) equality",actor:"any token holder",knowledge:"public token",output_binding:"none",time:"any",consensus:"SegWit v0",gate:"NATIVE_PENDING"},
 {output:"timeout comparator P2WSH",branch:"delayed bearer",predicate:"CLTV and SHA256(token)",actor:"token holder",knowledge:"public token",output_binding:"none",time:"height 200 + nonfinal sequence",consensus:"SegWit v0",gate:"NATIVE_PENDING"},
 ...[1,2,12].map(n=>({output:"transport"+n+" comparator P2WSH",branch:"drop "+n+" elements and true",predicate:"OP_DROP repeated, OP_TRUE",actor:"any holder of bytes",knowledge:"arbitrary public padding",output_binding:"none",time:"any",consensus:"SegWit v0 element and stack limits; policy separate",gate:"NATIVE_PENDING"}))
 ];
 const field_map=Object.fromEntries(Object.keys(t).map(k=>[k,["funding_txid","funding_vout","sequence","destination_script","amount_sat"].includes(k)?"serialized in synthetic tx; commitment enforcement separate":k==="deadline"?"host ticks mapped to height 200 for timeout control only":k==="network"?"regtest configuration, not transaction serialization":"host statement/policy only; no matching predicate in candidate"]));
 check("all_fields_mapped",Object.keys(field_map).length===20);
 check("candidate_branch_inventory",inventory.filter(r=>r.output==="candidate P2WSH").length===3);
 return {campaign:"SHRINCVM-03",status:"BLOCKED_CONSENSUS_AUTHORITY",evidence_class:"executed serialization and explicitly scoped predicate model; native controls pending",baseline:input.baseline_commit,baseline_transcript_sha256:input.sha256,profile:t.profile,hash_width_bits:128,stateful_fixture_leaves:4,stateless_fallback_bytes:5777,funding_sat:funding,fee_sat:fee,deadline_model_ticks:t.deadline,deadline_height:200,token_hex:hex(token),public_key_hex:pk,scripts:Object.fromEntries(Object.entries(scripts).map(([name,s])=>[name,{hex:hex(s),p2wsh:"0020"+hash(s)}])),field_map,inventory,rows,checks,qualification:{native_executed:false,shrink_signature_verified_by_script:false,transaction_graph_enforces_dispute:false,production_qualified:false},open:["actual native mempool and block replay","chain-owned SHRINCS relation and transaction output binding","watcher fraud path and recovery authority","persistent signer state and scheme proof"]};
}
if(require.main===module){const input=JSON.parse(fs.readFileSync(path.join(__dirname,"input.json"),"utf8"));const got=JSON.stringify(build(input,hash),null,2)+"\n";const want=fs.readFileSync(path.join(__dirname,"receipt.json"),"utf8");if(got!==want)throw Error("receipt mismatch");console.log("SHRINCVM-03: "+JSON.parse(got).checks.length+" scoped checks matched; native authority remains blocked");}
module.exports={build,hash};
