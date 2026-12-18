"use strict";
// Optional isolated Bitcoin Core replay. No real wallet, peer or network connection.
// This runner is prepared, not locally executed; pin verification is mandatory.
const fs=require("node:fs"),os=require("node:os"),path=require("node:path"),crypto=require("node:crypto"),net=require("node:net"),cp=require("node:child_process");
const input=require("./input.json"),model=require("./receipt.json");
const sha=b=>crypto.createHash("sha256").update(b).digest();
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const h=x=>Buffer.from(x,"hex");
const le=(n,k)=>{const b=Buffer.alloc(k);b.writeUIntLE(n,0,k);return b;};
const vi=n=>n<253?Buffer.from([n]):Buffer.concat([Buffer.from([253]),le(n,2)]);
const vec=b=>Buffer.concat([vi(b.length),b]);
function raw(u,dest,stack=null,lock=0,seq=4294967293){
 const value=Buffer.alloc(8);value.writeBigUInt64LE(100000n);
 const vin=[Buffer.from([1]),h(u.txid).reverse(),le(u.vout,4),Buffer.from([0]),le(seq,4)];
 const vout=[Buffer.from([1]),value,vec(h(dest))];
 return Buffer.concat([le(2,4),...(stack===null?[]:[Buffer.from([0,1])]),...vin,...vout,...(stack===null?[]:[vi(stack.length),...stack.map(x=>vec(h(x)))]),le(lock,4)]).toString("hex");
}
function wif(){
 const payload=Buffer.concat([Buffer.from([239]),Buffer.alloc(31),Buffer.from([1,1])]);
 let n=BigInt("0x"+Buffer.concat([payload,sha(sha(payload)).subarray(0,4)]).toString("hex")),s="";
 const abc="123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
 while(n){s=abc[Number(n%58n)]+s;n/=58n;}return s;
}
function p2wshAddress(scriptPubKey) {
 const hrp="bcrt", program=h(scriptPubKey);
 if(program.length!==34||program[0]!==0||program[1]!==32)throw Error("not a v0 P2WSH program");
 const data=[0];let acc=0,bits=0;
 for(const b of program.subarray(2)){acc=((acc<<8)|b)&8191;bits+=8;while(bits>=5){bits-=5;data.push((acc>>bits)&31);}}
 if(bits)data.push((acc<<(5-bits))&31);
 const expanded=[...Array.from(hrp,c=>c.charCodeAt(0)>>5),0,...Array.from(hrp,c=>c.charCodeAt(0)&31)];
 let chk=1;const gen=[0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3];
 for(const v of [...expanded,...data,0,0,0,0,0,0]){const top=chk>>>25;chk=((chk&0x1ffffff)<<5)^v;for(let i=0;i<5;i++)if((top>>>i)&1)chk^=gen[i];}
 chk^=1;const alphabet="qpzry9x8gf2tvdw0s3jn54khce6mua7l";
 return hrp+"1"+[...data,...Array.from({length:6},(_,i)=>(chk>>>(5*(5-i)))&31)].map(v=>alphabet[v]).join("");
}
async function freePort(){return new Promise((resolve,reject)=>{const s=net.createServer();s.once("error",reject);s.listen(0,"127.0.0.1",()=>{let p=s.address().port;s.close(()=>resolve(p));});});}
async function main(){
 const bin=process.argv[2],output=process.argv[3];if(!bin||!output)throw Error("usage: node native.cjs /absolute/bitcoind /path/to/native.json");
 if(!path.isAbsolute(bin)||sha(fs.readFileSync(bin)).toString("hex")!==input.core_pin.linux_x86_64_bitcoind_sha256)throw Error("Core binary hash mismatch");
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"svm03-")),port=await freePort();
 const password=crypto.randomBytes(16).toString("hex");
 const flags=["-regtest","-datadir="+dir,"-server=1","-rpcport="+port,"-rpcbind=127.0.0.1","-rpcallowip=127.0.0.1","-rpcuser=svm03","-rpcpassword="+password,"-listen=0","-networkactive=0","-dnsseed=0","-fixedseeds=0","-discover=0","-listenonion=0","-maxconnections=0","-txindex=1","-dbcache=32","-fallbackfee=0.0002","-par=1","-printtoconsole=0"];
 const child=cp.spawn(bin,flags,{stdio:"ignore"});let childError=null;child.on("error",e=>{childError=String(e);});
 const rec={campaign:"SHRINCVM-03",version:input.core_pin.version,bitcoind_sha256:input.core_pin.linux_x86_64_bitcoind_sha256,flags:flags.filter(x=>!x.startsWith("-rpcpassword")&&!x.startsWith("-datadir")&&!x.startsWith("-rpcport")),cases:[],status:"INCOMPLETE",native_shrincs_enforcement:false};
 const rpc=async(method,params=[],wallet=false)=>{
   const response=await fetch("http://127.0.0.1:"+port+(wallet?"/wallet/svm03":""),{method:"POST",headers:{"content-type":"application/json",authorization:"Basic "+Buffer.from("svm03:"+password).toString("base64")},body:JSON.stringify({jsonrpc:"1.0",id:"svm03",method,params}),signal:AbortSignal.timeout(15000)});
   const data=await response.json();if(data.error)throw Error(JSON.stringify(data.error));return data.result;
 };
 const record=()=>fs.writeFileSync(output,JSON.stringify(rec,null,2)+"\n");
 try{
   let ready=false;for(let i=0;i<60;i++){if(childError||child.exitCode!==null)throw Error(childError||"Core exited");try{await rpc("getblockchaininfo");ready=true;break;}catch(e){await sleep(500);}}if(!ready)throw Error("Core RPC startup timeout");
   const network=await rpc("getnetworkinfo");if(network.networkactive||network.connections!==0||network.version!==input.core_pin.version_int)throw Error("version or isolation mismatch");
   rec.node={version:network.version,networkactive:network.networkactive,connections:network.connections};
   await rpc("createwallet",["svm03"]);const miner=await rpc("getnewaddress",["","bech32"],true);
   const addr1=await rpc("getnewaddress",["","bech32"],true),addr2=await rpc("getnewaddress",["","bech32"],true);
   const dest=(await rpc("getaddressinfo",[addr1],true)).scriptPubKey,alt=(await rpc("getaddressinfo",[addr2],true)).scriptPubKey;
   await rpc("generatetoaddress",[101,miner]);
   async function fund(name){
      const s=model.scripts[name];const address=p2wshAddress(s.p2wsh);const addressCheck=await rpc("validateaddress",[address]);if(!addressCheck.isvalid||addressCheck.scriptPubKey!==s.p2wsh)throw Error("P2WSH address mismatch: "+name);
      const txid=await rpc("sendtoaddress",[address,0.00102],true);await rpc("generatetoaddress",[1,miner]);const tx=await rpc("getrawtransaction",[txid,true]);const o=tx.vout.find(x=>x.scriptPubKey.hex===s.p2wsh&&Math.round(x.value*1e8)===102000);if(!o)throw Error("funding output missing: "+name+" observed "+JSON.stringify(tx.vout.map(x=>({n:x.n,value:x.value,script:x.scriptPubKey.hex}))));
      return {txid,vout:o.n,script:s.hex,scriptPubKey:s.p2wsh,amount:0.00102};
   }
   async function test(id,tx,u,tryBlock=false){
      const decoded=await rpc("decoderawtransaction",[tx]);const row={id,funding:u,raw_hex:tx,witness:decoded.vin[0].txinwitness||[],height_before:await rpc("getblockcount"),mempool:(await rpc("testmempoolaccept",[[tx]]))[0]};
      if(tryBlock){try{const b=await rpc("generateblock",[miner,[tx]]);const block=await rpc("getblock",[b.hash]);row.block={accepted:block.tx.includes(decoded.txid),height:block.height};}catch(e){row.block={accepted:false,rpc_error:String(e)};}}
      rec.cases.push(row);record();return row;
   }
   const u=await fund("ecc");
   const signed=await rpc("signrawtransactionwithkey",[raw(u,dest),[wif()],[{txid:u.txid,vout:u.vout,scriptPubKey:u.scriptPubKey,witnessScript:u.script,amount:u.amount}],"ALL"]);
   if(!signed.complete)throw Error("ECC signing incomplete");
   const decoded=await rpc("decoderawtransaction",[signed.hex]);
   const eccA=await test("ecc_valid_without_host_pq",signed.hex,u);
   const eccB=await test("ecc_destination_mutation",raw(u,alt,decoded.vin[0].txinwitness),u);
   const token=model.token_hex;
   const b=await fund("hashlock"),w=[token,b.script];
   const hashA=await test("hash_destination_A",raw(b,dest,w),b);
   const hashB=await test("hash_destination_B",raw(b,alt,w),b,true);
   const c=await fund("contract"),cw=[token,"",c.script];
   const early=await test("timeout_before_height",raw(c,dest,cw,200),c);
   const n=await rpc("getblockcount");if(n>=200)throw Error("fixture already reached timeout");
   await rpc("generatetoaddress",[200-n,miner]);
   const late=await test("timeout_at_next_block",raw(c,dest,cw,200),c);
   const low=await test("timeout_wrong_locktime",raw(c,dest,cw,199),c);
   const final=await test("timeout_final_sequence",raw(c,dest,cw,200,4294967295),c);
   const changed=await test("timeout_destination_mutation",raw(c,alt,cw,200),c,true);
   const boundary=[];
   for(const size of [80,81,520,521,564,5777]){
      const u=await fund("transport1");boundary.push(await test("transport_"+size,raw(u,dest,["42".repeat(size),u.script]),u,true));
   }
   for(const [name,sizes] of [["transport2",[282,282]],["transport12",[...Array(11).fill(520),57]]]){
      const u=await fund(name);boundary.push(await test(name+"_chunked",raw(u,dest,[...sizes.map(n=>"42".repeat(n)),u.script]),u,true));
   }
   const expected=eccA.mempool.allowed===true&&eccB.mempool.allowed===false&&hashA.mempool.allowed===true&&hashB.mempool.allowed===true&&early.mempool.allowed===false&&late.mempool.allowed===true&&low.mempool.allowed===false&&final.mempool.allowed===false&&changed.mempool.allowed===true;
   rec.status=expected?"BLOCKED_CONSENSUS_AUTHORITY_WITH_NATIVE_CONTROLS":"NATIVE_CONTROL_DISCREPANCY";
   rec.boundary_note="Block RPC failure is preserved verbatim; a rejected RPC request alone does not classify a consensus rejection. Transport rows contain dummy bytes, not valid SHRINCS signatures.";
   rec.expected_primary_controls=expected;
   const after=await rpc("getnetworkinfo");rec.final_isolation={networkactive:after.networkactive,connections:after.connections};if(after.networkactive||after.connections!==0)throw Error("isolation changed");
   record();console.log(JSON.stringify({status:rec.status,cases:rec.cases.map(x=>({id:x.id,mempool:x.mempool.allowed,block:x.block})),expected_primary_controls:expected}));if(!expected)process.exitCode=1;
 }catch(e){rec.error=String(e);rec.status="NATIVE_REPLAY_INCOMPLETE";record();console.error(rec.error);process.exitCode=1;}
 finally{try{await rpc("stop");}catch(e){}for(let i=0;i<20&&child.exitCode===null;i++)await sleep(250);if(child.exitCode===null)child.kill("SIGKILL");fs.rmSync(dir,{recursive:true,force:true});}
}
main().catch(e=>{console.error(String(e));process.exitCode=1;});
