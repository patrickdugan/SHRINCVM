"use strict";
const fs=require("node:fs"),path=require("node:path"),crypto=require("node:crypto");
const sha=b=>crypto.createHash("sha256").update(b).digest("hex");
const archive=JSON.parse(fs.readFileSync(path.join(__dirname,"bundle.json"),"utf8"));
if(process.argv[2]!=="--check")throw Error("use --check");
const names=Object.keys(archive.files).sort();if(JSON.stringify(names)!==JSON.stringify(Object.keys(archive.manifest).sort()))throw Error("member set");
for(const name of names){if(!/^[a-zA-Z0-9_.-]+$/.test(name)||name==="bundle.json")throw Error("member name");const b=Buffer.from(archive.files[name],"utf8"),m=archive.manifest[name];if(b.length!==m.bytes||sha(b)!==m.sha256||!b.equals(fs.readFileSync(path.join(__dirname,name))))throw Error("bundle mismatch "+name);}
console.log("verified "+names.length+" campaign-03 bundle members");
