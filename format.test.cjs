const {webcrypto}=require("crypto"); global.crypto=webcrypto;
const assert=require("assert");
const MAGIC=[80,86,76,84], HEADER=80, ITER=250000;
async function sha(b){return new Uint8Array(await crypto.subtle.digest("SHA-256",b));}
async function build(data,password){
 const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12));
 let payload=data,flags=0,it=0;
 if(password){flags=1;it=ITER;const m=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveKey"]);
 const k=await crypto.subtle.deriveKey({name:"PBKDF2",salt,iterations:it,hash:"SHA-256"},m,{name:"AES-GCM",length:256},false,["encrypt"]);
 payload=new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv},k,data));}
 const h=new Uint8Array(HEADER),v=new DataView(h.buffer);h.set(MAGIC);h[4]=1;h[5]=flags;v.setUint16(6,HEADER);v.setBigUint64(8,BigInt(payload.length));h.set(salt,16);h.set(iv,32);v.setUint32(44,it);h.set(await sha(data),48);
 return {header:h,payload};
}
async function decode(p,password){let data=p.payload;if(p.header[5]&1){const salt=p.header.slice(16,32),iv=p.header.slice(32,44),it=new DataView(p.header.buffer).getUint32(44);
 const m=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveKey"]);
 const k=await crypto.subtle.deriveKey({name:"PBKDF2",salt,iterations:it,hash:"SHA-256"},m,{name:"AES-GCM",length:256},false,["decrypt"]);
 data=new Uint8Array(await crypto.subtle.decrypt({name:"AES-GCM",iv},k,p.payload));}
 assert.deepStrictEqual([...await sha(data)],[...p.header.slice(48,80)]);return data;}
(async()=>{
 const original=crypto.getRandomValues(new Uint8Array(8192));
 const plain=await build(original,"");assert.deepStrictEqual([...await decode(plain,"")],[...original]);
 const secret=await build(original,"correct horse");assert.deepStrictEqual([...await decode(secret,"correct horse")],[...original]);
 let failed=false;try{await decode(secret,"wrong password");}catch(e){failed=true;}assert(failed,"wrong password must fail");
 const bad={header:plain.header.slice(),payload:plain.payload.slice()};bad.payload[0]^=1;
 let checksumFailed=false;try{await decode(bad,"");}catch(e){checksumFailed=true;}assert(checksumFailed,"corruption must fail checksum");
 const v=new DataView(plain.header.buffer);assert.equal(v.getUint16(6),80);assert.equal(Number(v.getBigUint64(8)),plain.payload.length);
 console.log("PASS: plain round-trip, AES-GCM round-trip, wrong-password rejection, checksum corruption detection, header length/payload length.");
})().catch(e=>{console.error(e);process.exit(1);});
