/* PixelVault PVLT v1 — all processing is local to this browser. */
"use strict";
const $ = id => document.getElementById(id);
const MAGIC = [0x50,0x56,0x4c,0x54]; // PVLT
const VERSION = 1, HEADER_SIZE = 80, FLAG_ENCRYPTED = 1, PBKDF2_ITERATIONS = 250000;
let selectedImage = null, encodedBlob = null, recoveredBlob = null, recoveredName = "recovered-image.jpg", decodeFile = null;

function setStatus(id, message="", kind="") { const el=$(id); el.textContent=message; el.className="status"+(kind?" "+kind:""); }
function fmtBytes(n){if(n<1024)return n+" B";if(n<1048576)return (n/1024).toFixed(1)+" KB";return (n/1048576).toFixed(2)+" MB";}
function showTab(name){document.querySelectorAll(".tab").forEach(b=>b.classList.toggle("active",b.dataset.tab===name));document.querySelectorAll(".panel").forEach(p=>p.classList.toggle("active",p.id===name));}
document.querySelectorAll(".tab").forEach(b=>b.addEventListener("click",()=>showTab(b.dataset.tab)));
$("passwordToggle").addEventListener("change",e=>$("passwordFields").classList.toggle("hidden",!e.target.checked));

function readFile(file){return new Promise((resolve,reject)=>{const r=new FileReader();r.onload=()=>resolve(r.result);r.onerror=()=>reject(new Error("Could not read the selected file."));r.readAsArrayBuffer(file);});}
function loadImage(blob){return new Promise((resolve,reject)=>{const url=URL.createObjectURL(blob),img=new Image();img.onload=()=>{URL.revokeObjectURL(url);resolve(img);};img.onerror=()=>{URL.revokeObjectURL(url);reject(new Error("This image format could not be opened by your browser."));};img.src=url;});}
async function imageToJpeg(file){
  const img=await loadImage(file); const scale=Math.min(1,1280/img.naturalWidth,720/img.naturalHeight);
  const w=Math.max(1,Math.round(img.naturalWidth*scale)),h=Math.max(1,Math.round(img.naturalHeight*scale));
  const canvas=document.createElement("canvas");canvas.width=w;canvas.height=h;const ctx=canvas.getContext("2d",{alpha:false});
  ctx.fillStyle="#fff";ctx.fillRect(0,0,w,h);ctx.drawImage(img,0,0,w,h);
  const blob=await new Promise(resolve=>canvas.toBlob(resolve,"image/jpeg",0.83));
  if(!blob)throw new Error("The browser could not compress this image.");
  return {bytes:new Uint8Array(await blob.arrayBuffer()),width:w,height:h,mime:"image/jpeg"};
}
async function sha256(bytes){return new Uint8Array(await crypto.subtle.digest("SHA-256",bytes));}
function putU64(view,offset,value){view.setBigUint64(offset,BigInt(value),false);}
function getU64(view,offset){const n=view.getBigUint64(offset,false);if(n>BigInt(Number.MAX_SAFE_INTEGER))throw new Error("Payload length is too large for this device.");return Number(n);}
async function makePayload(imageBytes,password){
  const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12));
  let payload=imageBytes,flags=0,iterations=0;
  if(password){
    flags|=FLAG_ENCRYPTED;iterations=PBKDF2_ITERATIONS;
    const material=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveKey"]);
    const key=await crypto.subtle.deriveKey({name:"PBKDF2",salt,iterations,hash:"SHA-256"},material,{name:"AES-GCM",length:256},false,["encrypt"]);
    payload=new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv},key,imageBytes));
  }
  const checksum=await sha256(imageBytes),header=new Uint8Array(HEADER_SIZE),view=new DataView(header.buffer);
  header.set(MAGIC,0);header[4]=VERSION;header[5]=flags;view.setUint16(6,HEADER_SIZE,false);putU64(view,8,payload.length);
  header.set(salt,16);header.set(iv,32);view.setUint32(44,iterations,false);header.set(checksum,48);
  const out=new Uint8Array(HEADER_SIZE+payload.length);out.set(header);out.set(payload,HEADER_SIZE);return out;
}
function bytesToPng(bytes){
  const pixelCount=Math.ceil(bytes.length/3),width=Math.min(1024,Math.max(1,Math.ceil(Math.sqrt(pixelCount)))),height=Math.ceil(pixelCount/width);
  if(height>16384)throw new Error("This image creates a data pattern that is too large for a browser canvas.");
  const canvas=document.createElement("canvas");canvas.width=width;canvas.height=height;
  const ctx=canvas.getContext("2d",{willReadFrequently:true}),imageData=ctx.createImageData(width,height);
  for(let i=0,j=0;i<bytes.length;i+=3,j+=4){imageData.data[j]=bytes[i];imageData.data[j+1]=bytes[i+1]??0;imageData.data[j+2]=bytes[i+2]??0;imageData.data[j+3]=255;}
  ctx.putImageData(imageData,0,0);
  return new Promise((resolve,reject)=>canvas.toBlob(blob=>blob?resolve({blob,canvas,width,height}):reject(new Error("Could not create the PNG file.")),"image/png"));
}
// Read the exact RGB byte stream back from a PNG image using the same layout as the decoder.
async function readPngRgbBytes(blob, byteLength){
  const img=await loadImage(blob);
  const canvas=document.createElement("canvas");canvas.width=img.naturalWidth;canvas.height=img.naturalHeight;
  const ctx=canvas.getContext("2d",{willReadFrequently:true});ctx.drawImage(img,0,0);
  const rgba=ctx.getImageData(0,0,canvas.width,canvas.height).data;
  if(byteLength>canvas.width*canvas.height*3)throw new Error("PNG self-check failed: stored data exceeds image capacity.");
  const bytes=new Uint8Array(byteLength);
  for(let i=0;i<byteLength;i++){const pixel=Math.floor(i/3),channel=i%3;bytes[i]=rgba[pixel*4+channel];}
  return {bytes,width:canvas.width,height:canvas.height};
}
async function verifyPngBeforeDownload(blob, expectedBytes, originalImageBytes){
  const check=await readPngRgbBytes(blob,expectedBytes.length);
  for(let i=0;i<expectedBytes.length;i++){
    if(check.bytes[i]!==expectedBytes[i])throw new Error(`PNG self-check failed at byte ${i}. The file was not offered for download; please try again.`);
  }
  const expectedHash=await sha256(originalImageBytes);
  if(!expectedHash.every((v,i)=>check.bytes[48+i]===v)){
    throw new Error("PNG self-check failed: the embedded image checksum does not match. No file was downloaded.");
  }
  return check;
}
async function pngToBytes(file){
  if(file.type!=="image/png"&&!file.name.toLowerCase().endsWith(".png"))throw new Error("Please select a PNG file.");
  const img=await loadImage(file);
  if(img.naturalWidth<1||img.naturalHeight<1||img.naturalWidth>16384||img.naturalHeight>16384)throw new Error("PNG dimensions are outside the supported range.");
  const canvas=document.createElement("canvas");canvas.width=img.naturalWidth;canvas.height=img.naturalHeight;
  const ctx=canvas.getContext("2d",{willReadFrequently:true});ctx.drawImage(img,0,0);
  const data=ctx.getImageData(0,0,canvas.width,canvas.height).data;
  if(data.length<HEADER_SIZE*4)throw new Error("This PNG is too small to contain a PixelVault header.");
  const header=new Uint8Array(HEADER_SIZE);for(let i=0;i<HEADER_SIZE;i++){const pixel=Math.floor(i/3),channel=i%3;header[i]=data[pixel*4+channel];}
  if(!MAGIC.every((v,i)=>header[i]===v))throw new Error("This is not a PixelVault PNG (PVLT header not found).");
  const view=new DataView(header.buffer);
  if(header[4]!==VERSION)throw new Error("Unsupported PixelVault version: "+header[4]);
  const flags=header[5],headerLen=view.getUint16(6,false),length=getU64(view,8),iterations=view.getUint32(44,false);
  if(headerLen!==HEADER_SIZE)throw new Error("Invalid PixelVault header length.");
  if(flags&~FLAG_ENCRYPTED)throw new Error("This file uses unknown format flags.");
  const capacity=canvas.width*canvas.height*3;
  if(length<1||length>capacity-HEADER_SIZE)throw new Error("Invalid or truncated payload length.");
  const all=new Uint8Array(HEADER_SIZE+length);
  for(let i=0;i<all.length;i++){const pixel=Math.floor(i/3),channel=i%3;all[i]=data[pixel*4+channel];}
  return {header,payload:all.slice(HEADER_SIZE),flags,iterations};
}
async function recoverPayload(parsed,password){
  let imageBytes=parsed.payload;
  if(parsed.flags&FLAG_ENCRYPTED){
    if(!password)throw new Error("This file is password-protected. Enter its password.");
    if(parsed.iterations<100000||parsed.iterations>2000000)throw new Error("Invalid password-derivation settings in this file.");
    try{
      const salt=parsed.header.slice(16,32),iv=parsed.header.slice(32,44);
      const material=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveKey"]);
      const key=await crypto.subtle.deriveKey({name:"PBKDF2",salt,iterations:parsed.iterations,hash:"SHA-256"},material,{name:"AES-GCM",length:256},false,["decrypt"]);
      imageBytes=new Uint8Array(await crypto.subtle.decrypt({name:"AES-GCM",iv},key,parsed.payload));
    }catch(e){throw new Error("Wrong password or damaged encrypted data. Please check the password and try again.");}
  }else if(parsed.iterations!==0)throw new Error("Invalid unencrypted file header.");
  const expected=parsed.header.slice(48,80),actual=await sha256(imageBytes);
  if(!expected.every((v,i)=>v===actual[i]))throw new Error("Checksum mismatch: the embedded image bytes do not match the SHA-256 value stored in the header. The PNG may have been re-saved, altered, or damaged after encoding.");
  return imageBytes;
}
function download(blob,name){const url=URL.createObjectURL(blob),a=document.createElement("a");a.href=url;a.download=name;document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),30000);}
$("encodeFile").addEventListener("change",e=>{
  const file=e.target.files[0];if(!file)return;
  if(!file.type.startsWith("image/")){setStatus("encodeStatus","Choose a supported image file.","error");return;}
  selectedImage=file;$("encodePreview").src=URL.createObjectURL(file);$("encodePreviewWrap").classList.remove("hidden");
  $("sourceMeta").textContent=`${file.name} · ${fmtBytes(file.size)}`;$("encodeButton").disabled=false;
  $("encodeResult").classList.add("hidden");setStatus("encodeStatus");
});
$("clearEncode").addEventListener("click",()=>{selectedImage=null;$("encodeFile").value="";$("encodePreviewWrap").classList.add("hidden");$("encodeButton").disabled=true;$("encodeResult").classList.add("hidden");});
$("encodeButton").addEventListener("click",async()=>{
  if(!selectedImage)return;const password=$("passwordToggle").checked?$("encodePassword").value:"";
  if($("passwordToggle").checked&&password.length<8){setStatus("encodeStatus","Use a password with at least 8 characters.","error");return;}
  if($("passwordToggle").checked&&password!==$("encodePassword2").value){setStatus("encodeStatus","The passwords do not match.","error");return;}
  const button=$("encodeButton");button.disabled=true;button.textContent="Preparing image…";setStatus("encodeStatus","Resizing and compressing locally…");
  try{
    if(!crypto.subtle)throw new Error("Secure cryptography is unavailable. Open PixelVault over HTTPS (or localhost).");
    const image=await imageToJpeg(selectedImage);setStatus("encodeStatus","Building protected pixel payload…");
    const data=await makePayload(image.bytes,password);setStatus("encodeStatus","Drawing lossless PNG…");
    const result=await bytesToPng(data);setStatus("encodeStatus","Verifying the saved PNG pixel data…");
    await verifyPngBeforeDownload(result.blob,data,image.bytes);
    encodedBlob=result.blob;
    const ctx=$("encodedPreview").getContext("2d");$("encodedPreview").width=Math.min(result.width,512);$("encodedPreview").height=Math.max(1,Math.round(result.height*Math.min(1,512/result.width)));
    ctx.imageSmoothingEnabled=false;ctx.drawImage(result.canvas,0,0,$("encodedPreview").width,$("encodedPreview").height);
    $("encodedMeta").innerHTML=`<div class="meta-item"><small>Pattern size</small><strong>${result.width} × ${result.height} px</strong></div><div class="meta-item"><small>PNG file size</small><strong>${fmtBytes(result.blob.size)}</strong></div><div class="meta-item"><small>Image payload</small><strong>${fmtBytes(image.bytes.length)}</strong></div><div class="meta-item"><small>Protection</small><strong>${password?"AES-256-GCM":"None"}</strong></div>`;
    $("encodeResult").classList.remove("hidden");setStatus("encodeStatus","Encoding complete. PNG pixel data and checksum verified. Save this file to keep your PixelVault data.","good");
  }catch(err){setStatus("encodeStatus",err.message||"Encoding failed.","error");}
  finally{button.disabled=!selectedImage;button.innerHTML="<span>✦</span> Create PixelVault PNG";}
});
$("downloadPng").addEventListener("click",()=>{if(encodedBlob)download(encodedBlob,"pixelvault-"+Date.now()+".png");});
$("decodeFile").addEventListener("change",e=>{
  decodeFile=e.target.files[0]||null;$("decodeButton").disabled=!decodeFile;$("decodeResult").classList.add("hidden");$("decodePassword").value="";
  if(decodeFile){setStatus("decodeStatus",`${decodeFile.name} · ${fmtBytes(decodeFile.size)}`);$("decodePasswordWrap").classList.add("hidden");}
});
$("decodeButton").addEventListener("click",async()=>{
  if(!decodeFile)return;const button=$("decodeButton");button.disabled=true;button.textContent="Reading pixel data…";
  try{
    if(!crypto.subtle)throw new Error("Secure cryptography is unavailable. Open PixelVault over HTTPS (or localhost).");
    const parsed=await pngToBytes(decodeFile);
    $("decodePasswordWrap").classList.toggle("hidden",!(parsed.flags&FLAG_ENCRYPTED));
    if(parsed.flags&FLAG_ENCRYPTED&&!$("decodePassword").value){setStatus("decodeStatus","This file is encrypted. Enter its password, then tap Recover again.","error");return;}
    setStatus("decodeStatus","Checking integrity and recovering image…");
    const bytes=await recoverPayload(parsed,$("decodePassword").value);
    recoveredBlob=new Blob([bytes],{type:"image/jpeg"});recoveredName=decodeFile.name.replace(/\.png$/i,"")+".jpg";
    const url=URL.createObjectURL(recoveredBlob);$("recoveredPreview").src=url;
    $("recoveredMeta").textContent=`JPEG · ${fmtBytes(bytes.length)} · SHA-256 checksum verified`;
    $("decodeResult").classList.remove("hidden");setStatus("decodeStatus","Recovery complete. Save the recovered image to your device.","good");
  }catch(err){setStatus("decodeStatus",err.message||"Decoding failed.","error");}
  finally{button.disabled=!decodeFile;button.innerHTML="<span>⌕</span> Recover original image";}
});
$("downloadImage").addEventListener("click",()=>{if(recoveredBlob)download(recoveredBlob,recoveredName);});

// Drag-and-drop is an enhancement; native file pickers remain the primary Android workflow.
for(const [id,inputId] of [["encodeDrop","encodeFile"],["decodeDrop","decodeFile"]]){
  const zone=$(id);zone.addEventListener("dragover",e=>{e.preventDefault();zone.style.borderColor="var(--cyan)";});
  zone.addEventListener("dragleave",()=>zone.style.borderColor="");
  zone.addEventListener("drop",e=>{e.preventDefault();zone.style.borderColor="";const f=e.dataTransfer.files[0];if(!f)return;const dt=new DataTransfer();dt.items.add(f);$(inputId).files=dt.files;$(inputId).dispatchEvent(new Event("change"));});
}
if("serviceWorker" in navigator && location.protocol!=="file:"){window.addEventListener("load",()=>navigator.serviceWorker.register("./sw.js").catch(()=>{}));}
