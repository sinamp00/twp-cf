import { MAX_WS_MESSAGE, INITIAL_WINDOW } from "./protocol.js";

// The bridge spreads Telegram streams over several sessions. Each session is
// its own Durable Object with its own WebSocket, so the ~6 TCP socket budget
// and the single-threaded crypto of one Durable Object stop being a ceiling.
// Extra sessions are opened only when the existing ones are busy, and are
// closed again after they sit idle, to keep Durable Object usage low.
export function bridgePage(host, bootstrap, { maxStreams = 6, maxShards = 4 } = {}) {
  const scriptNonce = randomNonce();
  const config = JSON.stringify({
    origin: `https://${host}`, bootstrap, batchLimit: MAX_WS_MESSAGE, maxPendingItems: 1024, connectTimeout: 15000,
    maxStreams, maxShards,
    // Open another session once every live one carries this many streams.
    spreadAt: Math.max(1, maxStreams - 2),
    shardIdleMs: 30000,
    // Bytes the app may queue before a session's WebSocket is open.
    pendingLimit: 16 * 1024 * 1024,
    // Flow control already bounds what the app can send (streams x window);
    // this only catches a runaway, it must not trip on a slow upload.
    sendBufferLimit: maxStreams * INITIAL_WINDOW + 8 * 1024 * 1024,
  });
  const html = `<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Web Proxy</title></head>
<body><main><h1>Connection bridge</h1><p>This page is opened by a compatible Telegram client.</p></main>
<script nonce="${scriptNonce}">
(()=>{'use strict';
const cfg=${config};
const OPEN=1,CLOSE=3,BYE=0x1f;
let port=null, closed=false, hello=null, welcomed=false, connected=false, primary=null;
const shards=[]; const routes=new Map();
const bootstrapAbort=new AbortController(); let connectTimer=null;
const fragment=new URLSearchParams(location.hash.slice(1));
const nonce=fragment.get('android')||'';
history.replaceState(null,'','/');
function status(state){try{port&&port.postMessage({t:'status',state})}catch{}}
function scan(buffer){
 const u=new Uint8Array(buffer),v=new DataView(buffer),out=[]; let off=0;
 while(off<u.length){
  if(out.length>=4096||u.length-off<8)throw Error('bad frame');
  const len=v.getUint32(off+4);
  if(len>1048576||off+8+len>u.length)throw Error('bad frame');
  out.push({t:u[off],id:(u[off+1]<<16)|(u[off+2]<<8)|u[off+3],off,len:8+len}); off+=8+len;
 }
 if(!out.length)throw Error('empty'); return out;
}
function pick(buffer,list){
 let n=0; for(const f of list)n+=f.len;
 const src=new Uint8Array(buffer),out=new Uint8Array(n); let o=0;
 for(const f of list){out.set(src.subarray(f.off,f.off+f.len),o);o+=f.len}
 return out.buffer;
}
function post(frame){port.postMessage(frame,[frame])}
function sendToApp(buffer){for(const f of scan(buffer))post(buffer.slice(f.off,f.off+f.len))}
function closeFrame(id){return new Uint8Array([CLOSE,(id>>>16)&255,(id>>>8)&255,id&255,0,0,0,0]).buffer}
function fail(){if(closed)return;status('failed');close(false)}
function dropSession(token){if(token)fetch(cfg.origin+'/api/v1/session',{method:'DELETE',headers:{Authorization:'Bearer '+token},keepalive:true,mode:'same-origin',redirect:'error',cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer'}).catch(()=>{})}
function addShard(){
 const sh={token:'',socket:null,pending:[],pendingBytes:0,streams:0,idle:null,timer:null,closing:false,open:false};
 shards.push(sh); if(!primary)primary=sh;
 if(sh!==primary)sh.timer=setTimeout(()=>{if(!sh.open)shardFailed(sh)},cfg.connectTimeout);
 createSession(sh); return sh;
}
function shardFailed(sh){if(sh===primary)fail();else dropShard(sh)}
// A helper session failed: tell the app its streams closed (it reopens them),
// but keep the whole proxy connection alive.
function dropShard(sh){
 if(sh.closing)return; sh.closing=true;
 clearTimeout(sh.idle);clearTimeout(sh.timer);
 const i=shards.indexOf(sh); if(i>=0)shards.splice(i,1);
 sh.pending.length=0;sh.pendingBytes=0;
 try{sh.socket&&sh.socket.close()}catch{}
 dropSession(sh.token);
 for(const [id,s] of [...routes])if(s===sh){routes.delete(id);if(!closed)try{post(closeFrame(id))}catch{}}
}
function release(sh){
 sh.streams--;
 if(!sh.streams&&sh!==primary&&!sh.idle&&!sh.closing)sh.idle=setTimeout(()=>{sh.idle=null;if(!sh.streams)dropShard(sh)},cfg.shardIdleMs);
}
function pickShard(){
 let best=null,room=null;
 for(const s of shards){
  if(s.closing)continue;
  if(s.streams<cfg.spreadAt&&(!best||s.streams<best.streams))best=s;
  if(s.streams<cfg.maxStreams&&(!room||s.streams<room.streams))room=s;
 }
 if(best)return best;
 if(shards.length<cfg.maxShards)return addShard();
 return room||primary;
}
async function createSession(sh){
 try{
  const response=await fetch(cfg.origin+'/api/v1/session',{method:'POST',headers:{Authorization:'Bearer '+cfg.bootstrap,'Content-Type':'application/octet-stream','X-Carrier-Mode':'websocket'},body:hello,mode:'same-origin',redirect:'error',cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer',signal:bootstrapAbort.signal});
  if(!response.ok||response.headers.get('X-Carrier-Mode')!=='websocket')throw Error('session');
  const token=response.headers.get('X-Session-Token')||'';
  if(!/^[A-Za-z0-9_-]{43}$/.test(token))throw Error('token');
  sh.token=token;
  const welcome=await response.arrayBuffer();
  if(closed||sh.closing){dropSession(token);return}
  if(welcome.byteLength!==8||new Uint8Array(welcome)[0]!==0x11||new Uint8Array(welcome).slice(1).some(v=>v!==0))throw Error('welcome');
  if(!welcomed){welcomed=true;sendToApp(welcome)}
  if(!closed)openSocket(sh);
 }catch(e){if(!closed)shardFailed(sh)}
}
function openSocket(sh){
 const target=cfg.origin.replace(/^https:/,'wss:')+'/api/v1/ws';
 const socket=new WebSocket(target,'tproxy-v1.'+sh.token); socket.binaryType='arraybuffer'; sh.socket=socket;
 socket.onopen=()=>{
  if(closed||sh.closing){try{socket.close()}catch{}return}
  sh.open=true; clearTimeout(sh.timer); sh.timer=null;
  if(!connected){connected=true;clearTimeout(connectTimer);connectTimer=null;status('connected')}
  try{for(const data of sh.pending){if(socket.bufferedAmount+data.byteLength>cfg.sendBufferLimit)return fail();socket.send(data)}}catch{return fail()}
  sh.pending.length=0;sh.pendingBytes=0;
 };
 socket.onmessage=e=>{
  if(closed||sh.closing)return;
  if(!(e.data instanceof ArrayBuffer)||!e.data.byteLength||e.data.byteLength>cfg.batchLimit)return fail();
  let frames; try{frames=scan(e.data)}catch{return fail()}
  let bye=false;
  try{
   for(const f of frames){
    if(f.t===CLOSE&&routes.get(f.id)===sh){routes.delete(f.id);release(sh)}
    if(f.t===BYE&&sh!==primary){bye=true;continue}
    post(e.data.slice(f.off,f.off+f.len));
   }
  }catch{return fail()}
  if(bye)dropShard(sh);
 };
 socket.onerror=()=>{}; socket.onclose=()=>{if(!closed&&!sh.closing)shardFailed(sh)};
}
function send(sh,data){
 if(sh.closing)return;
 if(!sh.socket||sh.socket.readyState!==WebSocket.OPEN){
  if(sh.pending.length>=cfg.maxPendingItems||sh.pendingBytes+data.byteLength>cfg.pendingLimit)return fail();
  sh.pending.push(data);sh.pendingBytes+=data.byteLength;return;
 }
 if(sh.socket.bufferedAmount+data.byteLength>cfg.sendBufferLimit)return fail();
 try{sh.socket.send(data)}catch{fail()}
}
function fromApp(data){
 if(closed)return;
 if(data instanceof ArrayBuffer){
  if(!data.byteLength||data.byteLength>cfg.batchLimit)return fail();
  let frames; try{frames=scan(data)}catch{return fail()}
  if(!hello){hello=data;connectTimer=setTimeout(fail,cfg.connectTimeout);addShard();return}
  const out=new Map(); let kept=0;
  for(const f of frames){
   let sh;
   if(f.id===0)sh=primary;
   else if(f.t===OPEN){
    if(routes.has(f.id)){sh=routes.get(f.id)}
    else{sh=pickShard();routes.set(f.id,sh);sh.streams++;clearTimeout(sh.idle);sh.idle=null}
   }else{
    sh=routes.get(f.id);
    if(!sh)continue; // Stream already closed (or its helper session failed).
    if(f.t===CLOSE){routes.delete(f.id);release(sh)}
   }
   let list=out.get(sh); if(!list)out.set(sh,list=[]); list.push(f); kept++;
  }
  for(const [sh,list] of out)send(sh,out.size===1&&kept===frames.length?data:pick(data,list));
 }else if(data&&data.t==='close')close(true);
}
function activate(next){port=next;port.onmessage=e=>fromApp(e.data);port.start&&port.start();status('connecting')}
const native=globalThis.TelegramWebProxy;
if(/^[A-Za-z0-9_-]{43}$/.test(nonce)&&native&&typeof native.postMessage==='function'){
 const adapter={onmessage:null,start(){},close(){native.onmessage=null},postMessage(value){
  if(value instanceof ArrayBuffer){for(const f of scan(value))native.postMessage(value.slice(f.off,f.off+f.len))}
  else native.postMessage(JSON.stringify(value));
 }};
 native.onmessage=e=>{let d=e.data;if(typeof d==='string'){try{d=JSON.parse(d)}catch{return}}adapter.onmessage&&adapter.onmessage({data:d})};
 activate(adapter);native.postMessage(JSON.stringify({t:'tproxy-android-init',v:1,nonce}));
}
addEventListener('message',e=>{
 if(closed||port||e.source!==parent||!e.data||e.data.t!=='tproxy-init'||e.data.v!==1||e.ports.length!==1)return;
 try{const u=new URL(e.origin);if(u.protocol!=='http:'||u.hostname!=='127.0.0.1'||!u.port)return}catch{return}
 activate(e.ports[0]);
});
function close(notify){
 if(closed)return;closed=true;clearTimeout(connectTimer);connectTimer=null;bootstrapAbort.abort();
 for(const sh of shards){clearTimeout(sh.idle);clearTimeout(sh.timer);sh.pending.length=0;try{sh.socket&&sh.socket.close()}catch{}if(notify)dropSession(sh.token)}
 shards.length=0;routes.clear();
 try{port&&port.close()}catch{}
}
addEventListener('pagehide',()=>close(true),{once:true});
})();
</script></body></html>`;
  return new Response(html, {
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Security-Policy": `default-src 'none'; script-src 'nonce-${scriptNonce}'; connect-src https://${host} wss://${host}; style-src 'none'; img-src 'none'; object-src 'none'; worker-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors http://127.0.0.1:*; sandbox allow-same-origin allow-scripts`,
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    },
  });
}

function randomNonce() { const bytes = crypto.getRandomValues(new Uint8Array(18)); return btoa(String.fromCharCode(...bytes)); }
