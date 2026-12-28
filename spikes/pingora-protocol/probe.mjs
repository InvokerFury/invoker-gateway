import net from 'node:net'; import tls from 'node:tls'; import http2 from 'node:http2'; import fs from 'node:fs';
const out=[]; const rec=(n,r)=>out.push([n,r]);
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
// raw h1 upstream: echoes received head as the body
net.createServer(c=>{let b='',ws=false,busy=false;c.on('error',()=>{});c.on('data',d=>{
  if(ws)return c.write('E:'+d); b+=d.toString('latin1'); if(busy)return; const i=b.indexOf('\r\n\r\n'); if(i<0)return;
  const h=b.slice(0,i); 
  if(/^upgrade:/im.test(h)&&h.startsWith('GET /ws')){ws=true;return c.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n');}
  if(h.startsWith('GET /stream')){busy=true;c.write('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n');return setTimeout(()=>{c.write('4\r\nlast\r\n0\r\n\r\n');b='';busy=false},700);}
  b=''; c.write(`HTTP/1.1 200 OK\r\nContent-Length: ${Buffer.byteLength(h)}\r\n\r\n${h}`);
});}).listen(9101,'127.0.0.1');
const g=http2.createServer(); g.on('stream',(s)=>{let n=0;s.respond({':status':200,'content-type':'application/grpc'},{waitForTrailers:true});
  s.on('wantTrailers',()=>s.sendTrailers({'grpc-status':'0','x-msgs':String(n)}));s.on('data',d=>{n++;s.write(d)});s.on('end',()=>s.end());s.on('error',()=>{})}); g.listen(9102,'127.0.0.1');
tls.createServer({key:fs.readFileSync('key.pem'),cert:fs.readFileSync('cert.pem')},c=>{c.on('error',()=>{});c.on('data',()=>c.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK'))}).on('tlsClientError',()=>{}).listen(9103,'127.0.0.1');
await sleep(300);
const raw=(s,ms=900,cb)=>new Promise(r=>{let b='';const t=[];const c=net.connect(8080,'127.0.0.1',()=>c.write(s,'latin1'));c.on('data',d=>{b+=d.toString('latin1');t.push([Date.now(),d.toString('latin1')]);cb&&cb(c,b)});c.on('error',()=>{});c.on('close',()=>r({b,t}));setTimeout(()=>c.destroy(),ms)});
const st=b=>(b.match(/HTTP\/1\.[01] (\d+)/g)||['(closed, no response)']).join(',');
const H='Host: a.test\r\n';
const cases={
 'plain GET':`GET /x HTTP/1.1\r\n${H}\r\n`,
 'CL + TE both':`POST /x HTTP/1.1\r\n${H}Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n`,
 'duplicate differing CL':`POST /x HTTP/1.1\r\n${H}Content-Length: 5\r\nContent-Length: 6\r\n\r\nhello!`,
 'TE: chunked, identity':`POST /x HTTP/1.1\r\n${H}Transfer-Encoding: chunked, identity\r\n\r\n0\r\n\r\n`,
 'invalid CL (+5)':`POST /x HTTP/1.1\r\n${H}Content-Length: +5\r\n\r\nhello`,
 'space before colon':`GET /x HTTP/1.1\r\n${H}X-A : b\r\n\r\n`,
 'obs-fold request header':`GET /x HTTP/1.1\r\n${H}X-A: b\r\n c\r\n\r\n`,
 'missing Host':`GET /x HTTP/1.1\r\n\r\n`,
 'duplicate Host':`GET /x HTTP/1.1\r\n${H}Host: b.test\r\n\r\n`,
 'bare LF line ends':`GET /x HTTP/1.1\nHost: a.test\n\n`,
 'path /a/../admin':`GET /a/../admin HTTP/1.1\r\n${H}\r\n`,
 'path /a/%2e%2e/admin':`GET /a/%2e%2e/admin HTTP/1.1\r\n${H}\r\n`,
 'path //admin%2Fx':`GET //admin%2Fx HTTP/1.1\r\n${H}\r\n`,
 'client XFF + X-Consumer-ID':`GET /x HTTP/1.1\r\n${H}X-Forwarded-For: 6.6.6.6\r\nX-Consumer-ID: root\r\nConnection: X-Hop\r\nX-Hop: 1\r\n\r\n`,
 'CONNECT':`CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n`,
 '100 KiB header':`GET /x HTTP/1.1\r\n${H}X-Big: ${'a'.repeat(102400)}\r\n\r\n`,
 '2 MiB header':`GET /x HTTP/1.1\r\n${H}X-Big: ${'a'.repeat(2<<20)}\r\n\r\n`,
 'upstream TLS self-signed (must fail)':`GET /tls HTTP/1.1\r\n${H}\r\n`,
};
await Promise.all([...Object.entries(cases).map(async([n,s])=>{const {b}=await raw(s);const seen=b.includes('200 OK')&&!/KiB|MiB/.test(n)?' | upstream saw: '+JSON.stringify((b.split('\r\n\r\n')[1]||'')):'';rec(n,st(b)+seen)}),
 (async()=>{let sent=false;const {b}=await raw(`GET /ws HTTP/1.1\r\n${H}Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n`,900,(c,b)=>{if(!sent&&b.includes('\r\n\r\n')){sent=true;c.write('ping')}});rec('WebSocket upgrade + echo',st(b)+(b.includes('E:ping')?' echo ok':' NO echo'))})(),
 (async()=>{const {t}=await raw(`GET /stream HTTP/1.1\r\n${H}\r\n`,1500);const f=t.find(x=>x[1].includes('first')),l=t.find(x=>x[1].includes('last'));rec('streaming response unbuffered',f&&l?`gap first->last ${l[0]-f[0]} ms`:'FAIL')})(),
 ...[['gRPC-style bidi h2c -> h2 upstream','http://127.0.0.1:8080',{}],['gRPC-style bidi TLS ALPN h2 -> h2 upstream','https://localhost:8443',{ca:fs.readFileSync('cert.pem')}]].map(([n,u,o])=>new Promise(r=>{const c=http2.connect(u,o);c.on('error',e=>{rec(n,'ERR '+e.message);r()});const s=c.request({':method':'POST',':path':'/grpc.S/M','content-type':'application/grpc',te:'trailers'});let got=[],tr,h;s.on('response',x=>h=x);s.on('trailers',t=>tr=t);s.on('data',async d=>{got.push(d.toString());if(got.length<3)s.write('m'+got.length);else s.end()});s.on('error',()=>{});s.on('close',()=>{rec(n,`status ${h?.[':status']} msgs ${got.length} trailers ${JSON.stringify(tr)}`);c.close();r()});s.write('m0');setTimeout(()=>s.destroy(),3000)})),
]);
for(const [n,r] of out.sort())console.log(`${n.padEnd(44)} ${r}`);
process.exit(0);
