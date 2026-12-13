const http=require('http'),crypto=require('crypto'),net=require('net'),dns=require('dns');
const PORT=process.env.PORT||8080;
const UUID=(process.env.UUID||'').replace(/-/g,'').toLowerCase();
// PEERS format: host|remark,host|remark  (public domains of both services)
function subBody(){
  const peers=(process.env.PEERS||'').split(',').map(s=>s.trim()).filter(Boolean);
  const uuid=process.env.UUID||'';
  const lines=peers.map(p=>{
    const [host,remark]=p.split('|');
    return `vless://${uuid}@${host}:443?encryption=none&security=tls&type=ws&host=${host}&path=%2Fws#${encodeURIComponent(remark||host)}`;
  });
  return Buffer.from(lines.join('\n')).toString('base64');
}
const server=http.createServer((req,res)=>{
  if(req.url==='/'){res.writeHead(200,{'Content-Type':'text/plain'});res.end('ok');}
  else if(req.url==='/sub'){res.writeHead(200,{'Content-Type':'text/plain'});res.end(subBody());}
  else{res.writeHead(404);res.end('not found');}
});
// --- minimal RFC6455 websocket server ---
function acceptKey(key){return crypto.createHash('sha1').update(key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');}
function frame(op,payload){
  const len=payload.length;let head;
  if(len<126){head=Buffer.alloc(2);head[1]=len;}
  else if(len<65536){head=Buffer.alloc(4);head[1]=126;head.writeUInt16BE(len,2);}
  else{head=Buffer.alloc(10);head[1]=127;head.writeBigUInt64BE(BigInt(len),2);}
  head[0]=0x80|op;return Buffer.concat([head,payload]);
}
server.on('upgrade',(req,socket)=>{
  if(!req.url.startsWith('/ws')){socket.destroy();return;}
  const key=req.headers['sec-websocket-key'];
  if(!key){socket.destroy();return;}
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+acceptKey(key)+'\r\n\r\n');
  let buf=Buffer.alloc(0),frags=[],target=null,headerDone=false,pending=[];
  function send(data){if(!socket.destroyed)socket.write(frame(2,data));}
  function handlePayload(data){
    if(!headerDone){
      // VLESS request header
      if(data.length<18){socket.destroy();return;}
      const ver=data[0];
      const uuid=data.subarray(1,17).toString('hex');
      if(UUID&&uuid!==UUID){socket.destroy();return;}
      let off=17;const addonLen=data[off];off+=1+addonLen;
      const cmd=data[off];off+=1;
      if(cmd!==1){socket.destroy();return;} // TCP only
      const port=data.readUInt16BE(off);off+=2;
      const atyp=data[off];off+=1;let host;
      if(atyp===1){host=[...data.subarray(off,off+4)].join('.');off+=4;}
      else if(atyp===2){const l=data[off];off+=1;host=data.subarray(off,off+l).toString();off+=l;}
      else if(atyp===3){const parts=[];for(let i=0;i<8;i++)parts.push(data.readUInt16BE(off+i*2).toString(16));host=parts.join(':');off+=16;}
      else{socket.destroy();return;}
      headerDone=true;
      send(Buffer.from([ver,0]));
      const rest=data.subarray(off);
      target=net.connect(port,host,()=>{if(rest.length)target.write(rest);pending.forEach(p=>target.write(p));pending=[];});
      target.on('data',d=>send(d));
      target.on('error',()=>socket.destroy());
      target.on('close',()=>socket.destroy());
    }else{
      if(target&&target.writable)target.write(data);else pending.push(data);
    }
  }
  socket.on('data',chunk=>{
    buf=Buffer.concat([buf,chunk]);
    while(true){
      if(buf.length<2)return;
      const fin=buf[0]&0x80,op=buf[0]&0x0f,masked=buf[1]&0x80;
      let len=buf[1]&0x7f,off=2;
      if(len===126){if(buf.length<4)return;len=buf.readUInt16BE(2);off=4;}
      else if(len===127){if(buf.length<10)return;len=Number(buf.readBigUInt64BE(2));off=10;}
      let mask=null;
      if(masked){if(buf.length<off+4)return;mask=buf.subarray(off,off+4);off+=4;}
      if(buf.length<off+len)return;
      let payload=Buffer.from(buf.subarray(off,off+len));
      if(mask)for(let i=0;i<payload.length;i++)payload[i]^=mask[i%4];
      buf=buf.subarray(off+len);
      if(op===8){socket.end(frame(8,Buffer.alloc(0)));return;}
      if(op===9){socket.write(frame(10,payload));continue;}
      if(op===10)continue;
      frags.push(payload);
      if(fin){const full=Buffer.concat(frags);frags=[];handlePayload(full);}
    }
  });
  socket.on('error',()=>{if(target)target.destroy();});
  socket.on('close',()=>{if(target)target.destroy();});
});
server.listen(PORT,()=>console.log('listening',PORT));
