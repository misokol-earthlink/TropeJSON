const http = require('node:http');
const fs = require('node:fs');
const crypto = require('node:crypto');
const {GITHUB_CLIENT_ID:id,GITHUB_CLIENT_SECRET:secret,GITHUB_OWNER:owner,GITHUB_REPO:repo,GITHUB_BRANCH:branch}=process.env;
const origin='http://localhost:8000', callback=origin+'/auth/github/callback';
const sessions=new Map();
if(!id||!secret||!owner||!repo) throw Error('Complete .env first');
async function api(token,path,options={}) {
 const r=await fetch('https://api.github.com'+path,{...options,headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28','Content-Type':'application/json'}});
 const data=await r.json(); return {status:r.status,data};
}
const base='/repos/'+encodeURIComponent(owner)+'/'+encodeURIComponent(repo);
http.createServer(async(req,res)=>{
 const send=(status,data)=>{res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store'});res.end(JSON.stringify(data));};
 const redirect=url=>{res.writeHead(302,{Location:url});res.end();};
 try {
 if(req.headers.host!=='localhost:8000') return send(403,{error:'Invalid host'});
 const u=new URL(req.url,origin);
 let sid=(req.headers.cookie||'').match(/(?:^|;\s*)sid=([a-f0-9]+)/)?.[1];
 if(!sessions.has(sid)){sid=crypto.randomBytes(32).toString('hex');sessions.set(sid,{});res.setHeader('Set-Cookie',`sid=${sid}; HttpOnly; SameSite=Lax; Path=/`);}
 const s=sessions.get(sid);
 if(req.method==='GET'&&u.pathname==='/'){res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store'});return res.end(fs.readFileSync(__dirname+'/index.html'));}
 if(req.method==='GET'&&u.pathname==='/auth/github'){s.state=crypto.randomBytes(32).toString('hex');return redirect('https://github.com/login/oauth/authorize?'+new URLSearchParams({client_id:id,redirect_uri:callback,state:s.state}));}
 if(req.method==='GET'&&u.pathname==='/auth/github/callback'){
 if(!s.state||u.searchParams.get('state')!==s.state||!u.searchParams.get('code'))return send(400,{error:'Invalid authorization callback'});delete s.state;
 const r=await fetch('https://github.com/login/oauth/access_token',{method:'POST',headers:{Accept:'application/json','Content-Type':'application/json'},body:JSON.stringify({client_id:id,client_secret:secret,code:u.searchParams.get('code'),redirect_uri:callback})});const d=await r.json();if(!d.access_token)return send(400,{error:d.error_description||'Authorization failed'});s.token=d.access_token;return redirect('/');}
 if(u.pathname==='/status'&&req.method==='GET')return send(200,{connected:!!s.token,repository:owner+'/'+repo});
 if(req.method!=='POST'||req.headers.origin!==origin)return send(403,{error:'Invalid request'});
 if(u.pathname==='/logout'){delete s.token;return send(200,{ok:true});}
 if(u.pathname!=='/upload'||!s.token)return send(401,{error:'Sign in first'});
 let raw='';for await(const chunk of req){raw+=chunk;if(Buffer.byteLength(raw)>20*1024*1024)return send(413,{error:'File too large'});}
 const {name,content,overwrite}=JSON.parse(raw);
 if(typeof name!=='string'||!name.toLowerCase().endsWith('.json')||/[\\/\x00-\x1f]/.test(name)||typeof content!=='string')return send(400,{error:'Only individual JSON files are allowed'});
 try{JSON.parse(content);}catch{return send(400,{error:'Invalid JSON file'});}
 const path=base+'/contents/'+encodeURIComponent(name);
 const existing=await api(s.token,path+(branch?'?ref='+encodeURIComponent(branch):''));
 if(existing.status!==200&&existing.status!==404)return send(existing.status,{error:existing.data.message});
 if(existing.status===200&&!overwrite)return send(409,{error:'File exists; confirm replacement'});
 const body={message:'Upload '+name,content:Buffer.from(content,'utf8').toString('base64'),...(branch?{branch}:{}),...(existing.status===200?{sha:existing.data.sha}:{})};
 const result=await api(s.token,path,{method:'PUT',body:JSON.stringify(body)});return send(result.status,{ok:result.status===200||result.status===201,error:result.data.message});
 }catch(e){send(500,{error:e.message});}
}).listen(8000,'127.0.0.1',()=>console.log('Open '+origin));
