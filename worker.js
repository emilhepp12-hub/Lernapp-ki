// Konten und Speicherung für Lernbox (Cloudflare D1, Binding "DB")
const J=(d,s=200)=>new Response(JSON.stringify(d),{status:s,headers:{'content-type':'application/json','cache-control':'no-store'}});
const sha=async t=>[...new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(t)))].map(b=>b.toString(16).padStart(2,'0')).join('');
let ready;
const init=db=>ready||(ready=db.batch([
 db.prepare('CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY,salt TEXT,hash TEXT,data TEXT,v INTEGER DEFAULT 0,fails INTEGER DEFAULT 0,until INTEGER DEFAULT 0)'),
 db.prepare('CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,name TEXT)')]).catch(e=>{ready=null;throw e}));

export async function api(req,env){
 const db=env.DB,path=new URL(req.url).pathname;
 if(!db)return J({error:'Die Datenbank ist in Cloudflare noch nicht verbunden.'},500);
 await init(db);
 let b={};if(req.method!='GET'){const t=await req.text();if(t.length>1500000)return J({error:'Zu viele Daten zum Speichern.'},413);try{b=JSON.parse(t||'{}')||{}}catch(e){return J({error:'Ungültige Anfrage.'},400)}}
 const session=async name=>{const token=crypto.randomUUID()+crypto.randomUUID();await db.prepare('INSERT INTO sessions VALUES(?,?)').bind(await sha(token),name).run();return token};

 if(req.method=='POST'&&(path=='/api/register'||path=='/api/login')){
  const name=String(b.name||'').trim().toLowerCase(),pw=String(b.pw||'');
  if(!/^[a-z0-9äöüß._-]{3,20}$/.test(name)||!/^[0-9a-f]{64}$/.test(pw))return J({error:'Name: 3 bis 20 Zeichen, ohne Leerzeichen.'},400);
  const u=await db.prepare('SELECT * FROM users WHERE name=?').bind(name).first();
  if(path=='/api/register'){
   if(u)return J({error:'Den Namen gibt es schon.'},409);
   const salt=crypto.randomUUID();
   const r=await db.prepare('INSERT OR IGNORE INTO users(name,salt,hash) VALUES(?,?,?)').bind(name,salt,await sha(salt+pw)).run();
   if(!r.meta.changes)return J({error:'Den Namen gibt es schon.'},409);
   return J({name,token:await session(name)});
  }
  if(u&&u.until>Date.now())return J({error:'Zu viele Fehlversuche. Warte 15 Minuten.'},429);
  if(!u||await sha(u.salt+pw)!=u.hash){
   if(u){const f=u.fails+1;await db.prepare('UPDATE users SET fails=?,until=? WHERE name=?').bind(f%10,f>=10?Date.now()+9e5:0,name).run()}
   return J({error:'Name oder Passwort ist falsch.'},401);
  }
  await db.prepare('UPDATE users SET fails=0 WHERE name=?').bind(name).run();
  return J({name,token:await session(name)});
 }

 const th=await sha((req.headers.get('authorization')||'').replace('Bearer ',''));
 const s=await db.prepare('SELECT name FROM sessions WHERE token=?').bind(th).first();
 if(!s)return J({error:'Bitte neu anmelden.'},401);
 if(path=='/api/logout'&&req.method=='POST'){await db.prepare('DELETE FROM sessions WHERE token=?').bind(th).run();return J({})}
 if(path=='/api/data'&&req.method=='GET'){const u=await db.prepare('SELECT data,v FROM users WHERE name=?').bind(s.name).first();return J({v:u.v,data:u.data?JSON.parse(u.data):null})}
 if(path=='/api/data'&&req.method=='PUT'){
  if(!b.data||!Array.isArray(b.data.subs))return J({error:'Ungültige Daten.'},400);
  delete b.data.cfg;
  const r=await db.prepare('UPDATE users SET data=?,v=v+1 WHERE name=? AND v=?').bind(JSON.stringify(b.data),s.name,Number(b.v)||0).run();
  return r.meta.changes?J({v:(Number(b.v)||0)+1}):J({error:'Konflikt'},409);
 }
 return J({error:'Nicht gefunden.'},404);
}
export default{fetch:(req,env)=>new URL(req.url).pathname.startsWith('/api/')?api(req,env):env.ASSETS.fetch(req)};
