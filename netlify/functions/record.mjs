// Keeps each person's record under their own account id. Only a valid sign-in token opens it.
import {getStore} from '@netlify/blobs';
import {admin,getIdentityConfig} from '@netlify/identity';
const J=(o,status=200)=>new Response(JSON.stringify(o),{status,headers:{'content-type':'application/json','cache-control':'private, no-store'}});
const DAY=/^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/,ID=/^[0-9a-zA-Z-]{8,64}$/,KEEP=14;
const main=()=>getStore({name:'records',consistency:'strong'}),copies=()=>getStore({name:'copies',consistency:'strong'});
const file=id=>id==='profile'?'profile':id.slice(0,7);
// The token is always checked with the sign-in service, never only read.
async function who(req){
  const t=/^Bearer ([\w.-]+)$/.exec(req.headers.get('authorization')||'')?.[1];if(!t)return null;
  const r=await fetch((getIdentityConfig()?.url||new URL('/.netlify/identity',req.url).href)+'/user',{headers:{authorization:'Bearer '+t}});
  if(r.status>=500||r.status===429)throw Error('identity '+r.status);
  if(!r.ok)return null;const u=await r.json();return ID.test(u?.id||'')?u.id:null;
}
const keys=async(s,uid)=>(await s.list({prefix:uid+'/'})).blobs.map(b=>b.key);
async function all(uid){
  const s=main(),docs={};
  for(const v of await Promise.all((await keys(s,uid)).map(k=>s.get(k,{type:'json'}))))Object.assign(docs,v||{});
  return docs;
}
// Before the first change of each day, the record as it stood is kept aside. The newest 14 copies stay.
async function copyOnce(uid){
  const c=copies(),k=uid+'/'+new Date().toISOString().slice(0,10);
  if(await c.getMetadata(k))return;
  const docs=await all(uid);if(!Object.keys(docs).length)return;
  await c.setJSON(k,docs,{onlyIfNew:true});
  for(const old of(await keys(c,uid)).sort().slice(0,-KEEP))await c.delete(old);
}
// Two devices may save at the same moment: read, change one entry, and write only if nobody wrote in between.
async function change(uid,id,f){
  const s=main(),k=uid+'/'+file(id);
  for(let i=0;i<8;i++){
    const e=await s.getWithMetadata(k,{type:'json'}),o={...(e?.data||{})};f(o);
    const r=await s.setJSON(k,o,e?{onlyIfMatch:e.etag}:{onlyIfNew:true});
    if(r?.modified!==false)return true;
    await new Promise(r=>setTimeout(r,40+Math.random()*120));
  }
  return false;
}
export default async req=>{
  try{
    const uid=await who(req);if(!uid)return J({error:'signin'},401);
    const id=new URL(req.url).searchParams.get('id');
    if(req.method==='GET')return J({docs:await all(uid)});
    if(req.method==='PUT'){
      if(id!=='profile'&&!DAY.test(id||''))return J({error:'id'},400);
      const t=await req.text();if(t.length>100000)return J({error:'size'},413);
      let v;try{v=JSON.parse(t)}catch(e){}
      if(!v||typeof v!=='object'||Array.isArray(v)||Object.keys(v).length>40)return J({error:'body'},400);
      try{await copyOnce(uid)}catch(e){console.error('copy',e?.message)}
      return await change(uid,id,o=>{o[id]=v})?J({ok:1}):J({error:'busy'},503);
    }
    if(req.method==='DELETE'){
      // ?id=all clears the record and its copies; ?id=account also removes the sign-in itself.
      if(id!=='all'&&id!=='account')return J({error:'id'},400);
      for(const s of[main(),copies()])for(const k of await keys(s,uid))await s.delete(k);
      if(id==='account')await admin.deleteUser(uid);
      return J({ok:1});
    }
    return J({error:'method'},405);
  }catch(e){console.error(e?.message);return J({error:'server'},500)}
};
export const config={path:'/api/record'};
