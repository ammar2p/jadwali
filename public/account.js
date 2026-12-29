// Sign-in with an email and a password (Netlify Identity), and the record behind it. No secrets here.
const I='/.netlify/identity',K='jadwali-session',R='/api/record';
let ses=null,cb=null,known,ref=null,ver=0,busy=0;
const load=()=>{try{return JSON.parse(localStorage.getItem(K)||'null')}catch(e){return null}};
const keep=s=>{ses=s;try{s?localStorage.setItem(K,JSON.stringify(s)):localStorage.removeItem(K)}catch(e){}};
const err=code=>Object.assign(Error(code),{code}),nap=t=>new Promise(r=>setTimeout(r,t));
async function call(path,o={}){
  let r;try{r=await fetch(I+path,o)}catch(e){throw err('net')}
  const j=await r.json().catch(()=>({}));if(r.ok)return j;
  const m=((j.error_description||j.msg||j.error||'')+'').toLowerCase();
  throw err(r.status===429?'many':r.status>=500?'down':/not confirmed/.test(m)?'unconfirmed':/already (been )?registered|already exists/.test(m)?'taken':/signups? (not|are not) allowed|disabled|invite/.test(m)?'closed':/password/.test(m)&&/short|weak|length|least|character/.test(m)?'weak':/no user|invalid.*(grant|password|credential)|user not found/.test(m)?'wrong':/email/.test(m)&&/valid/.test(m)?'email':/token|expired/.test(m)?'link':r.status===404?'off':'x'+r.status);
}
const json=(m,b,t)=>({method:m,headers:{'content-type':'application/json',...(t?{authorization:'Bearer '+t}:{})},body:JSON.stringify(b)});
const form=b=>({method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams(b).toString()});
const till=j=>Date.now()+(j.expires_in||3600)*1000,pw=(m,p)=>form({grant_type:'password',username:m,password:p});
async function take(j){const u=await call('/user',{headers:{authorization:'Bearer '+j.access_token}});keep({t:j.access_token,r:j.refresh_token,x:till(j),id:u.id,email:u.email})}
// One refresh at a time, also across tabs: another tab may already hold a newer token.
async function token(force){
  const s=load();if(s&&ses&&s.id===ses.id&&s.x>ses.x)ses=s;
  if(!ses)throw err('signin');if(!force&&ses.x-Date.now()>60000)return ses.t;
  const go=async()=>{const s=load();if(s&&s.id===ses?.id&&s.t!==ses.t&&s.x-Date.now()>60000){ses=s;return ses.t}
    try{const j=await call('/token',form({grant_type:'refresh_token',refresh_token:ses.r}));keep({...ses,t:j.access_token,r:j.refresh_token||ses.r,x:till(j)});return ses.t}
    catch(e){if(['net','many','down'].includes(e.code))throw e;keep(null);tell();throw err('signin')}};
  return ref??=(navigator.locks?navigator.locks.request(K,go):go()).finally(()=>{ref=null});
}
const me=()=>ses&&{uid:ses.id,email:ses.email},tell=()=>{const id=ses?.id||null;if(id===known)return;known=id;cb?.(me(),'')};
async function api(m,q,b){
  for(let i=0;;i++){
    const t=await token(i>0);let r;try{r=await fetch(R+q,{method:m,headers:{authorization:'Bearer '+t,...(b?{'content-type':'application/json'}:{})},body:b&&JSON.stringify(b)})}catch(e){throw err('net')}
    if(r.status===401&&!i)continue;if(!r.ok)throw err(r.status===401?'signin':'x'+r.status);return r.json();
  }
}
const snap=d=>({docs:Object.entries(d).map(([id,v])=>({id,data:()=>v})),metadata:{fromCache:false}});
export function open(){
  let docs=null,sub=null,last=0;
  // An answer that was on its way while something was being saved is dropped, so it can't undo the change.
  const pull=async()=>{const w=ver;const j=await api('GET','');if(w!==ver||busy)return docs?undefined:(await nap(300),pull());last=Date.now();docs=j.docs;sub?.(snap(docs))};
  const back=()=>{if(!document.hidden&&sub&&ses&&docs&&!busy&&Date.now()-last>15000)pull().catch(()=>{})};
  document.addEventListener('visibilitychange',back);addEventListener('focus',back);addEventListener('online',back);
  addEventListener('storage',e=>{if(e.key===K){ses=load();tell()}});
  const write=async f=>{ver++;busy++;try{return await f()}finally{busy--;ver++}};
  const put=(id,v)=>write(async()=>{for(let i=0;;i++)try{await api('PUT','?id='+encodeURIComponent(id),v);break}catch(e){if(i>1||!['net','x503','x500'].includes(e.code))throw e;await nap(700*(i+1))}if(docs)docs[id]=v});
  return{
    db:{collection:()=>({doc:id=>({set:v=>put(id,v)}),onSnapshot:(f,e)=>{sub=f;pull().catch(async x=>{if(x.code==='signin')throw x;await nap(1500);return pull()}).catch(x=>{if(x.code!=='signin')e(x)})}})},
    clear:()=>write(async()=>{await api('DELETE','?id=all');docs={}}),
    // Links from the emails come first: confirming an address, or setting a new password.
    onUser:async f=>{cb=f;ses=load();const h=new URLSearchParams(location.hash.slice(1)),c=h.get('confirmation_token'),v=h.get('recovery_token');let note='';
      if(c||v){try{history.replaceState(null,'',location.pathname)}catch(e){}try{await take(await call('/verify',json('POST',{token:c||v,type:v?'recovery':'signup'})));if(v)note='newpass'}catch(e){note=e.code==='net'?'net':'link'}}
      known=note==='newpass'?undefined:ses?.id||null;f(note==='newpass'?null:me(),note)},
    signUp:async(m,p)=>{const u=await call('/signup',json('POST',{email:m,password:p}));if(!u.confirmed_at)return'mail';await take(await call('/token',pw(m,p)));tell();return'in'},
    signIn:async(m,p)=>{await take(await call('/token',pw(m,p)));tell()},
    reset:m=>call('/recover',json('POST',{email:m})),
    newPass:async p=>{await call('/user',json('PUT',{password:p},await token()));known=undefined;tell()},
    out:async()=>{for(let i=0;busy&&i<40;i++)await nap(200);if(busy)throw err('pending');const t=ses?.t;keep(null);if(t)fetch(I+'/logout',{method:'POST',headers:{authorization:'Bearer '+t}}).catch(()=>{});tell()},
    check:async p=>{const id=ses.id;await take(await call('/token',pw(ses.email,p)));if(ses.id!==id)throw err('wrong')},
    remove:async()=>{await api('DELETE','?id=account');keep(null);tell()},
    // A question for the help assistant. The answer comes back as text.
    help:async b=>{for(let i=0;;i++){const t=await token(i>0);let r;try{r=await fetch('/api/help',{method:'POST',headers:{authorization:'Bearer '+t,'content-type':'application/json'},body:JSON.stringify(b)})}catch(e){throw err('net')}
      if(r.status===401&&!i)continue;const j=await r.json().catch(()=>({}));if(!r.ok)throw err(j.error||'x'+r.status);return j}}};
}
