// Điểm danh Muse. Dữ liệu được mã hóa trong trình duyệt (AES-GCM, khóa sinh từ mật khẩu
// bằng PBKDF2) rồi mới đưa lên Firestore. Trang không lưu mật khẩu mở bảng.
import * as cloud from './cloud.js';
import {config} from './config.js';
{
const $=i=>document.getElementById(i),KEY='diem-danh-muse-v2',WEEK=7*864e5,ITER=600000,MAX=12;
let box=null,key=null,pass='',data=[],gone={},uid='',stop=null,dirty=0,saving=false,timer=0,old=null;
cloud.init(config);
const pad=n=>String(n).padStart(2,'0');
const day=t=>{const d=new Date(t);return d.getFullYear()+'-'+pad(d.getMonth()+1)+'-'+pad(d.getDate())};
const stamp=t=>{const d=new Date(t);return day(t)+'T'+pad(d.getHours())+':'+pad(d.getMinutes())};
const left=ms=>{const m=Math.ceil(ms/6e4),d=Math.floor(m/1440),h=Math.floor(m%1440/60);return (d?d+' ngày ':'')+(d||h?h+' giờ ':'')+m%60+' phút'};
const say=(t,b)=>{$('msg').textContent=t;$('msg').className=b?'bad':''};
const num=v=>Number.isFinite(v)&&v>0?v:0,str=v=>v==null?'':String(v);
const el=(tag,p,...k)=>{const e=Object.assign(document.createElement(tag),p);e.append(...k);return e};

// Mã hóa
const b64=u=>{let s='';for(const x of new Uint8Array(u))s+=String.fromCharCode(x);return btoa(s)};
const raw=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function derive(p,salt,iter){
  const k=await crypto.subtle.importKey('raw',new TextEncoder().encode(p.normalize('NFC')),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:raw(salt),iterations:iter},k,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
async function seal(base){const iv=crypto.getRandomValues(new Uint8Array(12)),t=Math.max(Date.now(),(base||box).t+1),c=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode(JSON.stringify({rows:data,gone})));return{v:2,t,iter:box.iter,salt:box.salt,iv:b64(iv),ct:b64(c)}}
const unseal=async(b,k)=>JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:raw(b.iv)},k,raw(b.ct))));
const isBox=b=>!!b&&b.v===2&&typeof b.salt==='string'&&typeof b.iv==='string'&&typeof b.ct==='string'&&b.iter>=1e5&&b.iter<=5e6&&Number.isFinite(b.t);

// Bản cũ chỉ lưu trên máy này (trước khi có đồng bộ): đọc để chuyển lên, chuyển xong thì xóa
function idb(del){return new Promise((ok,no)=>{const q=indexedDB.open(KEY,1);q.onupgradeneeded=()=>q.result.createObjectStore('kv');q.onerror=()=>no(q.error);q.onsuccess=()=>{const t=q.result.transaction('kv',del?'readwrite':'readonly'),s=t.objectStore('kv'),r=del?s.delete('box'):s.get('box');t.oncomplete=()=>{ok(r.result);q.result.close()};t.onerror=()=>{no(t.error);q.result.close()}}})}
async function readLocal(){
  let x=null,y=null;try{x=JSON.parse(localStorage.getItem(KEY))}catch(e){}try{y=await idb()}catch(e){}
  x=isBox(x)?x:null;y=isBox(y)?y:null;return x&&y?(y.t>x.t?y:x):x||y;
}
async function dropLocal(){try{localStorage.removeItem(KEY)}catch(e){}try{await idb(true)}catch(e){}}

// Gộp hai bản: mỗi tài khoản lấy lần sửa mới nhất, nhớ cả dòng đã xóa
const unpack=x=>Array.isArray(x)?{rows:x.map(clean),gone:{}}:{rows:(x.rows||[]).map(clean),gone:{...x.gone}};
function merge(p){
  for(const [id,t] of Object.entries(p.gone))gone[id]=Math.max(gone[id]||0,num(t));
  for(const r of p.rows){const o=data.find(x=>x.id===r.id);if(!o)data.push(r);else if(r.at>o.at)Object.assign(o,r)}
  data=data.filter(r=>!(gone[r.id]>=r.at));
}
function save(wait=500){dirty++;tick();say('Đang lưu…');clearTimeout(timer);timer=setTimeout(sync,wait)}
async function sync(){
  clearTimeout(timer);if(saving||!key||!dirty)return;
  saving=true;const k=key,n=dirty;
  try{
    const b=await cloud.put(uid,async now=>{
      if(k!==key)throw Error('locked');
      if(isBox(now)&&now.t!==box.t){if(now.salt!==box.salt)throw Error('rekey');merge(unpack(await unseal(now,k)));box=now}
      return seal();
    });
    if(k===key){box=b;if(dirty===n){dirty=0;say('Đã lưu, máy nào cũng thấy')}draw()}
  }catch(e){
    if(k===key){if(e.message==='rekey')say('Mật khẩu vừa được đổi ở máy khác. Tải lại trang rồi đăng nhập lại.',true);else{say('Chưa lưu được, đang thử lại…',true);timer=setTimeout(sync,4000)}}
  }
  saving=false;if(k===key&&dirty&&dirty!==n)sync();
}
async function remote(b){
  const k=key;if(!k||!isBox(b)||b.t<=box.t||b.salt!==box.salt)return;
  try{const p=unpack(await unseal(b,k));if(k!==key||b.t<=box.t)return;if(!dirty){data=[];gone={}}merge(p);box=b;draw()}catch(e){}
}

// Bảng
const clean=x=>({id:str(x.id)||crypto.randomUUID(),name:str(x.name),email:str(x.email).trim(),pass:str(x.pass),used:num(x.used)||(num(x.reset)?num(num(x.reset)-WEEK):0),reset:num(x.reset),hard:x.hard===true,busy:x.busy===true,made:Math.min(99,Math.floor(num(x.made))),since:num(x.since),at:num(x.at)});
const touch=(r,wait)=>{r.at=Date.now();save(wait)};
// Số video của đợt này. Tự về 0 khi tới ngày mở lại, hoặc 7 ngày sau video đầu tiên của đợt.
const made=(d,now=Date.now())=>d.made&&now<d.since+WEEK&&!(d.reset&&d.reset<=now&&d.since<d.reset)?d.made:0;
const setMade=(d,n)=>{if(!made(d))d.since=Date.now();d.made=Math.max(0,Math.min(99,n));touch(d)};
// Thứ tự: đang dùng, dùng được, đang chờ (mở lại sớm nhất trước), khó tạo
const rank=(d,now)=>d.busy?0:d.hard?3:d.reset>now||made(d,now)>=MAX?2:1;
const opens=(d,now)=>d.reset>now?d.reset:d.since+WEEK;
function place(){
  // Đang gõ hoặc đang bấm +/− thì chưa dời dòng, để khỏi bấm nhầm sang tài khoản khác
  const f=document.activeElement;if(f&&f.closest('#rows')&&(f.closest('.cnt')||f.matches('input:not([type=checkbox])')))return;
  const now=Date.now(),box=$('rows');
  data.map((d,i)=>({d,i,g:rank(d,now)})).sort((x,y)=>x.g-y.g||(x.g===2?opens(x.d,now)-opens(y.d,now):0)||x.i-y.i)
    .forEach(({d},i)=>{const e=views.get(d.id)?.el;if(e&&box.children[i]!==e)box.insertBefore(e,box.children[i]||null)});
}
$('rows').addEventListener('focusout',()=>setTimeout(place));
const views=new Map();
function view(r){
  const v={r},field=(k,label,type='text')=>{const i=el('input',{type,value:r[k],autocomplete:'off',spellcheck:false,oninput(){v.r[k]=i.value;touch(v.r)}});i.setAttribute('aria-label',label);v[k]=i;return i};
  const wrap=(c,l,x)=>el('div',{className:c},el('span',{className:'cap',textContent:l}),x);
  const p=field('pass','Mật khẩu Muse');p.className='hide';
  const show=el('button',{type:'button',textContent:'Hiện',onclick(){show.textContent=p.classList.toggle('hide')?'Hiện':'Ẩn'}});
  const copy=el('button',{type:'button',textContent:'Chép',async onclick(){try{await navigator.clipboard.writeText(v.r.pass);copy.textContent='Xong';setTimeout(()=>copy.textContent='Chép',1200)}catch(e){say('Trình duyệt không cho chép. Bấm Hiện rồi chép tay.',true)}}});
  v.box=el('input',{type:'checkbox',onchange(){const x=v.r;if(v.box.checked){v.prev=[x.used,x.reset,x.busy];x.used=Date.now();x.reset=x.used+WEEK;x.busy=false}else{[x.used,x.reset,x.busy]=v.prev||[0,0,x.busy];v.prev=null}touch(x)}});
  v.used=el('input',{type:'datetime-local',onchange(){const now=Date.now(),s=v.used.value;const t=s?new Date(s).getTime():0;if(t>now||t<0)return;v.prev=null;v.r.used=t;v.r.reset=t?t+WEEK:0;touch(v.r)},onblur(){if(v.used.value>stamp(Date.now()))say('Giờ dùng gần nhất không thể ở tương lai.',true);setTimeout(tick)}});
  v.reset=el('input',{type:'datetime-local',onchange(){const t=v.reset.value?new Date(v.reset.value).getTime():0;if(t>=0){v.r.reset=t;touch(v.r)}},onblur(){setTimeout(tick)}});
  v.used.setAttribute('aria-label','Dùng gần nhất');v.reset.setAttribute('aria-label','Ngày mở lại');v.st=el('div',{});
  v.made=el('input',{type:'text',inputMode:'numeric',autocomplete:'off',onfocus(){v.made.select()},oninput(){const n=parseInt(v.made.value,10);if(n>=0)setMade(v.r,n)},onblur(){setTimeout(tick)}});v.made.setAttribute('aria-label','Số video đã tạo đợt này');
  const step=(t,n,l)=>{const b=el('button',{type:'button',textContent:t,onclick(){setMade(v.r,made(v.r)+n)}});b.setAttribute('aria-label',l);return b};
  v.busy=el('button',{type:'button',textContent:'Đang dùng',onclick(){v.r.busy=!v.r.busy;touch(v.r)}});
  v.hard=el('input',{type:'checkbox',title:'Cần xác thực, khó tạo video',onchange(){v.r.hard=v.hard.checked;touch(v.r)}});v.hard.setAttribute('aria-label','Cần xác thực, khó tạo video');
  const del=el('button',{type:'button',className:'del',textContent:'Xóa',onclick(){if(del.classList.toggle('sure')){del.textContent='Xóa hẳn';setTimeout(()=>{del.classList.remove('sure');del.textContent='Xóa'},4000)}else{gone[v.r.id]=Date.now();data=data.filter(x=>x!==v.r);draw();save()}}});
  v.el=el('div',{className:'row'},wrap('f-busy','Đánh dấu',v.busy),wrap('f-name','Tên',field('name','Tên')),wrap('f-email','Email',field('email','Email','email')),wrap('f-pass','Mật khẩu',el('div',{className:'pw'},p,show,copy)),
    wrap('f-made','Đã tạo /'+MAX,el('div',{className:'cnt'},step('−',-1,'Bớt 1 video'),v.made,step('+',1,'Thêm 1 video'))),wrap('f-now','Hết lượt',el('label',{className:'now'},v.box,'Bây giờ')),wrap('f-used','Dùng gần nhất',v.used),wrap('f-reset','Ngày mở lại',v.reset),wrap('f-st','Còn lại',v.st),el('div',{className:'f-del'},del),el('label',{className:'f-hard',title:'Cần xác thực, khó tạo video'},el('span',{textContent:'Khó tạo'}),v.hard));
  return v;
}
function draw(){
  const ids=new Set(data.map(r=>r.id));
  for(const [id,v] of views)if(!ids.has(id)){v.el.remove();views.delete(id)}
  data.forEach(r=>{let v=views.get(r.id);if(v)v.r=r;else{views.set(r.id,v=view(r));$('rows').append(v.el)}});
  tick();
}
const put=(i,v)=>{if(i!==document.activeElement&&i.value!==v)i.value=v};
function tick(){
  if(!key)return;const now=Date.now(),wait=[];
  for(const v of views.values()){
    const d=v.r,w=d.reset>now;if(w)wait.push(d);
    for(const k of ['name','email','pass'])put(v[k],d[k]);put(v.used,d.used?stamp(d.used):'');put(v.reset,w?stamp(d.reset):'');
    v.box.checked=w&&day(d.used)===day(now);const n=made(d,now);put(v.made,String(n));v.hard.checked=d.hard;v.el.classList.toggle('part',!w&&!d.hard&&n>0&&n<MAX);v.el.classList.toggle('full',!w&&!d.hard&&n>=MAX);v.busy.setAttribute('aria-pressed',d.busy);v.el.classList.toggle('busy',d.busy);v.el.classList.toggle('free',rank(d,now)===1);v.el.classList.toggle('hard',d.hard&&!d.busy);const s=w?left(d.reset-now):d.hard?'Cần xác thực':n>=MAX?'Đủ '+MAX+' video':n?'Còn '+(MAX-n)+' video':'Dùng được';if(v.st.textContent!==s)v.st.textContent=s;v.st.className='st'+(w?'':' ok');
  }
  place();$('empty').hidden=data.length>0;const ok=data.filter(d=>!d.hard&&d.reset<=now&&made(d,now)<MAX).length,hard=data.filter(d=>d.hard).length;$('sum').textContent='Dùng được '+ok+'/'+data.length+' tài khoản'+(hard?', '+hard+' cần xác thực':'');
  const n=wait.sort((a,b)=>a.reset-b.reset)[0];$('next').textContent=n?'Mở lại sớm nhất: '+(n.name||n.email||'chưa đặt tên')+', còn '+left(n.reset-now):'';
}
$('add').onclick=()=>{const r=clean({name:'Muse '+(data.length+1),at:Date.now()});data.push(r);draw();save();views.get(r.id).email.focus()};
$('exp').onclick=async()=>{const a=el('a',{href:URL.createObjectURL(new Blob([JSON.stringify(await seal())],{type:'application/json'})),download:'Diem danh Muse '+day(Date.now())+'.json'});a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000);say('Đã lưu file. Mở file này cần đúng mật khẩu.')};
$('imp').onclick=()=>$('file').click();
$('file').onchange=async()=>{
  const f=$('file').files[0];if(!f)return;let j;
  try{j=JSON.parse(await f.text())}catch(e){j=null}
  $('file').value='';let list=Array.isArray(j)?j:j&&Array.isArray(j.rows)?j.rows:null;
  if(isBox(j)){try{list=unpack(await unseal(j,await derive(pass,j.salt,j.iter))).rows}catch(e){return say('File này được khóa bằng mật khẩu khác.',true)}}
  if(!list)return say('File này không phải bản dự phòng của bảng điểm danh.',true);
  const [n,u]=bring(list);say('Đã thêm '+n+', cập nhật '+u+' tài khoản. Đang lưu…');
};
function bring(list){
  let add=0,upd=0;
  for(const x of list.map(clean)){
    if(!x.email&&!x.pass&&!x.reset&&!x.used)continue;
    const old=data.find(r=>r.id===x.id||(x.email&&r.email.trim().toLowerCase()===x.email.toLowerCase()));
    if(!old){if(gone[x.id])x.id=crypto.randomUUID();if(!x.at)x.at=Date.now();data.push(x);add++}else if(x.at>old.at){Object.assign(old,x,{id:old.id});upd++}
  }
  draw();if(add||upd)save();return [add,upd];
}

// Khóa và mở
function lock(){
  stop?.();stop=null;clearTimeout(timer);key=null;pass=uid='';box=old=null;data=[];gone={};dirty=0;
  views.clear();$('rows').replaceChildren();$('old').hidden=$('board').hidden=true;$('login').hidden=false;$('sum').textContent='Đang khóa';$('next').textContent='';say('');$('err').textContent='';$('p1').value='';
}
const why=c=>/invalid-credential|wrong-password|user-not-found|invalid-login/.test(c)?'Sai email hoặc mật khẩu.':/invalid-email/.test(c)?'Email chưa đúng dạng.':/too-many/.test(c)?'Sai quá nhiều lần. Đợi một lúc rồi thử lại.':/network|unavailable/.test(c)?'Không kết nối được. Kiểm tra mạng rồi thử lại.':/permission-denied/.test(c)?'Tài khoản này không có quyền mở bảng.':'Chưa mở được. Tải lại trang rồi thử lại.';
const newBox=()=>({v:2,t:0,iter:ITER,salt:b64(crypto.getRandomValues(new Uint8Array(16)))});
function ask(kind,b){old={kind,b};$('oldt').textContent=kind==='cloud'?'Dữ liệu trên mạng đang khóa bằng mật khẩu cũ. Nhập mật khẩu cũ để mở lại.':'Máy này còn dữ liệu cũ khóa bằng mật khẩu khác. Nhập mật khẩu đã đặt lúc đó để chuyển lên.';$('oldp').value='';$('old').hidden=false;$('add').disabled=$('imp').disabled=$('exp').disabled=kind==='cloud';$('oldx').hidden=kind==='cloud'}
const begin=()=>{$('add').disabled=$('imp').disabled=$('exp').disabled=false;stop=cloud.watch(uid,remote,()=>say('Mất kết nối đồng bộ. Tải lại trang để tiếp tục.',true))};
async function local(){
  const b=await readLocal();if(!b)return;
  try{bring(unpack(await unseal(b,await derive(pass,b.salt,b.iter))).rows)}catch(e){return ask('local',b)}
  await settle();
}
async function settle(){if(dirty){await sync();if(dirty)return}await dropLocal()}
$('login').onsubmit=async e=>{
  e.preventDefault();$('err').textContent='';$('go').disabled=true;
  try{
    const p=$('p1').value,id=await cloud.login($('mail').value.trim(),p),b=await cloud.get(id);
    let rows={rows:[],gone:{}},stuck=null;const nb=isBox(b)?b:newBox();let k=await derive(p,nb.salt,nb.iter),use=nb;
    if(isBox(b))try{rows=unpack(await unseal(b,k))}catch(x){stuck=b;use=newBox();k=await derive(p,use.salt,use.iter)}
    uid=id;box=use;key=k;pass=p;({rows:data,gone}=rows);$('p1').value='';$('login').hidden=true;$('board').hidden=false;draw();
    if(stuck)ask('cloud',stuck);else{begin();await local()}
  }catch(x){lock();$('err').textContent=why(x.code||'')}
  $('go').disabled=false;
};
$('old').onsubmit=async e=>{
  e.preventDefault();const {kind,b}=old;let p;
  try{p=unpack(await unseal(b,await derive($('oldp').value,b.salt,b.iter)))}catch(x){return say('Mật khẩu cũ chưa đúng.',true)}
  $('oldp').value='';
  if(kind==='local'){bring(p.rows);$('old').hidden=true;return settle()}
  // Đã mở được bằng mật khẩu cũ: khóa lại toàn bộ bằng mật khẩu đang dùng
  try{const nb=await cloud.put(uid,async now=>{if(!now||now.t!==b.t)throw Error('changed');data=p.rows;gone=p.gone;return seal(b)});box=nb;$('old').hidden=true;draw();say('Đã mở lại bằng mật khẩu mới');begin();await local()}
  catch(x){say('Chưa mở lại được. Tải lại trang rồi thử lại.',true)}
};
$('oldx').onclick=()=>{$('old').hidden=true};
$('out').onclick=async()=>{if(dirty)await sync();if(dirty)return say('Chưa lưu xong. Đợi vài giây rồi bấm Khóa lại.',true);const l=cloud.logout();lock();await l};
addEventListener('beforeunload',e=>{if(dirty){sync();e.preventDefault()}});
setInterval(tick,1000);
$('login').hidden=false;
}
