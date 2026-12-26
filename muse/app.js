// Điểm danh Muse. Mọi dữ liệu được mã hóa (AES-GCM, khóa sinh từ mật khẩu bằng PBKDF2)
// trước khi lưu trong trình duyệt. Trang không gửi gì ra ngoài và không lưu mật khẩu mở bảng.
{
const $=i=>document.getElementById(i),KEY='diem-danh-muse-v2',WEEK=7*864e5,ITER=600000;
let box=null,key=null,pass='',data=[],chain=Promise.resolve();
const pad=n=>String(n).padStart(2,'0');
const day=t=>{const d=new Date(t);return d.getFullYear()+'-'+pad(d.getMonth()+1)+'-'+pad(d.getDate())};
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
async function seal(){const iv=crypto.getRandomValues(new Uint8Array(12)),t=Math.max(Date.now(),box.t+1),c=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode(JSON.stringify(data)));return{v:2,t,iter:box.iter,salt:box.salt,iv:b64(iv),ct:b64(c)}}
const unseal=async(b,k)=>JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:raw(b.iv)},k,raw(b.ct))));
const isBox=b=>!!b&&b.v===2&&typeof b.salt==='string'&&typeof b.iv==='string'&&typeof b.ct==='string'&&b.iter>=1e5&&b.iter<=5e6&&Number.isFinite(b.t);

// Lưu hai nơi trong trình duyệt, khi mở lấy bản mới nhất
const db=new Promise((ok,no)=>{const q=indexedDB.open(KEY,1);q.onupgradeneeded=()=>q.result.createObjectStore('kv');q.onsuccess=()=>ok(q.result);q.onerror=()=>no(q.error)});db.catch(()=>{});
async function idb(v){const d=await db;return new Promise((ok,no)=>{const t=d.transaction('kv',v===undefined?'readonly':'readwrite'),s=t.objectStore('kv'),q=v===undefined?s.get('box'):v===null?s.delete('box'):s.put(v,'box');t.oncomplete=()=>ok(q.result);t.onerror=t.onabort=()=>no(t.error)})}
async function read(){
  let a=null,b=null;
  try{a=JSON.parse(localStorage.getItem(KEY))}catch(e){}
  try{b=await idb()}catch(e){}
  a=isBox(a)?a:null;b=isBox(b)?b:null;
  return a&&b?(b.t>a.t?b:a):a||b;
}
async function write(b){let ok=false;try{localStorage.setItem(KEY,JSON.stringify(b));ok=true}catch(e){}try{await idb(b);ok=true}catch(e){}if(!ok)throw Error('store')}
function save(){
  tick();const k=key;
  chain=chain.then(async()=>{if(!k||k!==key)return;const b=await seal();if(k!==key)return;await write(b);box=b;say('Đã lưu')}).catch(()=>say('Chưa lưu được. Kiểm tra bộ nhớ trình duyệt rồi thử lại.',true));
  return chain;
}

// Bảng
const clean=x=>({id:str(x.id)||crypto.randomUUID(),name:str(x.name),email:str(x.email).trim(),pass:str(x.pass),used:num(x.used)||(num(x.reset)?num(num(x.reset)-WEEK):0),reset:num(x.reset),at:num(x.at)});
const touch=r=>{r.at=Date.now();return save()};
const views=new Map();
function view(r){
  const v={r},field=(k,label,type='text')=>{const i=el('input',{type,value:r[k],autocomplete:'off',spellcheck:false,oninput(){v.r[k]=i.value;touch(v.r)}});i.setAttribute('aria-label',label);v[k]=i;return i};
  const wrap=(c,l,x)=>el('div',{className:c},el('span',{className:'cap',textContent:l}),x);
  const p=field('pass','Mật khẩu Muse');p.className='hide';
  const show=el('button',{type:'button',textContent:'Hiện',onclick(){show.textContent=p.classList.toggle('hide')?'Hiện':'Ẩn'}});
  const copy=el('button',{type:'button',textContent:'Chép',async onclick(){try{await navigator.clipboard.writeText(v.r.pass);copy.textContent='Xong';setTimeout(()=>copy.textContent='Chép',1200)}catch(e){say('Trình duyệt không cho chép. Bấm Hiện rồi chép tay.',true)}}});
  v.box=el('input',{type:'checkbox',onchange(){const x=v.r;if(v.box.checked){v.prev=[x.used,x.reset];x.used=Date.now();x.reset=x.used+WEEK}else{[x.used,x.reset]=v.prev||[0,0];v.prev=null}touch(x)}});
  v.used=el('input',{type:'date',onchange(){const now=Date.now(),s=v.used.value;let t=s?new Date(s+'T23:59').getTime():0;if(s===day(now))t=now;if(t>now||t<0)return;v.prev=null;v.r.used=t;v.r.reset=t?t+WEEK:0;touch(v.r)},onblur(){if(v.used.value>day(Date.now()))say('Ngày dùng gần nhất không thể ở tương lai.',true);setTimeout(tick)}});
  v.reset=el('input',{type:'date',onchange(){const t=v.reset.value?new Date(v.reset.value+'T00:00').getTime():0;if(t>=0){v.r.reset=t;touch(v.r)}},onblur(){setTimeout(tick)}});
  v.used.setAttribute('aria-label','Dùng gần nhất');v.reset.setAttribute('aria-label','Ngày mở lại');v.st=el('div',{});
  const del=el('button',{type:'button',className:'del',textContent:'Xóa',onclick(){if(del.classList.toggle('sure')){del.textContent='Xóa hẳn';setTimeout(()=>{del.classList.remove('sure');del.textContent='Xóa'},4000)}else{data=data.filter(x=>x!==v.r);draw();save()}}});
  v.el=el('div',{className:'row'},wrap('f-name','Tên',field('name','Tên')),wrap('f-email','Email',field('email','Email','email')),wrap('f-pass','Mật khẩu',el('div',{className:'pw'},p,show,copy)),
    wrap('f-now','Hết lượt',el('label',{className:'now'},v.box,'Bây giờ')),wrap('f-used','Dùng gần nhất',v.used),wrap('f-reset','Ngày mở lại',v.reset),wrap('f-st','Còn lại',v.st),el('div',{className:'f-del'},del));
  return v;
}
function draw(){
  const ids=new Set(data.map(r=>r.id));
  for(const [id,v] of views)if(!ids.has(id)){v.el.remove();views.delete(id)}
  data.forEach((r,i)=>{let v=views.get(r.id);if(v)v.r=r;else views.set(r.id,v=view(r));if($('rows').children[i]!==v.el)$('rows').insertBefore(v.el,$('rows').children[i]||null)});
  tick();
}
const put=(i,v)=>{if(i!==document.activeElement&&i.value!==v)i.value=v};
function tick(){
  if(!key)return;const now=Date.now(),wait=[];
  for(const v of views.values()){
    const d=v.r,w=d.reset>now;if(w)wait.push(d);
    for(const k of ['name','email','pass'])put(v[k],d[k]);put(v.used,d.used?day(d.used):'');put(v.reset,w?day(d.reset):'');
    v.box.checked=w&&day(d.used)===day(now);const s=w?left(d.reset-now):'Dùng được';if(v.st.textContent!==s)v.st.textContent=s;v.st.className='st'+(w?'':' ok');
  }
  $('empty').hidden=data.length>0;$('sum').textContent='Dùng được '+(data.length-wait.length)+'/'+data.length+' tài khoản';
  const n=wait.sort((a,b)=>a.reset-b.reset)[0];$('next').textContent=n?'Mở lại sớm nhất: '+(n.name||n.email||'chưa đặt tên')+', còn '+left(n.reset-now):'';
}
$('add').onclick=()=>{const r=clean({name:'Muse '+(data.length+1),at:Date.now()});data.push(r);draw();save();views.get(r.id).email.focus()};
$('exp').onclick=async()=>{await chain;const a=el('a',{href:URL.createObjectURL(new Blob([JSON.stringify(await seal())],{type:'application/json'})),download:'Diem danh Muse '+day(Date.now())+'.json'});a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000);say('Đã lưu file. Mở file này cần đúng mật khẩu.')};
$('imp').onclick=()=>$('file').click();
$('file').onchange=async()=>{
  const f=$('file').files[0];if(!f)return;let j;
  try{j=JSON.parse(await f.text())}catch(e){j=null}
  $('file').value='';let list=Array.isArray(j)?j:j&&Array.isArray(j.rows)?j.rows:null;
  if(isBox(j)){try{list=await unseal(j,await derive(pass,j.salt,j.iter))}catch(e){return say('File này được khóa bằng mật khẩu khác.',true)}}
  if(!list)return say('File này không phải bản dự phòng của bảng điểm danh.',true);
  let add=0,upd=0;
  for(const x of list.map(clean)){
    if(!x.email&&!x.pass&&!x.reset&&!x.used)continue;
    const old=data.find(r=>r.id===x.id||(x.email&&r.email.trim().toLowerCase()===x.email.toLowerCase()));
    if(!old){data.push(x);add++}else if(x.at>old.at){Object.assign(old,x,{id:old.id});upd++}
  }
  draw();await save();say('Đã thêm '+add+', cập nhật '+upd+' tài khoản');
};

// Khóa và mở
function lock(){
  key=null;pass='';data=[];views.clear();$('rows').replaceChildren();$('board').hidden=true;$('login').hidden=false;$('sum').textContent='Đang khóa';$('next').textContent='';say('');
  const fresh=!box;$('lt').textContent=fresh?'Đặt mật khẩu để bắt đầu':'Nhập mật khẩu để mở bảng';$('lhelp').textContent=fresh?'Ít nhất 10 ký tự. Quên mật khẩu này thì không ai mở lại được dữ liệu.':'';$('lhelp').hidden=!fresh;
  $('l2').hidden=!fresh;$('p2').required=fresh;$('p1').autocomplete=fresh?'new-password':'current-password';$('p1').value=$('p2').value='';$('go').textContent=fresh?'Tạo bảng':'Mở bảng';$('restore').hidden=!fresh;$('wipe').hidden=fresh;$('wipe').textContent='Quên mật khẩu';$('err').textContent='';sure=false;
}
let sure=false;
$('login').onsubmit=async e=>{
  e.preventDefault();const p=$('p1').value,bad=t=>{$('err').textContent=t};bad('');
  if(!box&&[...p].length<10)return bad('Mật khẩu cần ít nhất 10 ký tự.');
  if(!box&&p!==$('p2').value)return bad('Hai lần nhập không giống nhau.');
  $('go').disabled=true;
  try{
    const now=await read();if(now)box=now;
    const fresh=!box,b=box||{v:2,t:0,iter:ITER,salt:b64(crypto.getRandomValues(new Uint8Array(16)))},k=await derive(p,b.salt,b.iter);
    let rows=[];if(!fresh)try{rows=await unseal(b,k)}catch(x){$('p1').select();return bad('Sai mật khẩu.')}
    box=b;key=k;pass=p;data=rows.map(clean);$('p1').value=$('p2').value='';$('login').hidden=true;$('board').hidden=false;draw();
    if(fresh)await save();navigator.storage?.persist?.().catch(()=>{});
  }catch(x){bad('Chưa mở được. Tải lại trang rồi thử lại.')}finally{$('go').disabled=false}
};
$('out').onclick=async()=>{await chain;lock()};
$('restore').onclick=()=>$('rfile').click();
$('rfile').onchange=async()=>{
  const f=$('rfile').files[0];if(!f)return;let j=null;try{j=JSON.parse(await f.text())}catch(e){}$('rfile').value='';
  if(!isBox(j)){$('err').textContent='File này chưa khóa bằng mật khẩu. Đặt mật khẩu trước, rồi bấm Mở bản dự phòng trong bảng.';return}
  await write(j);box=j;lock();
};
$('wipe').onclick=async()=>{
  if(!sure){sure=true;$('err').textContent='Không thể lấy lại mật khẩu. Bấm lần nữa sẽ xóa hết dữ liệu trên máy này để làm lại từ đầu.';$('wipe').textContent='Xóa hết và làm lại';return}
  try{localStorage.removeItem(KEY)}catch(e){}try{await idb(null)}catch(e){}box=null;lock();
};
addEventListener('storage',e=>{
  if(e.key!==KEY)return;let b=null;try{b=JSON.parse(e.newValue)}catch(x){}
  if(!isBox(b)){box=null;return lock()}if(box&&b.t<=box.t)return;
  if(!key||!box||b.salt!==box.salt){box=b;return lock()}
  const k=key;unseal(b,k).then(rows=>{if(k!==key||b.t<=box.t)return;box=b;data=rows.map(clean);draw()}).catch(()=>{box=b;lock()});
});
setInterval(tick,1000);
read().then(b=>{box=b;lock()});
}
