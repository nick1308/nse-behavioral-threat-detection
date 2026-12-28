'use strict';

// Everything displayed here comes from the v2 workspace. No case labels or demo fixtures.
const $ = id => document.getElementById(id);
const esc = value => String(value ?? '').replace(/[&<>"']/g, ch =>
  ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'})[ch]);
const paths = {
  grid:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  folder:'M2 6a2 2 0 0 1 2-2h6l2 3h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2z M2 10h20',
  users:'M15 21v-2a5 5 0 0 0-5-5H7a5 5 0 0 0-5 5v2 M12 7a3.5 3.5 0 1 1-7 0 3.5 3.5 0 1 1 7 0 M16 4a3.5 3.5 0 0 1 0 7 M17 15q5 .5 5 6',
  pulse:'M1 12h5l4-9 4 18 4-9h5',
  plus:'M12 8v8m-4-4h8 M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0',
  shield:'M12 2 21 6v6q0 6-9 10-9-4-9-10V6Z M8 12l3 3 5-6',
  database:'M21 5a9 3 0 1 1-18 0 9 3 0 1 1 18 0 M3 5v14a9 3 0 0 0 18 0V5 M3 12a9 3 0 0 0 18 0',
  swap:'m8 8 4-4 4 4M8 16l4 4 4-4',
  user:'M16 8a4 4 0 1 1-8 0 4 4 0 1 1 8 0M4 21a8 6 0 0 1 16 0',
  right:'m9 6 6 6-6 6',left:'m15 6-6 6 6 6',down:'m6 9 6 6 6-6',
  menu:'M3 6h18M3 12h18M3 18h18',layers:'m2 7 10-5 10 5-10 5z M2 12l10 5 10-5 M2 17l10 5 10-5',
  refresh:'M21 10a9 9 0 0 0-15-5L3 8M3 3v5h5m-5 6a9 9 0 0 0 15 5l3-3m0 5v-5h-5',
  help:'M9 9a3 3 0 1 1 4 2.8q-1 .4-1 2.2M12 17h.01 M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0',
  info:'M12 11v5m0-9v.1 M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0',
  download:'M12 3v12m-5-5 5 5 5-5M3 15v4a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-4',
  play:'M6 4q0-1 1-1l13 8q1 1 0 2L7 21q-1 0-1-1z',
  arrow:'M4 12h16m-7-7 7 7-7 7',close:'M6 6l12 12M6 18 18 6',
  alert:'M10 4q2-3 4 0l8 14q1 3-2 3H4q-3 0-2-3z M12 9v4m0 4h.01',
  search:'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0m-2 5 6 6',
  api:'m8 6-6 6 6 6m8-12 6 6-6 6M14 4l-4 16',
  robot:'M6 7h12q3 0 3 3v7q0 3-3 3H6q-3 0-3-3v-7q0-3 3-3zM12 7V3H9M8 12v3m8-3v3M1 12v3m22-3v3',
  lock:'M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3 M12 14v3',
};
const svgIcon = name => `<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="${paths[name]}"/></svg>`;
const icon = name => '<i>'+svgIcon(name)+'</i>';
document.querySelectorAll('[data-icon]').forEach(i => i.innerHTML = svgIcon(i.dataset.icon));
const number = n => Number(n).toLocaleString('en-US');
const stamp = (at, opts) => new Date(at).toLocaleString('en-GB',{timeZone:'Asia/Kolkata',...opts});
const date = at => stamp(at,{day:'2-digit',month:'short',year:'numeric'});
const time = at => stamp(at,{hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false});
const full = at => date(at)+' · '+time(at);
const title = s => s==='API_REQUEST' ? 'API request' : s.charAt(0).toUpperCase()+s.slice(1).toLowerCase().replaceAll('_',' ');
const options = (items, selected) => Object.entries(items).map(([value,text]) =>
  `<option value="${esc(value)}" ${selected===value?'selected':''}>${esc(text)}</option>`).join('');
const patterns = {
  account_takeover:['Account takeover','#e8696a','#fff0f0','lock'],
  api_abuse:['API abuse','#5684de','#ebf2ff','api'],
  automated_trading:['Automated trading','#eba339','#fff4df','robot']
};
const statuses = {open:'Open',investigating:'Investigating',escalated:'Escalated',legitimate:'Legitimate',resolved:'Resolved'};
const views = {
  overview:['Overview','Risk overview','Investigation queue'],
  cases:['Investigations','Investigations','Case queue'],
  accounts:['Accounts','Accounts','Monitored accounts'],
  events:['Event log','Event log','Scored events']
};
const presets = {demo:'Standard · 500 accounts',development:'Quick · 50 accounts',stress:'Stress · 550 accounts',
  session:'Session comparison · 2 accounts',broker:'Broker activity · 500 accounts',
  orders:'Order verification · 5 tickets'};
const tag = s => `<span class="tag ${esc(s)}">${statuses[s]}</span>`;
const glyph = ([name,tone,tint,key]) => `<i class="glyph" style="--tone:${tone};--tint:${tint}">${svgIcon(key)}</i>`;
const pair = (label,value) => `<div class="pair"><span>${esc(label)}</span><b>${esc(value)}</b></div>`;
function risk(score) {
  const color = score >= 70 ? '#d84850' : score >= 50 ? '#ac6500' : '#007b70';
  const value = Math.min(score < 50 ? 49.9 : score < 70 ? 69.9 : 100,Number(score.toFixed(1)));
  return `<span class="risk" style="--tone:${color}" title="Priority ${score.toFixed(2)} of 100"><b>${value}</b><i class="meter"><span style="width:${score}%"></span></i></span>`;
}
let demo = sessionStorage.getItem('sentinel-view') !== 'submitted';
let key = '', view = 'overview', snapshot = null, filters = {}, offset = 0;
let busy = false, loading = false, queryId = 0, modalId = 0, toastTimer, debounce, pageRows = [];
const dialog = $('modal');
const limit = () => view==='overview' ? 6 : 20;
const path = () => view==='overview' ? 'cases' : view;
const revision = s => [s.generation,s.events,s.revisions,s.model_ready,s.order_responses].join('/');
const scope = () => ({demo,generation:demo?snapshot?.generation:null});

async function api(route, params={}, method='GET', body) {
  const query = new URLSearchParams();
  for (const [k,v] of Object.entries(params)) if (v!==null && v!==undefined && v!=='') query.set(k,v);
  const headers = {};
  if (key) headers.Authorization = 'Bearer '+key;
  if (body !== undefined) headers['Content-Type']='application/json';
  let response;
  try {
    response = await fetch('/v2/'+route+'?'+query,{method,headers,body:JSON.stringify(body),
      cache:'no-store',signal:AbortSignal.timeout(120000)});
  } catch { throw new Error('No response from the local service. Check the server, then refresh before retrying.'); }
  if (!response.ok) {
    const data = await response.json().catch(()=>({}));
    let reason = typeof data.detail==='string' ? data.detail : 'Request failed ('+response.status+').';
    if (Array.isArray(data.detail)) reason=data.detail.map(d=>d.loc.slice(1).join('.')+' '+d.msg).join(' · ');
    throw Object.assign(new Error(reason),{status:response.status});
  }
  return response.json();
}
function connection(ok) {
  $('connection').className = ok?'good':'bad';
  $('connection').textContent = ok?'Connected':'Disconnected';
}
function toast(text) {
  clearTimeout(toastTimer);
  $('toast').textContent=text;
  $('toast').hidden=false;
  toastTimer=setTimeout(()=>$('toast').hidden=true,3700);
}
function problem(error) {
  if (error.status===401) {
    connection(false);key='';snapshot=null;pageRows=[];$('content').hidden=true;
    $('case-count').textContent='';
    const retry=Boolean($('unlock'));
    unlock();
    if(retry){$('dialog-error').textContent='Key rejected. Check the configured API key.';$('dialog-error').hidden=false;}
    return;
  }
  if (dialog.open && $('dialog-error')) {
    $('dialog-error').hidden=false;
    $('dialog-error').textContent=error.message+(error.status===409?' Close this panel and refresh before trying again.':'');
    if(error.status===409 && $('decision')) $('decision').dataset.stale='true';
  } else {
    connection(false);
    $('message').hidden=false;
    $('message').innerHTML=esc(error.message)+' <button class="link" data-do="refresh">Refresh workspace</button>';
    $('loading').hidden=true;
  }
}
function modal(label,heading,html,drawer=false) {
  modalId++;
  dialog.className=drawer?'drawer':'';
  dialog.innerHTML=`<div class="dialog-title"><div><small>${esc(label)}</small><h2 id="modal-title">${esc(heading)}</h2></div>
    <button class="icon" data-do="close" aria-label="Close">${icon('close')}</button></div>
    <div class="dialog-body"><div id="dialog-error" role="alert" class="notice" hidden></div>${html}</div>`;
  if(!dialog.open) dialog.showModal();
  dialog.scrollTop=0;
  return modalId;
}
dialog.addEventListener('close',()=>{if(!dialog.open){modalId++; dialog.replaceChildren();}});
dialog.addEventListener('cancel',e=>{if(busy)e.preventDefault()});
function unlock() {
  modal('Restricted workspace','Connect to Sentinel',`<form id="unlock">
    <p>The local service requires the configured API key. It stays in memory until you reload this page.</p>
    <label for="key">API key</label><input id="key" type="password" autocomplete="off" required>
    <div class="actions"><button class="btn primary">Connect</button></div></form>`);
  $('key').focus();
}
function progress(label,text) {
  $('content').hidden=true;
  $('loading').hidden=false;
  $('loading').querySelector('h2').textContent=label;
  $('loading').querySelector('p').textContent=text;
}
function heading() {
  const [short,name,list]=views[view];
  $('title').textContent=name;
  $('where').textContent=short;
  $('list-title').textContent=list;
  $('view-all').hidden=view!=='overview';
  $('insights').hidden=view!=='overview';
  $('source-label').textContent=demo?'Simulation':'Submitted events';
  $('source-detail').textContent=demo?'Synthetic data':'Local workspace';
  $('source-pill').textContent=demo?'Simulation':'Submitted events';
  $('run').dataset.do=demo?'simulation':'submit';
  $('run').innerHTML=demo?icon('play')+'Run simulation':icon('plus')+'Submit event';
  document.title=name+' · Sentinel';
  document.querySelectorAll('nav a').forEach(a=>{
    if(a.dataset.view===view) a.setAttribute('aria-current','page');
    else a.removeAttribute('aria-current');
  });
}
function filtersUI() {
  const search = `<label class="search">${icon('search')}<input id="search" aria-label="Search accounts" maxlength="256" placeholder="${view==='cases'?'Search account or case ID':'Search account ID'}" type="search" value="${esc(filters.search)}"></label>`;
  const select = (k,label,opts) => `<select data-filter="${k}" aria-label="${label}">${options(opts,filters[k]||'')}</select>`;
  const patternNames=Object.fromEntries(Object.entries(patterns).map(([k,p])=>[k,p[0]]));
  $('filters').innerHTML = view==='overview' ? '' : search + (view==='cases'
    ? select('status','Case status',{'':'All statuses',pending:'Pending review',...statuses})
      +select('pattern','Risk pattern',{'':'All patterns',...patternNames})
      +select('newest','Case order',{'':'Highest risk',true:'Most recent'})
    : view==='accounts' ? select('pending','Account filter',{'':'All accounts',true:'Pending review'})
    : select('alerts','Event filter',{'':'All events',true:'Alerts only'})
      +select('disputed','Order responses',{'':'All responses',true:'Disputed orders'})
      +select('session_filter','Session evidence',{'':'Any session evidence',volume:'Unusual session total',sequence:'Session signal · experimental'}));
}

function line(values,w,h,top) {
  const points=values.map((v,i)=>[i*w/Math.max(1,values.length-1),h-v*h/top]);
  const d=points.map(([x,y],i)=>`${i?'L':'M'}${x.toFixed(2)} ${y.toFixed(2)}`).join(' ');
  return {points,d};
}
function drawStats() {
  const s=snapshot, recent=s.days.slice(-20);
  const stats=[
    ['Accounts monitored','users','#4d7bd8','#eaf1ff',s.accounts,'accounts',recent.map(d=>d.accounts),'Daily active accounts'],
    ['Events analysed','pulse','#009e91','#e0f7f3',s.events,'events',recent.map(d=>d.events),'Daily events'],
    ['Alerts triggered','alert','#df535d','#ffedef',s.alerts,'alerts',recent.map(d=>d.alerts),'Daily alerts'],
    ['Pending cases','folder','#d98b22','#fff2db',s.pending_cases,'pending',recent.map(d=>s.pending_by_day[d.day]||0),'Pending cases by event date']
  ];
  $('stats').innerHTML=stats.map(([name,symbol,color,tint,n,target,values,desc])=>{
    const {d}=line(values,100,29,Math.max(1,...values));
    return `<button class="stat" data-do="${target}" style="--tone:${color};--tint:${tint}">
      <span class="datum">${icon(symbol)}${name}</span><strong>${number(n)}</strong>
      ${values.length>1?`<svg viewBox="-1 -2 102 36" aria-hidden="true" preserveAspectRatio="none">
        <title>${desc} over the last ${values.length} active days</title>
        <defs><linearGradient id="g-${target}" x1="0" y1="0" x2="0" y2="1"><stop stop-color="${color}" stop-opacity=".22"/><stop offset="1" stop-color="${color}" stop-opacity="0"/></linearGradient></defs>
        <path d="${d} L100 34H0Z" fill="url(#g-${target})"/><path d="${d}" stroke="${color}" stroke-width="1.8" fill="none" stroke-linejoin="round"/></svg>`:''}</button>`;
  }).join('');
  const parts=Object.entries(patterns).map(([k,p])=>[...p,s.patterns[k]||0]).sort((a,b)=>b[4]-a[4]);
  let start=0;
  const arcs=parts.map(([,color,,,value])=>{
    if(!value)return '';
    const len=100*value/s.alerts;
    const gap=len===100?0:Math.min(len*.1,.9);
    const arc=`<circle cx="60" cy="60" r="50" pathLength="100" fill="none" stroke="${color}" stroke-width="14" stroke-dasharray="${len-gap} ${100-len+gap}" stroke-dashoffset="${-start}"/>`;
    start+=len;return arc;
  }).join('');
  $('donut').innerHTML=`<div class="ring"><svg aria-hidden="true" viewBox="0 0 120 120">
    ${arcs||'<circle cx="60" cy="60" r="50" stroke="#e9edf3" stroke-width="14" fill="none"/>'}</svg>
    <div><strong>${number(s.alerts)}</strong><small>Total alerts</small></div></div>
    <div class="legend">${parts.map(([name,color,,,n])=>`<div class="linekey"><i style="--tone:${color}"></i><span>${name}</span><b>${number(n)}</b></div>`).join('')}</div>`;
  drawVolume();
}
function drawVolume() {
  const chart=$('volume');
  if(view!=='overview'||!snapshot||!chart.clientWidth)return;
  const rows=snapshot.days.slice(-Number($('range').value));
  if(!rows.length){chart.innerHTML='<p class="loading-text">No activity recorded yet.</p>';return;}
  const width=chart.clientWidth-29, height=chart.clientHeight-18;
  const left=42, w=width-left-19, h=height-36;
  const values=rows.map(d=>d.events);
  const high=Math.max(...values);
  const unit=Math.pow(10,Math.floor(Math.log10(high/4)));
  const step=Math.max(1,Math.ceil(high/4/unit)*unit),top=step*4;
  const {points,d}=line(values,w,h,top);
  const ticks=Math.min(rows.length,Math.max(2,Math.floor(w/70)));
  let grid='',labels='';
  for(let i=0;i<=4;i++) {
    const y=h-i*h/4;
    grid+=`<line x1="0" x2="${w}" y1="${y}" y2="${y}" stroke="#dae4ec" stroke-dasharray="3 4"/><text x="-10" y="${y+4}" text-anchor="end">${number(i*step)}</text>`;
  }
  for(let j=0;j<ticks;j++) {
    const i=Math.round((rows.length-1)*j/Math.max(1,ticks-1));
    labels+=`<text x="${points[i][0]}" y="${h+23}" text-anchor="middle">${date(rows[i].day).slice(0,6)}</text>`;
  }
  const [x,y]=points.at(-1);
  chart.innerHTML=`<svg viewBox="0 0 ${width} ${height}" tabindex="0" aria-label="Daily event volume in IST. Use left and right arrows for exact counts." role="img">
    <defs><linearGradient id="area" x1="0" y1="0" x2="0" y2="1"><stop stop-color="#18b4a4" stop-opacity=".26"/><stop offset="1" stop-color="#18b4a4" stop-opacity=".015"/></linearGradient></defs>
    <g transform="translate(${left},9)">${grid}${labels}
    <path d="${d} L${x} ${h}H0Z" fill="url(#area)"/>
    <path d="${d}" fill="none" stroke="#069d8e" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round"/>
    <circle cx="${x}" cy="${y}" r="4" stroke="white" stroke-width="1.6" fill="#03988b"/>
    <g id="marker" visibility="hidden"><line y1="0" y2="${h}" stroke="#7b92a4" stroke-dasharray="4 3"/><circle r="5" fill="#069d8e" stroke="white" stroke-width="2"/></g></g></svg><div id="hover" aria-live="polite" hidden></div>`;
  let index=rows.length-1;
  const show=i=>{
    index=Math.max(0,Math.min(i,rows.length-1));
    const [x,y]=points[index],r=rows[index];
    $('marker').setAttribute('visibility','visible');
    $('marker').setAttribute('transform','translate('+x+',0)');
    $('marker').lastElementChild.setAttribute('cy',y);
    $('hover').innerHTML=`<b>${date(r.day)}</b>${number(r.events)} events · ${r.alerts} alerts`;
    $('hover').hidden=false;
    $('hover').style.left=Math.max(0,Math.min(x+left-42,chart.clientWidth-$('hover').offsetWidth-6))+'px';
  };
  const svg=chart.firstElementChild;
  svg.onpointermove=e=>show(Math.round((e.clientX-svg.getBoundingClientRect().left-left)/w*(rows.length-1)));
  svg.onfocus=()=>show(index);
  svg.onkeydown=e=>{if(['ArrowRight','ArrowLeft'].includes(e.key)){e.preventDefault();show(index+(e.key==='ArrowRight'?1:-1));}};
  svg.onblur=svg.onpointerleave=()=>{$('hover').hidden=true;$('marker').setAttribute('visibility','hidden');};
}
new ResizeObserver(drawVolume).observe($('volume'));
$('range').onchange=drawVolume;

const columns={
  cases:['Account ID','Risk pattern','Peak risk','Alerts','Status','Last alert'],
  accounts:['Account ID','Pending cases','Priority','Events','Last activity'],
  events:['Account ID','Event type','Risk score','Decision','Event time']
};
const fields=(k,r)=>k==='cases'?[r.account,patterns[r.peak_record.pattern][0],r.peak.toFixed(2),r.alerts,statuses[r.status],full(r.last_at)]
  : k==='accounts'?[r.account,r.pending_cases,r.priority.toFixed(2),r.event_count,full(r.last_at)]
  : [r.account_id,title(r.event_type),r.risk_score.toFixed(2),r.review?'Review':'Below threshold',full(r.timestamp)];
function tableRow(row,index,k) {
  const cells=fields(k,row);
  cells[0]=`<button data-do="inspect" data-index="${index}" title="${esc(cells[0])}">${esc(cells[0])}</button>`;
  if(k==='cases'){
    cells[1]=`<span class="datum">${glyph(patterns[row.peak_record.pattern])}${cells[1]}</span>`;
    cells[2]=risk(row.peak);cells[4]=tag(row.status);
  } else if(k==='accounts'){
    cells[2]=row.pending_cases?risk(row.priority):'<small>No pending case</small>';
    cells[3]=number(row.event_count);
  } else {
      if(filters.disputed==='true'||(demo&&snapshot.preset==='orders'))cells[1]+=' · '+esc(row.event_id);
    if(row.session_evidence?.volume_signal)cells[1]+=`<span class="session-label">${row.session_evidence.sequence_signal?'Session signal':'Unusual total'}</span>`;
    cells[2]=risk(row.risk_score);
    cells[3]=`<span class="state ${row.review?'warn':'quiet'}">${cells[3]}</span>`;
  }
  return `<tr data-row="${index}">${cells.map(c=>'<td>'+c+'</td>').join('')}<td>${icon('right')}</td></tr>`;
}
function pager(total,start,size,prefix='') {
  return `<div class="stepper"><button aria-label="Previous page" class="icon" data-do="${prefix}prev" ${start===0?'disabled':''}>${icon('left')}</button>
    <span>${Math.floor(start/size)+1} / ${Math.ceil(total/size)}</span>
    <button aria-label="Next page" class="icon" data-do="${prefix}next" ${start+size>=total?'disabled':''}>${icon('right')}</button></div>`;
}
function renderRows(result) {
  const k=path(),total=result.total;
  pageRows=result[k];$('found').textContent=view==='overview'?'':number(total)+(total===1?' result':' results');
  $('pages').innerHTML='';
  if(!pageRows.length){
    const filtered = view!=='overview'&&Object.values(filters).some(Boolean);
    $('rows').innerHTML=`<div class="empty">${icon(filtered?'search':'shield')}
      <h3>${filtered?'No matches':view==='overview'?'No pending investigations':'No records yet'}</h3>
      <p>${filtered?'Try a different account ID or remove a filter.':snapshot.events?'The current selection has no records.':'Submit an event to start monitoring accounts.'}</p>
      ${filtered?'<button class="link" data-do="clear">Clear filters</button>':''}</div>`;
    return;
  }
  $('rows').innerHTML=`<table class="${k.slice(0,-1)}-table"><thead><tr>${columns[k].map(c=>'<th scope="col">'+c+'</th>').join('')}<th aria-label="Details"></th></tr></thead>
    <tbody>${pageRows.map((r,i)=>tableRow(r,i,k)).join('')}</tbody></table>`;
  if(view!=='overview') $('pages').innerHTML=`<span>${number(offset+1)}–${number(offset+pageRows.length)} of ${number(total)}</span>${pager(total,offset,limit())}`;
}
function query() {return view==='overview'?{status:'pending'}:filters;}
async function loadPage() {
  if (!snapshot) return;
  const id=++queryId;
  const requestScope=scope();
  $('rows').setAttribute('aria-busy','true');
  try{
    const result=await api(path(),{...requestScope,...query(),offset,limit:limit()});
    if(id!==queryId)return;
    if(!result[path()].length&&offset){offset=0;return loadPage();}
    renderRows(result);
    $('rows').removeAttribute('aria-busy');
  } catch(e){
    if(id===queryId){
      $('rows').removeAttribute('aria-busy');
      $('rows').innerHTML='<p class="loading-text">Data unavailable. Refresh to retry.</p>';
      $('found').textContent='';$('pages').innerHTML='';pageRows=[];
      problem(e);
    }
  }
}
function paint() {
  const s=snapshot;
  $('order-flags').hidden=!s.disputed_orders;
  $('order-flags').textContent=(demo?'Simulation · ':'')+number(s.disputed_orders||0)+
    (s.disputed_orders===1?' order with a dispute':' orders with disputes')+' · View separately from model alerts →';
  $('case-count').textContent=number(s.pending_cases);
  const period=s.days.length ? date(s.days[0].day)+' – '+date(s.days.at(-1).day) : 'Awaiting activity';
  $('subtitle').textContent= view==='overview'? (demo?'Synthetic trading activity':'Submitted trading activity')+'  ·  '+period :
    view==='cases'?'Inspect the evidence and record a decision for each account and day.':
    view==='accounts'?'Ranked by the highest risk among pending cases.':
    demo && s.preset==='orders' ? 'Five equal submissions. Open a ticket to compare simulated answers with the original score.' :
    demo && s.preset==='session' ? 'Same three orders, different login context. Open each order to compare the evidence.' :
    'Scored trading and authentication events, newest first.';
  $('foot').textContent=(demo?'Simulation · Synthetic data':'Submitted events · Local data')+'   /   '+s.policy;
  $('message').hidden=true;
  $('loading').hidden=true;
  $('content').hidden=false;
  $('export').disabled=false;
  connection(true);
  if(view==='overview')drawStats();
}
async function reload(initial=false){
  if(loading)return;
  loading=true;
  $('export').disabled=true;
  try {
    let current=await api('overview',{demo});
    if(initial && demo && !current.preset){
      progress('Preparing the simulation','Scoring 500 synthetic accounts across 60 trading days. This can take a moment.');
      try {await api('demo/replay',{preset:'demo',if_empty:true},'POST');}
      catch(e){
        if(e.status!==409)throw e;
        for(let i=0;i<60;i++){
          await new Promise(resolve=>setTimeout(resolve,1000));
          if((await api('summary',{demo:true})).preset)break;
        }
      }
      current=await api('overview',{demo});
      if(!current.preset)throw new Error('The simulation is still preparing. Refresh shortly.');
    }
    if(dialog.open && snapshot && snapshot.generation!==current.generation) return;
    if(snapshot && snapshot.generation!==current.generation) {
      $('rows').innerHTML=busyText;
      pageRows=[];
    }
    snapshot=current;
    paint();
    await loadPage();
  }catch(e){problem(e);}finally{loading=false;}
}
function navigate(name,params={}) {
  clearTimeout(debounce);
  if(dialog.open)dialog.close();
  $('sidebar').classList.remove('open');$('scrim').hidden=true;$('menu').setAttribute('aria-expanded','false');
  view=Object.hasOwn(views,name)?name:'overview';
  offset=0;filters=params;
  heading();filtersUI();
  if(snapshot){
    paint();
    $('rows').innerHTML='<p class="loading-text">Loading…</p>';
    $('pages').innerHTML='';
    loadPage();
  }
  window.scrollTo(0,0);
}
function go(name,params={}){
  if(location.hash!=='#'+name)history.pushState(null,'','#'+name);
  navigate(name,params);
}
window.addEventListener('popstate',()=>navigate(location.hash.slice(1)));
$('filters').oninput=e=>{
  if(e.target.id!=='search')return;
  clearTimeout(debounce);
  filters.search=e.target.value.trim(); offset=0;
  debounce=setTimeout(loadPage,180);
};
$('filters').onchange=e=>{
  if(!e.target.dataset.filter)return;
  filters[e.target.dataset.filter]=e.target.value;offset=0;loadPage();
};

// Detail requests are tied to the open drawer so late responses cannot change a new case.
let currentCase, eventFilter, eventStart, timelineId=0, currentEvents=[];
const envName = () => demo?'Simulation':'Submitted events';
const busyText='<p class="loading-text">Loading evidence…</p>';
const inr = new Intl.NumberFormat('en-IN',{style:'currency',currency:'INR',maximumFractionDigits:2});
function sessionEvidence(s) {
  if(!s)return '';
  const identities={
    new_device_password:'Password sign-in on a new device',
    new_device_unusual_hour:'New device at an unusual login hour',
    password_change:'Successful password change after sign-in'
  };
  const level=s.sequence_signal?'Session signal':s.volume_signal?'Unusual total':'Session activity';
  const message=s.prior_windows<5?'At least five completed trading sessions are needed.':
    s.sequence_signal?'The order pattern and identity checks matched. This alone cannot establish who placed the orders.':
    !s.identity?'No qualifying identity change was observed.':
    'The qualifying orders have not met both the count and value requirements.';
  const maximum=Math.max(s.threshold||0,s.submitted_value);
  const bar=(label,value,style)=>`<div class="session-bar ${style}">${pair(label,inr.format(value))}
    <div aria-hidden="true"><i style="width:${100*value/maximum}%"></i></div></div>`;
  return `<section class="session-card" aria-label="Experimental session evidence">
    <small>Experimental · outside the review queue</small>
    <h3>${level}</h3>
    <p>${s.order_count} order${s.order_count===1?'':'s'} · ${number(s.elapsed_seconds)} seconds since login</p>
    ${bar('Submitted value',s.submitted_value,'total')}
    ${s.threshold!==null?bar('Median of '+s.prior_windows+' sessions',s.median_value,'median')+pair('Signal threshold',inr.format(s.threshold)):
      pair('Completed sessions',number(s.prior_windows))}
    ${s.identity?'<p><b>'+esc(identities[s.identity])+'</b></p>':''}
    ${s.identity==='password_change'?pair('After change ('+s.qualifying_orders+' orders)',inr.format(s.qualifying_value)):''}
    <p>${message}</p>
    <details><summary class="link">How is the total calculated?</summary>
      <p>Gross order value submitted within ten minutes of login on this device. Cancellations do not subtract from it. Fills are unknown. A signal needs at least two qualifying orders, a total at least three times the session median and four scaled median absolute deviations above it, plus identity evidence. The active score stays unchanged.</p>
    </details></section>`;
}
function brokerEvidence(context) {
  if(!context)return '';
  const notice=context.device_notice_sent;
  return '<section aria-label="Broker observations"><h3>Broker observations</h3>'+
    pair('Access path',title(context.access_path))+
    (context.auth_method?pair('Sign-in',context.auth_method.toUpperCase()):'')+
    (notice===undefined?'':pair('Device notification',notice?'Sent':'Not sent'))+
    (context.status_code?pair('HTTP response',String(context.status_code)):'')+
    (context.retry_of?pair('Retry of event',context.retry_of):'')+
    (context.strategy_ref?pair('Declared strategy',context.strategy_ref):'')+
    '<p>These observations describe activity. Authorization requires independent verification.</p></section>';
}
async function orderCheck(r) {
  const panel=$('order-check'), token=modalId;
  if(!panel)return;
  try {
    const result=await api('order-check',{...scope(),account:r.account_id,event:r.event_id});
    if(token!==modalId||!dialog.open||panel!==$('order-check'))return;
    const messages={
      unavailable:'No response on record. Ownership remains unknown.',
      inconclusive:'The response did not establish who submitted this order.',
      confirmed:'The customer reported recognizing this order. Other activity still requires separate review.',
      disputed:'Investigate this order even if the score is low. Follow up through an established channel.',
      conflicting:'The responses disagree. Keep the dispute visible and verify it independently.'
    };
    const terms=result.terms;
    panel.classList.toggle('disputed',result.needs_review);
    panel.innerHTML='<small>'+(demo?'Simulated responses':'Provider responses')+' · This order only</small>'+
      '<h3>'+title(result.status)+'</h3>'+pair('Order event',r.event_id)+
      (terms?pair(title(terms.order_type)+' · '+terms.symbol,inr.format(terms.order_value??terms.quantity*terms.price)):'')+
      '<p>'+esc(messages[result.status])+'</p>'+
      result.responses.map(row=>'<div class="reply">'+pair(title(row.outcome),row.channel==='separate_app'?'Separate app':'Registered callback')+
        pair('Reported · IST',full(row.observed_at))+pair('Received · IST',full(row.received_at))+
        pair('Reference',row.reference)+'</div>').join('')+
      '<p>Responses leave the original risk score and case status unchanged.</p>'+
      '<button class="link" type="button">Refresh responses</button>';
    panel.querySelector('button').onclick=e=>{
      e.currentTarget.disabled=true;
      orderCheck(r);
    };
  } catch(error) {
    if(token!==modalId||!dialog.open)return;
    panel.textContent='Response history unavailable. Reopen the order to retry.';
    problem(error);
  }
}
function evidence(r) {
  const trace=r.trace;
  return `<div class="evidence"><div class="pair"><b>${r.review?'Review required':'Below review threshold'}</b>${risk(r.risk_score)}</div>
    <p>${esc(r.explanation)}</p></div>
    ${r.event_type==='ORDER'?'<section id="order-check" aria-label="Order verification" aria-live="polite">Checking order responses…</section>':''}
    ${sessionEvidence(r.session_evidence)}
    ${brokerEvidence(r.broker_observation)}
    ${pair('Event',title(r.event_type)+' · '+full(r.timestamp)+' IST')}
    ${r.symbol?pair('Instrument',r.symbol):''}
    ${pair('Evidence quality',title(r.confidence))}
    ${pair('Model + behaviour → final',r.baseline_score.toFixed(2)+' → '+r.risk_score.toFixed(2))}
    ${r.confirmation?pair('Confirmation',r.confirmation):''}
    <details><summary class="link">How was this scored?</summary>
    ${trace?`<div class="trace">
      ${pair('Behaviour evidence',trace.correlated.toFixed(3))}
      ${pair('After Isolation Forest',trace.assisted.toFixed(3))}
      ${pair('Review cutoff',trace.cutoff.toFixed(3))}
      ${Number.isFinite(trace.without_forest)?`
        ${pair('Priority without Forest',trace.without_forest.toFixed(2))}
        <p>With the same cutoff and policy checks, removing Isolation Forest would
        ${(trace.without_forest>=50)===(r.risk_score>=50)?'leave the review decision unchanged.':
          (r.risk_score>=50?'remove this event from review.':'send this event for review.')}</p>`:''}
      <p>${trace.assisted>trace.correlated?'Isolation Forest increased the evidence.':'Isolation Forest added no weight.'}
      Evidence ${trace.assisted>trace.cutoff?'exceeded':'did not exceed'} the cutoff before policy checks.
      These are evidence units. The backend converts them to a 0–100 priority.</p></div>`:''}
    ${pair('Event ID',r.event_id)}${pair('Reason',title(r.reason))}${pair('Policy',r.policy)}${pair('Model',r.model)}
    <p>The baseline combines behaviour and statistical rarity. The final priority includes policy checks. Review begins at 50. Scores express priority, not probability.</p></details>`;
}
const advice={
  api_abuse:'Check for retries or an approved high-volume client. Compare the burst with the client’s previous activity.',
  account_takeover:'Verify recent sign-ins and device changes with the account owner. A replacement phone can produce similar signals.',
  automated_trading:'Check automation permissions and cancellation limits. Trading speed alone cannot establish intent.'
};
function decisionPanel(c){
  const choices=Object.fromEntries(Object.entries(statuses).filter(([k])=>k!==c.status));
  return `<h3>What to verify</h3><p>${advice[c.peak_record.pattern]}</p>
    <form id="decision-form">
      <label for="status">Change status</label>
      <select id="status" required><option value="">Choose a status</option>${options(choices)}</select>
      <label for="note">Investigation note</label>
      <textarea id="note" required maxlength="500" rows="3" placeholder="Describe the evidence behind your decision"></textarea>
      <div class="actions"><button type="button" class="btn" data-do="account">View account</button>
      <button id="decision" class="btn primary">Save decision</button></div>
    </form>`;
}
async function caseDrawer(id) {
  const token=modal(envName(),'Investigation',busyText,true);
  const source=scope();
  const c=await api('cases/'+id,source);
  if(token!==modalId||!dialog.open)return;
  currentCase={...c,source};
  const pattern=patterns[c.peak_record.pattern];
  modal(envName()+'  /  Case #'+c.id,c.account,
    `<div class="summary-line">${glyph(pattern)}<div><strong>${pattern[0]}</strong>
      <small>${date(c.day)} · ${c.alerts} alert${c.alerts===1?'':'s'} · IST</small></div>${tag(c.status)}</div>
      <div class="tabs">${['Evidence','Timeline','History'].map((name,i)=>
        `<button data-do="tab" data-tab="${i}" aria-pressed="${i===0}">${name}</button>`).join('')}</div>
      <section id="tab0"><h3>Highest priority event</h3>${evidence(c.peak_record)}${decisionPanel(c)}</section>
      <section id="tab1" hidden><div class="pair"><b>Account activity · ${date(c.day)}</b><small>IST · Newest first</small></div>
        <div id="timeline"></div></section>
      <section id="tab2" hidden>${pair('First alert',full(c.first_at))}${pair('Last alert',full(c.last_at))}
        <h3>Review history</h3><p>Decision times use the local service clock, shown in IST.</p><hr>
        ${c.actions.slice().reverse().map(a=>`<div class="history"><div class="pair">${tag(a.status)}<small>${full(a.at)}</small></div><p>${esc(a.note)}</p></div>`).join('')}</section>`,true);
  orderCheck(c.peak_record);
}
async function timeline(start=0){
  const token=modalId, call=++timelineId;
  const result=await api('events',{...scope(),...eventFilter,offset:start,limit:15});
  if(token!==modalId||call!==timelineId||!dialog.open)return;
  eventStart=start;currentEvents=result.events;
  $('timeline').innerHTML=(result.total>15?pager(result.total,start,15,'time'):'')+
    '<div class="timeline">'+currentEvents.map((e,i)=>
      `<article class="${e.review?'hot':''}"><div class="pair"><b>${title(e.event_type)}</b>${risk(e.risk_score)}</div>
      <small>${full(e.timestamp)}.${String(new Date(e.timestamp).getMilliseconds()).padStart(3,'0')}</small>
      <p>${esc(e.explanation)}</p>
      ${e.session_evidence?.volume_signal?sessionEvidence(e.session_evidence):''}
      ${e.case_id&&!eventFilter.day?`<button class="link" data-do="from-event" data-index="${i}">Open case #${e.case_id}</button>`:''}</article>`).join('')+'</div>';
}
async function accountDrawer(account) {
  const token=modal(envName()+'  /  Account',account,
    '<div id="account-cases"></div><div class="pair"><h3>Event timeline</h3><small>IST · Newest first</small></div><div id="timeline">'+busyText+'</div>',true);
  eventFilter={account};
  const cases=await api('cases',{...scope(),account,limit:5});
  if(token!==modalId||!dialog.open)return;
  $('account-cases').innerHTML=`<h3>Investigations (${cases.total})</h3>`+
    cases.cases.map(c=>`<div class="pair"><button class="link" data-do="related" data-case="${c.id}">#${c.id} · ${date(c.day)} · ${patterns[c.peak_record.pattern][0]}</button>${tag(c.status)}</div>`).join('')+
    (cases.total>5?'<button class="link" data-do="all-account-cases">Find all cases for this account</button>':'')+
    (!cases.total?'<p>No reviews triggered for this account.</p>':'')+'<hr>';
  await timeline();
}
function eventDrawer(r) {
  eventFilter={account:r.account_id};
  modal(envName()+'  /  Event details',r.account_id,
    `<h3>${r.pattern?patterns[r.pattern][0]:title(r.event_type)}</h3>${evidence(r)}
    <div class="actions"><button class="btn" data-do="event-account">View account</button>
      ${r.case_id?`<button class="btn primary" data-do="related" data-case="${r.case_id}">Open case #${r.case_id}</button>`:''}</div>`,true);
  orderCheck(r);
}
function inspect(i) {
  const row=pageRows[i];
  if(path()==='cases')return caseDrawer(row.id);
  if(view==='accounts')return accountDrawer(row.account);
  eventDrawer(row);
}

function sourceDialog() {
  modal('Data source','Choose workspace',`<p>Simulations run in memory. Submitted events use their own database. This service does not connect to a broker.</p>
    <form id="workspace"><label for="source">Workspace</label>
    <select id="source">${options({demo:'Simulation · Synthetic activity',submitted:'Submitted events · Local database'},demo?'demo':'submitted')}</select>
    <div class="actions"><button class="btn primary">Open workspace</button></div></form>`);
}
function simulation() {
  modal('Synthetic activity','Run simulation',`<p>Broker activity includes device notices, API retries and declared trading strategies. Stress includes missing devices and rounded timestamps. Session comparison replays identical orders after different sign-ins.</p>
    <form id="simulation"><label for="preset">Population</label><select id="preset">${options(presets,snapshot?.preset||'demo')}</select>
    <div class="notice">This replaces the shared simulation, including demo notes and decisions in other tabs. Submitted data stays separate.</div>
    <div class="actions"><button type="button" class="btn" data-do="close">Cancel</button><button class="btn primary">${icon('play')}Run simulation</button></div></form>`);
}
function submission() {
  modal('Submitted workspace','Submit event',`<p>Score one authorized, normalized event. This writes to the submitted workspace and advances its shared event clock. Use pseudonymous IDs.</p>
    <form id="submit"><div class="field-label"><label for="payload">Normalized event · JSON</label>
    <button class="link" type="button" data-do="example">Load example</button></div>
    <textarea class="code" id="payload" required rows="12" maxlength="20000" spellcheck="false" placeholder="Paste one event here"></textarea>
    <div class="actions"><button type="button" class="btn" data-do="close">Cancel</button><button class="btn primary">Score event</button></div></form>`);
}
function guide(help) {
  modal('Sentinel  /  Analyst guide',help?'Using the workspace':'How risk is assessed',
    help?`<p>Start in the investigation queue. Open an account to examine the strongest signal, then use Timeline to verify what happened before it. History shows previous decisions.</p>
    <h3>Which cases need attention?</h3><p>Open, investigating and escalated cases remain pending. Legitimate and resolved cases leave the queue. New alerts can reopen them. The risk score never blocks a trade.</p>
    <h3>Reading this dashboard</h3><p>Totals cover the entire selected workspace. Small charts show the last 20 active days. Event volume counts all scored activity per active date. Each alert belongs to one account-day case. A case can include multiple patterns.</p>
    <h3>Data source</h3><p>Simulation uses synthetic accounts and resets on server restart. Submitted activity stays separate. This local service does not connect to a broker. Visible lists check for changes every two seconds and pause while a panel is open.</p>
    <div class="actions"><button class="btn primary" data-do="guide">Explore the risk model</button></div>`
    :`<p>Priority runs from 0 to 100. At 50 a case opens for human review. Red marks scores of 70 or higher for visual triage. A suspected pattern is a reason to investigate, not a finding of misconduct.</p>
    <h3>What triggers a review?</h3>${Object.values(patterns).map(([name],i)=>`<h3 class="inline">${glyph(Object.values(patterns)[i])}${name}</h3>
      <p>${['Login context, new devices and unusual order values. Look for a verified device replacement.',
      'Request bursts relative to prior client activity. Repeated service errors can explain some retries.',
      'Rapid matched cancellations and their timing. Verify permission before escalating.'][i]}</p>`).join('')}
    <h3>Where does ML contribute?</h3><p>An Isolation Forest trained on synthetic normal activity can increase existing behavioural evidence by up to 50%. Explicit policy checks handle sparse history and scoped confirmations. Limited evidence means context is missing or incomplete. The model cannot verify intent.</p>
    <hr>${pair('Policy',snapshot?.policy)}${pair('Model',snapshot?.model)}${pair('Model ready',snapshot?.model_ready?'Yes':'No')}
    ${!snapshot?.model_ready?'<button class="btn" data-do="prepare">Prepare model</button>':''}`);
}
async function changeWorkspace(isDemo) {
  if(loading)return;
  demo=isDemo;sessionStorage.setItem('sentinel-view',demo?'demo':'submitted');
  ++queryId;snapshot=null;pageRows=[];
  $('case-count').textContent='';
  progress('Opening workspace','Reading accounts, alerts and investigations');
  go('overview');await reload(true);
}
async function exportCSV() {
  const k=path(), params={...scope(),...query()}, source=envName();
  const extra=k==='events'?['Experimental session signal','Unusual total','Gross submitted INR','Session threshold INR','Identity context']:[];
  const version=revision(snapshot);
  const target=$('export');target.disabled=true;
  try{
    const results=[];
    target.textContent='Exporting…';
    for(let start=0;;start+=500){
      const data=await api(k,{...params,offset:start,limit:500});
      results.push(...data[k].map(r=>{
        const s=r.session_evidence;
        const values=s?[s.sequence_signal,s.volume_signal,s.submitted_value,s.threshold??'',s.identity??'']:extra.map(()=>'');
        return [...fields(k,r),...values];
      }));
      if(results.length>=data.total || !data[k].length)break;
    }
    if(version!==revision(await api('summary',{demo:params.demo})))throw new Error('Workspace changed during export. Refresh and export again.');
    const cell=v=>{
      const text=String(v);
      return '"'+(/^[\s]*[=+@-]|^[\t\r\n]/.test(text)?"'":'')+text.replaceAll('"','""')+'"';
    };
    const records=[['Workspace',...columns[k].map(c=>/time|activity|Last alert/.test(c)?c+' (IST)':c),...extra],...results.map(row=>[source,...row])];
    const url=URL.createObjectURL(new Blob(['\uFEFF'+records.map(row=>row.map(cell).join(',')).join('\r\n')],{type:'text/csv;charset=utf-8'}));
    const link=document.createElement('a');link.href=url;link.download='sentinel-'+source.split(' ')[0].toLowerCase()+'-'+k+'.csv';link.click();
    setTimeout(()=>URL.revokeObjectURL(url),5000);toast(number(results.length)+' rows exported');
  }finally{target.disabled=false;target.innerHTML=icon('download')+'Export CSV';}
}

async function act(button) {
  const action=button.dataset.do;
  if(busy||button.disabled)return;
  if(action==='menu'){
    const open=$('sidebar').classList.toggle('open');
    $('scrim').hidden=!open;$('menu').setAttribute('aria-expanded',String(open));
    if(open)document.querySelector('#sidebar nav a').focus();else $('menu').focus();
    return;
  }
  if(action==='close'){dialog.close();return;}
  if(action==='refresh'){await reload(true);return;}
  if(action==='help'||action==='guide')return guide(action==='help');
  if(!snapshot || (loading && ['simulation','workspace','submit'].includes(action)))return;
  if($('sidebar').classList.contains('open')){
    $('sidebar').classList.remove('open');$('scrim').hidden=true;$('menu').setAttribute('aria-expanded','false');
  }
  switch(action) {
    case 'submit':return submission();
    case 'workspace':return sourceDialog();
    case 'simulation':return simulation();
    case 'export':return exportCSV();
    case 'accounts':case 'events':return go(action);
    case 'disputes':return go('events',{disputed:'true'});
    case 'pending':return go('cases',{status:'pending'});
    case 'alerts':return go('events',{alerts:'true'});
    case 'clear':return go(view);
    case 'inspect':return inspect(button.dataset.index);
    case 'related':return caseDrawer(button.dataset.case);
    case 'from-event':return caseDrawer(currentEvents[button.dataset.index].case_id);
    case 'account':return accountDrawer(currentCase.account);
    case 'event-account':return accountDrawer(eventFilter.account);
    case 'all-account-cases':return go('cases',{search:eventFilter.account});
    case 'tab':{
      const selected=button.dataset.tab;
      dialog.querySelectorAll('[data-tab]').forEach(tab=>{
        tab.setAttribute('aria-pressed',String(tab.dataset.tab===selected));
        $('tab'+tab.dataset.tab).hidden=tab.dataset.tab!==selected;
      });
      if(selected==='1'&&!$('timeline').innerHTML){
        eventFilter={account:currentCase.account,day:currentCase.day};await timeline();
      }
      return;
    }
    case 'timeprev':case 'timenext':return timeline(eventStart+(action==='timeprev'?-15:15));
    case 'prev':case 'next':
      offset=Math.max(0,offset+(action==='prev'?-limit():limit()));await loadPage();
      $('list-title').scrollIntoView({block:'nearest'});return;
    case 'example':
      $('payload').value=JSON.stringify({event_id:crypto.randomUUID(),account_id:'EXAMPLE-001',
        session_id:'local-session',event_type:'ORDER',timestamp:new Date().toISOString(),
        symbol:'TCS',quantity:5,price:3250,order_value:16250},null,2);return;
    case 'prepare':
      button.disabled=true;button.textContent='Preparing…';
      try {await api('model/prepare',{},'POST');dialog.close();await reload();}
      finally{button.disabled=false;button.textContent='Prepare model';}
  }
}
document.addEventListener('click',e=>{
  const link=e.target.closest('a[href^="#"]');
  if(link&&link.hash!=='#main'){
    e.preventDefault();go(link.hash.slice(1));return;
  }
  const btn=e.target.closest('[data-do]');
  if(btn){act(btn).catch(problem);return;}
  const row=e.target.closest('[data-row]');
  if(row&&!window.getSelection().toString())Promise.resolve(inspect(row.dataset.row)).catch(problem);
});
document.addEventListener('keydown',e=>{
  if(e.key==='Escape'&&!$('scrim').hidden&&!dialog.open)act($('menu'));
});
async function handleForm(form) {
  switch(form.id){
    case 'unlock':
      key=$('key').value.trim();dialog.close();await reload(true);break;
    case 'workspace':
      await changeWorkspace($('source').value==='demo');break;
    case 'simulation':{
      const preset=$('preset').value;
      form.querySelector('button.primary').textContent='Scoring activity…';
      const result=await api('demo/replay',{preset,generation:snapshot.generation},'POST');
      await changeWorkspace(true);
      if(preset==='session')go('events',{session_filter:'volume'});
      if(preset==='orders')go('events');
      toast(number(result.events)+' simulated events · '+result.cases+' cases');break;
    }
    case 'submit':{
      let body;
      try{body=JSON.parse($('payload').value);}catch{throw new Error('Invalid JSON. Check the field names, quotes and commas.');}
      if(!body||typeof body!=='object'||Array.isArray(body))throw new Error('Enter one normalized event object.');
      form.querySelector('button.primary').textContent='Scoring…';
      const r=await api('score',{},'POST',body);
      await changeWorkspace(false);
      if(snapshot){eventDrawer(r);
        if(r.duplicate)dialog.querySelector('.dialog-body').insertAdjacentHTML('afterbegin','<div class="notice">Duplicate event. The original result is shown and counts are unchanged.</div>');
      }
      break;
    }
    case 'decision-form':{
      const note=$('note').value.trim();
      if(!note)throw new Error('Enter a note before saving.');
      const updated=await api('cases/'+currentCase.id,currentCase.source,'PATCH',{status:$('status').value,note,revision:currentCase.revision});
      dialog.close();await reload();
      toast('Case #'+updated.id+' · '+statuses[updated.status]+' saved');break;
    }
  }
}
dialog.addEventListener('submit',async e=>{
  e.preventDefault();if(busy)return;
  const form=e.target, submit=e.submitter||form.querySelector('button.primary'), old=submit.textContent;
  $('dialog-error').hidden=true;busy=true;submit.disabled=true;
  try {await handleForm(form);}
  catch(error){problem(error);}
  finally{
    busy=false;
    submit.textContent=old;
    submit.disabled=submit.dataset.stale==='true';
  }
});
let checking=false;
setInterval(async()=>{
  if(checking||loading||busy||dialog.open||document.hidden||!snapshot)return;
  checking=true;
  const old=snapshot;
  try {
    const latest=await api('summary',{demo});
    if(old===snapshot&&!dialog.open&&!busy&&
       (revision(latest)!==revision(old)||!$('message').hidden))await reload();
  }catch(error){if(old===snapshot&&!dialog.open)problem(error);}
  finally{checking=false;}
},2000);

navigate(location.hash.slice(1));
reload(true);
