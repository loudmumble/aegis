package api

// DashboardHTML is the embedded interactive SOC web dashboard.
const DashboardHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Aegis — Behavioral IDS</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
:root{--bg:#0a0a12;--surface:#12121f;--border:#1e1e35;--text:#e0e0f0;--dim:#8888a4;--accent:#ef4444;--accent2:#dc2626;--danger:#ff4466;--warning:#ffaa00;--safe:#00cc66;--cyan:#00ccff}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:var(--bg);color:var(--text);line-height:1.6;min-height:100vh}
.container{max-width:1400px;margin:0 auto;padding:2rem}
header{text-align:center;margin-bottom:1.5rem;position:relative}
header h1{font-size:2.8rem;background:linear-gradient(135deg,var(--accent),#fbbf24);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;font-weight:800;letter-spacing:4px}
header p{color:var(--dim);margin-top:0.35rem;font-size:1rem}
.status-row{display:flex;justify-content:center;align-items:center;gap:0.75rem;margin-top:0.75rem}
.pill{font-size:0.75rem;padding:0.2rem 0.65rem;border-radius:999px;font-weight:700;letter-spacing:0.5px;border:1px solid var(--border);background:var(--surface);color:var(--dim)}
.pill.live{border-color:var(--safe);color:var(--safe)}
.pill.auth{border-color:var(--warning);color:var(--warning)}
.auth-bar{display:flex;gap:0.5rem;justify-content:center;align-items:center;background:var(--surface);border:1px solid var(--warning);border-radius:10px;padding:0.75rem 1rem;margin-bottom:1.5rem}
.auth-bar input,.toolbar input{background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:0.45rem 0.75rem;color:var(--text);font-size:0.9rem}
.btn{background:var(--surface);border:1px solid var(--border);color:var(--text);padding:0.45rem 0.9rem;border-radius:6px;cursor:pointer;font-size:0.85rem;transition:all 0.15s}
.btn:hover{border-color:var(--accent);color:var(--accent)}
.btn.active{background:var(--accent);border-color:var(--accent);color:#fff}
.dashboard{display:grid;grid-template-columns:repeat(4,1fr);gap:1rem;margin-bottom:1.5rem}
.stat-card{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:1.25rem;text-align:center;transition:all 0.2s}
.stat-card:hover{border-color:var(--accent);transform:translateY(-2px)}
.stat-card .value{font-size:2.3rem;font-weight:700}
.stat-card .label{color:var(--dim);font-size:0.8rem;text-transform:uppercase;letter-spacing:1px}
.stat-card.critical .value{color:var(--danger)}
.stat-card.high .value{color:#f97316}
.tabs{display:flex;gap:0.5rem;margin-bottom:1.25rem;border-bottom:1px solid var(--border);padding-bottom:0.5rem;flex-wrap:wrap}
.tab{padding:0.5rem 1rem;background:transparent;border:none;color:var(--dim);cursor:pointer;border-radius:8px 8px 0 0;transition:all 0.2s;font-weight:600}
.tab:hover{color:var(--text)}
.tab.active{background:var(--surface);color:var(--accent)}
.toolbar{display:flex;gap:0.5rem;align-items:center;flex-wrap:wrap;margin-bottom:1rem}
.toolbar input{flex:1;min-width:200px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:1.5rem;margin-bottom:1.5rem}
.card h2{color:var(--accent);margin-bottom:1rem;font-size:1.2rem}
.alerts-list{max-height:560px;overflow-y:auto}
.alert{background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:1rem;margin-bottom:0.8rem;border-left:4px solid var(--border)}
.alert.critical{border-left-color:var(--danger)}
.alert.high{border-left-color:#f97316}
.alert.medium{border-left-color:var(--warning)}
.alert.low{border-left-color:var(--cyan)}
.alert .header{display:flex;justify-content:space-between;align-items:center;gap:0.5rem}
.alert .type{font-weight:600;color:var(--text)}
.alert .severity{font-size:0.75rem;padding:0.2rem 0.5rem;border-radius:4px;font-weight:600}
.alert .severity.critical{background:rgba(255,68,102,0.2);color:var(--danger)}
.alert .severity.high{background:rgba(249,115,22,0.2);color:#f97316}
.alert .severity.medium{background:rgba(255,170,0,0.2);color:var(--warning)}
.alert .severity.low{background:rgba(0,204,255,0.2);color:var(--cyan)}
.alert .detail{color:var(--dim);font-size:0.85rem;margin-top:0.4rem}
.alert .meta-line{color:var(--cyan);font-size:0.8rem;margin-top:0.3rem;font-family:monospace}
.alert details{margin-top:0.5rem;font-size:0.82rem;color:var(--dim)}
.alert details summary{cursor:pointer;color:var(--text)}
.alert details ul{margin:0.35rem 0 0 1.25rem}
.alert .time{color:var(--dim);font-size:0.75rem;margin-top:0.3rem}
.rule-card{background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:1rem;margin-bottom:0.5rem}
.rule-card .name{font-weight:600;color:var(--accent)}
.rule-card .desc{color:var(--dim);font-size:0.85rem;margin-top:0.3rem}
.rule-card .meta{font-size:0.75rem;color:var(--dim);margin-top:0.5rem}
.hidden{display:none}
.type-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:0.8rem}
.type-card{background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:1rem;text-align:center}
.type-card .type{font-weight:600;color:var(--accent);font-size:0.9rem}
.type-card .count{font-size:1.5rem;font-weight:700}
</style>
</head>
<body>
<div class="container">
<header>
<h1>AEGIS</h1>
<p>Behavioral IDS for Agentic Attacks</p>
<div class="status-row">
<span class="pill" id="connStatus">CONNECTING</span>
<a href="/metrics" target="_blank" class="pill" style="text-decoration:none">PROMETHEUS /metrics</a>
</div>
</header>
<div id="authBar" class="auth-bar hidden">
<span style="color:var(--warning);font-size:0.85rem;font-weight:600">API Token Required:</span>
<input type="password" id="tokenInput" placeholder="Enter AEGIS_API_TOKEN" autocomplete="off">
<button class="btn" id="saveTokenBtn">Authenticate</button>
</div>
<div class="dashboard">
<div class="stat-card"><div class="value" id="totalAlerts">0</div><div class="label">Total Alerts</div></div>
<div class="stat-card critical"><div class="value" id="criticalCount">0</div><div class="label">Critical</div></div>
<div class="stat-card high"><div class="value" id="highCount">0</div><div class="label">High</div></div>
<div class="stat-card"><div class="value" id="analysesCount">0</div><div class="label">Analyses</div></div>
</div>
<div class="tabs">
<button class="tab active" data-tab="alerts">Alerts</button>
<button class="tab" data-tab="rules">Detection Rules</button>
<button class="tab" data-tab="analyses">Analyses</button>
<button class="tab" data-tab="types">By Type</button>
</div>
<div id="tab-alerts" class="tab-content"><div class="card"><h2>Recent Alerts</h2>
<div class="toolbar">
<input type="search" id="alertSearch" placeholder="Filter alerts by title, flow, SNI, or evidence...">
<button class="btn sev-btn active" data-sev="all">ALL</button>
<button class="btn sev-btn" data-sev="critical">CRITICAL</button>
<button class="btn sev-btn" data-sev="high">HIGH</button>
<button class="btn sev-btn" data-sev="medium">MEDIUM</button>
<button class="btn sev-btn" data-sev="low">LOW</button>
<button class="btn" id="exportJsonBtn">Export JSON</button>
</div>
<div class="alerts-list" id="alertsList"><p style="color:var(--dim)">No alerts detected</p></div></div></div>
<div id="tab-rules" class="tab-content hidden"><div class="card"><h2>Detection Rules</h2>
<div class="toolbar"><input type="search" id="ruleSearch" placeholder="Filter rules by ID, name, or tag..."></div>
<div class="alerts-list" id="rulesList"><p style="color:var(--dim)">Loading rules...</p></div></div></div>
<div id="tab-analyses" class="tab-content hidden"><div class="card"><h2>Analysis History</h2><div class="alerts-list" id="analysesList"><p style="color:var(--dim)">No analyses yet</p></div></div></div>
<div id="tab-types" class="tab-content hidden"><div class="card"><h2>Alerts by Type</h2><div class="type-grid" id="typeGrid"><p style="color:var(--dim)">No data</p></div></div></div>
</div>
<script>
const API='';
let cachedAlerts=[];
let cachedRules=[];
let activeSeverity='all';
function esc(v){return String(v==null?'':v).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');}
function safeSev(s){const v=String(s||'low').toLowerCase();return ['critical','high','medium','low'].includes(v)?v:'low';}
function getToken(){try{return sessionStorage.getItem('aegis_api_token')||'';}catch(e){return '';}}
function setStatus(text,cls){const el=document.getElementById('connStatus');el.textContent=text;el.className='pill '+(cls||'');}
async function apiFetch(path){
  const headers={};
  const tok=getToken();
  if(tok){headers['Authorization']='Bearer '+tok;}
  const res=await fetch(API+path,{headers});
  if(res.status===401){
    document.getElementById('authBar').classList.remove('hidden');
    setStatus('AUTH REQUIRED','auth');
    throw new Error('unauthorized');
  }
  document.getElementById('authBar').classList.add('hidden');
  return res.json();
}
function filteredAlerts(){
  const q=(document.getElementById('alertSearch').value||'').toLowerCase();
  return cachedAlerts.filter(a=>{
    const sev=safeSev(a.severity);
    if(activeSeverity!=='all'&&sev!==activeSeverity)return false;
    if(!q)return true;
    const hay=[a.title,a.type,a.description,a.flow,a.server_name,...(a.evidence||[])].join(' ').toLowerCase();
    return hay.includes(q);
  });
}
function renderAlerts(){
  const list=document.getElementById('alertsList');
  const items=filteredAlerts().slice().reverse();
  if(!items.length){list.innerHTML='<p style="color:var(--dim)">No matching alerts</p>';return;}
  list.innerHTML=items.map(a=>{
    const sev=safeSev(a.severity);
    const ev=(a.evidence||[]).map(e=>'<li>'+esc(e)+'</li>').join('');
    const flowLine=a.flow?'<div class="meta-line">Flow: '+esc(a.flow)+(a.server_name?' | SNI: '+esc(a.server_name):'')+'</div>':'';
    const details=ev?'<details><summary>Evidence ('+(a.evidence||[]).length+')</summary><ul>'+ev+'</ul></details>':'';
    return '<div class="alert '+sev+'"><div class="header"><span class="type">'+esc(a.title||a.type||'Unknown Alert')+'</span><span class="severity '+sev+'">'+esc(sev.toUpperCase())+'</span></div><div class="detail">'+esc(a.description||'')+'</div>'+flowLine+details+'<div class="time">'+esc(a.timestamp||'')+'</div></div>';
  }).join('');
}
function renderRules(){
  const list=document.getElementById('rulesList');
  const q=(document.getElementById('ruleSearch').value||'').toLowerCase();
  const items=cachedRules.filter(r=>!q||[r.id,r.name,r.description,...(r.tags||[])].join(' ').toLowerCase().includes(q));
  if(!items.length){list.innerHTML='<p style="color:var(--dim)">No matching rules</p>';return;}
  list.innerHTML=items.map(r=>'<div class="rule-card"><div class="name">'+esc(r.name)+'</div><div class="desc">'+esc(r.description||'')+'</div><div class="meta">Severity: '+esc(r.severity||'low')+' | ID: '+esc(r.id||'')+(r.tags&&r.tags.length?' | Tags: '+esc(r.tags.join(', ')):'')+'</div></div>').join('');
}
async function loadStats(){try{const d=await apiFetch('/api/stats');document.getElementById('totalAlerts').textContent=d.total_alerts||0;document.getElementById('criticalCount').textContent=(d.by_severity&&d.by_severity.critical)||0;document.getElementById('highCount').textContent=(d.by_severity&&d.by_severity.high)||0;document.getElementById('analysesCount').textContent=d.total_analyses||0;const types=d.by_type||{};const grid=document.getElementById('typeGrid');if(Object.keys(types).length){grid.innerHTML=Object.entries(types).map(([type,count])=>'<div class="type-card"><div class="type">'+esc(type)+'</div><div class="count">'+esc(count)+'</div></div>').join('')}}catch(e){}}
async function loadAlerts(){try{const d=await apiFetch('/api/alerts?limit=100');cachedAlerts=d.alerts||[];renderAlerts();}catch(e){}}
async function loadRules(){try{const d=await apiFetch('/api/rules');cachedRules=d.rules||[];renderRules();}catch(e){}}
async function loadAnalyses(){try{const d=await apiFetch('/api/analyses');const list=document.getElementById('analysesList');if(!d.analyses||!d.analyses.length){list.innerHTML='<p style="color:var(--dim)">No analyses yet</p>';return}list.innerHTML=d.analyses.slice().reverse().map(a=>'<div class="alert"><div class="header"><span class="type">'+esc(a.target||a.flow_key||'Unknown')+'</span><span class="severity low">'+esc(a.status||a.classification||'completed')+'</span></div><div class="detail">Flows: '+esc(a.flows_extracted||0)+' | Packets: '+esc(a.total_packets||0)+' | Alerts: '+esc(a.alerts_generated||0)+'</div><div class="time">'+esc(a.timestamp||'')+'</div></div>').join('')}catch(e){}}
async function connectSSE(){
  try{
    const headers={};
    const tok=getToken();
    if(tok){headers['Authorization']='Bearer '+tok;}
    const resp=await fetch(API+'/api/events',{headers});
    if(resp.status===401){setStatus('AUTH REQUIRED','auth');return;}
    if(!resp.ok||!resp.body){setStatus('POLLING','');return;}
    setStatus('LIVE SSE','live');
    const reader=resp.body.getReader();
    const dec=new TextDecoder();
    while(true){
      const {done,value}=await reader.read();
      if(done)break;
      const chunk=dec.decode(value,{stream:true});
      if(chunk.includes('event: alert')){loadStats();loadAlerts();loadAnalyses();}
    }
    setStatus('POLLING','');
  }catch(e){setStatus('POLLING','');}
}
document.querySelectorAll('.tab').forEach(tab=>{tab.addEventListener('click',()=>{document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));document.querySelectorAll('.tab-content').forEach(c=>c.classList.add('hidden'));tab.classList.add('active');document.getElementById('tab-'+tab.dataset.tab).classList.remove('hidden')})});
document.querySelectorAll('.sev-btn').forEach(btn=>{btn.addEventListener('click',()=>{document.querySelectorAll('.sev-btn').forEach(b=>b.classList.remove('active'));btn.classList.add('active');activeSeverity=btn.dataset.sev;renderAlerts();})});
document.getElementById('alertSearch').addEventListener('input',renderAlerts);
document.getElementById('ruleSearch').addEventListener('input',renderRules);
document.getElementById('exportJsonBtn').addEventListener('click',()=>{const blob=new Blob([JSON.stringify(filteredAlerts(),null,2)],{type:'application/json'});const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='aegis-alerts.json';a.click();});
document.getElementById('saveTokenBtn').addEventListener('click',()=>{const tok=document.getElementById('tokenInput').value.trim();try{sessionStorage.setItem('aegis_api_token',tok);}catch(e){}loadStats();loadAlerts();loadRules();loadAnalyses();connectSSE();});
loadStats();loadAlerts();loadRules();loadAnalyses();connectSSE();
setInterval(()=>{loadStats();loadAlerts();loadAnalyses();},5000);
</script>
</body>
</html>`
