import asyncio
import hmac
import json
import os
import threading
import time
from pathlib import Path

from fastapi import APIRouter, FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.middleware.cors import CORSMiddleware

from .config import AegisConfig
from .detection.rules import RuleEngine

_MAX_ALERTS = 10000
_MAX_ANALYSES = 5000
_START_TIME = time.time()
_ALERTS: list[dict] = []
_RULES: list[dict] = []
_ANALYSES: list[dict] = []
_TAILER_STOP = threading.Event()


def _split_cef_fields(line: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "\\" and i + 1 < n and line[i + 1] in ("|", "\\"):
            cur.append(line[i + 1])
            i += 2
            continue
        if ch == "|" and len(parts) < 7:
            parts.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    parts.append("".join(cur))
    return parts


def normalize_alert_line(line: str) -> dict | None:
    """Parse a JSONL, ECS 8.11 JSON, or CEF alert line into the unified dashboard schema."""
    text = line.strip()
    if not text:
        return None
    if text.startswith("CEF:"):
        parts = _split_cef_fields(text)
        if len(parts) < 8:
            return None
        sev_map = {"10": "critical", "9": "critical", "8": "high", "7": "high", "6": "medium", "5": "medium", "4": "low", "3": "low"}
        sev = sev_map.get(parts[6].strip(), "low")
        title = parts[5]
        return {
            "alert_id": parts[4],
            "title": title,
            "type": title,
            "severity": sev,
            "description": parts[7],
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
    try:
        item = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(item, dict):
        return None
    if "ecs" in item:
        if "@timestamp" in item and "timestamp" not in item:
            item["timestamp"] = item["@timestamp"]
        rule_obj = item.get("rule")
        if isinstance(rule_obj, dict):
            if rule_obj.get("name"):
                item["title"] = rule_obj["name"]
                item["type"] = rule_obj["name"]
            if rule_obj.get("description"):
                item["description"] = rule_obj["description"]
        net_obj = item.get("network")
        if isinstance(net_obj, dict) and net_obj.get("flow"):
            item["flow"] = net_obj["flow"]
        aegis_obj = item.get("aegis")
        if isinstance(aegis_obj, dict):
            if aegis_obj.get("severity"):
                item["severity"] = aegis_obj["severity"]
            if "evidence" in aegis_obj:
                item["evidence"] = aegis_obj["evidence"]
    if "type" not in item and item.get("title"):
        item["type"] = item["title"]
    return item


def start_jsonl_tailer(path: Path, interval: float = 1.0) -> threading.Thread:
    """Incrementally tail alerts.jsonl (JSONL/ECS/CEF) in a daemon thread."""
    stop_event = _TAILER_STOP
    stop_event.clear()
    offset = path.stat().st_size if path.is_file() else 0

    def _loop() -> None:
        nonlocal offset
        while not stop_event.wait(timeout=interval):
            if not path.is_file():
                continue
            try:
                size = path.stat().st_size
                if size < offset:
                    offset = 0
                if size == offset:
                    continue
                with open(path, "r", encoding="utf-8") as f:
                    f.seek(offset)
                    for raw_line in f:
                        item = normalize_alert_line(raw_line)
                        if item is not None:
                            push_alert(item)
                    offset = f.tell()
            except OSError:
                continue

    th = threading.Thread(target=_loop, daemon=True, name="aegis-jsonl-tailer")
    th.start()
    return th


def load_analyses_from_jsonl(path: Path) -> int:
    """Load persisted analysis summaries from analyses.jsonl into memory."""
    if not path.is_file():
        return 0
    loaded = 0
    try:
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                if isinstance(item, dict):
                    push_analysis(item)
                    loaded += 1
            except json.JSONDecodeError:
                continue
    except OSError:
        return loaded
    return loaded


def _load_default_rules(cfg: AegisConfig | None = None) -> None:
    """Lazily populate _RULES from the RuleEngine."""
    if _RULES:
        return
    if cfg is not None:
        engine = RuleEngine(
            rules_dir=cfg.rules.rules_dir,
            builtin_enabled=cfg.rules.builtin_enabled,
        )
    else:
        engine = RuleEngine(builtin_enabled=True)
    for rule in engine.rules:
        _RULES.append(rule.to_dict())


def push_alert(alert_dict: dict) -> None:
    """Append an alert so the web UI can display it."""
    _ALERTS.append(alert_dict)
    if len(_ALERTS) > _MAX_ALERTS:
        del _ALERTS[: len(_ALERTS) - _MAX_ALERTS]


def push_analysis(analysis_dict: dict) -> None:
    """Append an analysis result for the web UI."""
    _ANALYSES.append(analysis_dict)
    if len(_ANALYSES) > _MAX_ANALYSES:
        del _ANALYSES[: len(_ANALYSES) - _MAX_ANALYSES]


def load_rules(rules_list: list[dict]) -> None:
    """Replace the rules store with the given list."""
    _RULES.clear()
    _RULES.extend(rules_list)


def load_alerts_from_jsonl(path: Path) -> int:
    """Load persisted alerts (JSONL/ECS/CEF) into memory. Returns number loaded."""
    if not path.is_file():
        return 0
    loaded = 0
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            item = normalize_alert_line(line)
            if item is not None:
                push_alert(item)
                loaded += 1
    except OSError:
        return loaded
    return loaded


def create_app(config: AegisConfig | None = None) -> FastAPI:
    cfg = config or AegisConfig()

    app = FastAPI(
        title="Aegis",
        description="Behavioral IDS for Agentic Attacks",
        version="0.3.0",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://127.0.0.1:8080",
            "http://localhost:8080",
            "http://127.0.0.1:8000",
            "http://localhost:8000",
        ],
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization"],
    )

    @app.middleware("http")
    async def security_and_auth_middleware(request: Request, call_next):
        api_token = os.environ.get("AEGIS_API_TOKEN", "")
        if api_token and request.url.path.startswith("/api/"):
            auth = request.headers.get("authorization", "")
            expected = f"Bearer {api_token}"
            if not hmac.compare_digest(auth, expected):
                return JSONResponse(status_code=401, content={"error": "unauthorized"})
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'"
        )
        return response

    app.state.config = cfg
    if cfg.rules.rules_dir.exists() or not _RULES:
        _RULES.clear()
        _load_default_rules(cfg)
    if cfg.alerts.json_log_enabled and cfg.alerts.json_log_path.is_file() and not _ALERTS:
        load_alerts_from_jsonl(cfg.alerts.json_log_path)
    analyses_path = cfg.alerts.json_log_path.parent / "analyses.jsonl"
    if cfg.alerts.json_log_enabled and analyses_path.is_file() and not _ANALYSES:
        load_analyses_from_jsonl(analyses_path)
    app.include_router(router)
    return app


router = APIRouter()


@router.get("/")
def index() -> HTMLResponse:
    return HTMLResponse(_WEB_UI)


@router.get("/health")
def health_check() -> dict:
    return {"status": "ok", "service": "aegis", "version": "0.3.0"}


@router.get("/api/alerts")
def get_alerts(limit: int = 50) -> dict:
    if limit <= 0:
        return {"alerts": [], "count": len(_ALERTS)}
    return {"alerts": _ALERTS[-limit:], "count": len(_ALERTS)}


@router.post("/api/alerts", status_code=201)
async def post_alert(request: Request) -> JSONResponse:
    raw = await request.body()
    if len(raw) > 1 << 20:
        return JSONResponse(status_code=413, content={"error": "payload too large"})
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return JSONResponse(status_code=400, content={"error": "invalid JSON"})
    if not isinstance(payload, dict):
        return JSONResponse(status_code=400, content={"error": "JSON object required"})
    push_alert(payload)
    return JSONResponse(status_code=201, content={"status": "accepted"})


@router.get("/api/rules")
def get_rules() -> dict:
    if not _RULES:
        _load_default_rules()
    return {"rules": _RULES, "count": len(_RULES)}


@router.get("/api/analyses")
def get_analyses() -> dict:
    return {"analyses": _ANALYSES, "count": len(_ANALYSES)}


@router.post("/api/analyses", status_code=201)
async def post_analysis(request: Request) -> JSONResponse:
    raw = await request.body()
    if len(raw) > 1 << 20:
        return JSONResponse(status_code=413, content={"error": "payload too large"})
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return JSONResponse(status_code=400, content={"error": "invalid JSON"})
    if not isinstance(payload, dict):
        return JSONResponse(status_code=400, content={"error": "JSON object required"})
    push_analysis(payload)
    return JSONResponse(status_code=201, content={"status": "accepted"})


@router.get("/api/stats")
def get_stats() -> dict:
    by_type: dict[str, int] = {}
    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}

    for a in _ALERTS:
        atype = a.get("type") or a.get("title") or a.get("rule_name") or "unknown"
        by_type[atype] = by_type.get(atype, 0) + 1

        sev = str(a.get("severity", "low")).lower()
        if sev in by_severity:
            by_severity[sev] += 1

    return {
        "total_alerts": len(_ALERTS),
        "by_type": by_type,
        "by_severity": by_severity,
        "total_analyses": len(_ANALYSES),
    }


@router.get("/metrics")
def prometheus_metrics() -> PlainTextResponse:
    """Expose Prometheus text exposition metrics."""
    stats = get_stats()
    by_sev = stats["by_severity"]
    if not _RULES:
        _load_default_rules()
    uptime = max(0.0, time.time() - _START_TIME)
    lines = [
        "# HELP aegis_alerts_total Total alerts by severity.",
        "# TYPE aegis_alerts_total counter",
    ]
    for sev in ("critical", "high", "medium", "low"):
        lines.append(f'aegis_alerts_total{{severity="{sev}"}} {by_sev.get(sev, 0)}')
    lines.extend(
        [
            "# HELP aegis_analyses_total Total analyses recorded.",
            "# TYPE aegis_analyses_total counter",
            f"aegis_analyses_total {stats['total_analyses']}",
            "# HELP aegis_rules_loaded Number of loaded detection rules.",
            "# TYPE aegis_rules_loaded gauge",
            f"aegis_rules_loaded {len(_RULES)}",
            "# HELP aegis_uptime_seconds Web dashboard uptime in seconds.",
            "# TYPE aegis_uptime_seconds gauge",
            f"aegis_uptime_seconds {uptime:.2f}",
            "",
        ]
    )
    return PlainTextResponse(
        "\n".join(lines),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


@router.get("/api/events")
async def sse_events(request: Request) -> StreamingResponse:
    """Server-Sent Events stream pushing new alerts to connected dashboards."""
    async def event_generator():
        yield 'event: connected\ndata: {"service":"aegis","version":"0.3.0"}\n\n'
        last_idx = len(_ALERTS)
        while True:
            if await request.is_disconnected():
                break
            if len(_ALERTS) > last_idx:
                for alert in _ALERTS[last_idx:]:
                    yield f"event: alert\ndata: {json.dumps(alert)}\n\n"
                last_idx = len(_ALERTS)
            await asyncio.sleep(0.5)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive"},
    )


_WEB_UI = """<!DOCTYPE html>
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
header{text-align:center;margin-bottom:1.5rem}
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
const API = '';
let cachedAlerts = [];
let cachedRules = [];
let activeSeverity = 'all';
function esc(v) {
    return String(v == null ? '' : v)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}
function safeSev(s) {
    const v = String(s || 'low').toLowerCase();
    return ['critical', 'high', 'medium', 'low'].includes(v) ? v : 'low';
}
function getToken() {
    try { return sessionStorage.getItem('aegis_api_token') || ''; } catch (e) { return ''; }
}
function setStatus(text, cls) {
    const el = document.getElementById('connStatus');
    el.textContent = text;
    el.className = 'pill ' + (cls || '');
}
async function apiFetch(path) {
    const headers = {};
    const tok = getToken();
    if (tok) { headers['Authorization'] = 'Bearer ' + tok; }
    const res = await fetch(API + path, { headers });
    if (res.status === 401) {
        document.getElementById('authBar').classList.remove('hidden');
        setStatus('AUTH REQUIRED', 'auth');
        throw new Error('unauthorized');
    }
    document.getElementById('authBar').classList.add('hidden');
    return res.json();
}
function filteredAlerts() {
    const q = (document.getElementById('alertSearch').value || '').toLowerCase();
    return cachedAlerts.filter(a => {
        const sev = safeSev(a.severity);
        if (activeSeverity !== 'all' && sev !== activeSeverity) return false;
        if (!q) return true;
        const hay = [a.title, a.type, a.description, a.flow, a.server_name, ...(a.evidence || [])].join(' ').toLowerCase();
        return hay.includes(q);
    });
}
function renderAlerts() {
    const list = document.getElementById('alertsList');
    const items = filteredAlerts().slice().reverse();
    if (!items.length) {
        list.innerHTML = '<p style="color:var(--dim)">No matching alerts</p>';
        return;
    }
    list.innerHTML = items.map(a => {
        const sev = safeSev(a.severity);
        const ev = (a.evidence || []).map(e => `<li>${esc(e)}</li>`).join('');
        const flowLine = a.flow ? `<div class="meta-line">Flow: ${esc(a.flow)}${a.server_name ? ' | SNI: ' + esc(a.server_name) : ''}</div>` : '';
        const details = ev ? `<details><summary>Evidence (${(a.evidence || []).length})</summary><ul>${ev}</ul></details>` : '';
        return `<div class="alert ${sev}"><div class="header"><span class="type">${esc(a.title || a.type || a.rule_name || 'Unknown Alert')}</span><span class="severity ${sev}">${esc(sev.toUpperCase())}</span></div><div class="detail">${esc(a.description || '')}</div>${flowLine}${details}<div class="time">${esc(a.timestamp || '')}</div></div>`;
    }).join('');
}
function renderRules() {
    const list = document.getElementById('rulesList');
    const q = (document.getElementById('ruleSearch').value || '').toLowerCase();
    const items = cachedRules.filter(r => !q || [r.id, r.name, r.description, ...(r.tags || [])].join(' ').toLowerCase().includes(q));
    if (!items.length) {
        list.innerHTML = '<p style="color:var(--dim)">No matching rules</p>';
        return;
    }
    list.innerHTML = items.map(r => `<div class="rule-card"><div class="name">${esc(r.name)}</div><div class="desc">${esc(r.description || '')}</div><div class="meta">Severity: ${esc(r.severity || 'low')} | ID: ${esc(r.id || '')}${r.tags && r.tags.length ? ' | Tags: ' + esc(r.tags.join(', ')) : ''}</div></div>`).join('');
}
async function loadStats() {
    try {
        const d = await apiFetch('/api/stats');
        document.getElementById('totalAlerts').textContent = d.total_alerts || 0;
        document.getElementById('criticalCount').textContent = (d.by_severity && d.by_severity.critical) || 0;
        document.getElementById('highCount').textContent = (d.by_severity && d.by_severity.high) || 0;
        document.getElementById('analysesCount').textContent = d.total_analyses || 0;
        const types = d.by_type || {};
        const grid = document.getElementById('typeGrid');
        if (Object.keys(types).length) {
            grid.innerHTML = Object.entries(types).map(([type, count]) => `<div class="type-card"><div class="type">${esc(type)}</div><div class="count">${esc(count)}</div></div>`).join('');
        }
    } catch (e) {}
}
async function loadAlerts() {
    try {
        const d = await apiFetch('/api/alerts?limit=100');
        cachedAlerts = d.alerts || [];
        renderAlerts();
    } catch (e) {}
}
async function loadRules() {
    try {
        const d = await apiFetch('/api/rules');
        cachedRules = d.rules || [];
        renderRules();
    } catch (e) {}
}
async function loadAnalyses() {
    try {
        const d = await apiFetch('/api/analyses');
        const list = document.getElementById('analysesList');
        if (!d.analyses || !d.analyses.length) {
            list.innerHTML = '<p style="color:var(--dim)">No analyses yet</p>';
            return;
        }
        list.innerHTML = d.analyses.slice().reverse().map(a => `<div class="alert"><div class="header"><span class="type">${esc(a.target || a.flow_key || 'Unknown')}</span><span class="severity low">${esc(a.status || a.classification || 'completed')}</span></div><div class="detail">Flows: ${esc(a.flows_extracted || 0)} | Packets: ${esc(a.total_packets || 0)} | Alerts: ${esc(a.alerts_generated || 0)}</div><div class="time">${esc(a.timestamp || '')}</div></div>`).join('');
    } catch (e) {}
}
async function connectSSE() {
    try {
        const headers = {};
        const tok = getToken();
        if (tok) { headers['Authorization'] = 'Bearer ' + tok; }
        const resp = await fetch(API + '/api/events', { headers });
        if (resp.status === 401) { setStatus('AUTH REQUIRED', 'auth'); return; }
        if (!resp.ok || !resp.body) { setStatus('POLLING', ''); return; }
        setStatus('LIVE SSE', 'live');
        const reader = resp.body.getReader();
        const dec = new TextDecoder();
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            const chunk = dec.decode(value, { stream: true });
            if (chunk.includes('event: alert')) { loadStats(); loadAlerts(); loadAnalyses(); }
        }
        setStatus('POLLING', '');
    } catch (e) { setStatus('POLLING', ''); }
}
document.querySelectorAll('.tab').forEach(tab => {
    tab.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
        document.querySelectorAll('.tab-content').forEach(c => c.classList.add('hidden'));
        tab.classList.add('active');
        document.getElementById('tab-' + tab.dataset.tab).classList.remove('hidden');
    });
});
document.querySelectorAll('.sev-btn').forEach(btn => {
    btn.addEventListener('click', () => {
        document.querySelectorAll('.sev-btn').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        activeSeverity = btn.dataset.sev;
        renderAlerts();
    });
});
document.getElementById('alertSearch').addEventListener('input', renderAlerts);
document.getElementById('ruleSearch').addEventListener('input', renderRules);
document.getElementById('exportJsonBtn').addEventListener('click', () => {
    const blob = new Blob([JSON.stringify(filteredAlerts(), null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'aegis-alerts.json';
    a.click();
});
document.getElementById('saveTokenBtn').addEventListener('click', () => {
    const tok = document.getElementById('tokenInput').value.trim();
    try { sessionStorage.setItem('aegis_api_token', tok); } catch (e) {}
    loadStats(); loadAlerts(); loadRules(); loadAnalyses(); connectSSE();
});
loadStats(); loadAlerts(); loadRules(); loadAnalyses(); connectSSE();
setInterval(() => { loadStats(); loadAlerts(); loadAnalyses(); }, 5000);
</script>
</body>
</html>"""
