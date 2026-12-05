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


def start_jsonl_tailer(path: Path, interval: float = 1.0) -> threading.Thread:
    """Incrementally tail alerts.jsonl in a daemon thread so live alerts appear in the web UI."""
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
                        line = raw_line.strip()
                        if not line:
                            continue
                        try:
                            item = json.loads(line)
                            if isinstance(item, dict):
                                if "type" not in item and item.get("title"):
                                    item["type"] = item["title"]
                                push_alert(item)
                        except json.JSONDecodeError:
                            continue
                    offset = f.tell()
            except OSError:
                continue

    th = threading.Thread(target=_loop, daemon=True, name="aegis-jsonl-tailer")
    th.start()
    return th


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
    """Load persisted alerts from alerts.jsonl into memory. Returns number loaded."""
    if not path.is_file():
        return 0
    loaded = 0
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                if isinstance(item, dict):
                    if "type" not in item and item.get("title"):
                        item["type"] = item["title"]
                    push_alert(item)
                    loaded += 1
            except json.JSONDecodeError:
                continue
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


@router.get("/api/rules")
def get_rules() -> dict:
    if not _RULES:
        _load_default_rules()
    return {"rules": _RULES, "count": len(_RULES)}


@router.get("/api/analyses")
def get_analyses() -> dict:
    return {"analyses": _ANALYSES, "count": len(_ANALYSES)}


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
:root{--bg:#0a0a12;--surface:#12121f;--border:#1e1e35;--text:#e0e0f0;--dim:#666;--accent:#ef4444;--accent2:#dc2626;--danger:#ff4466;--warning:#ffaa00;--safe:#00cc66;--cyan:#00ccff}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:var(--bg);color:var(--text);line-height:1.6;min-height:100vh}
.container{max-width:1400px;margin:0 auto;padding:2rem}
header{text-align:center;margin-bottom:2rem}
header h1{font-size:3rem;background:linear-gradient(135deg,var(--accent),#fbbf24);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;font-weight:800;letter-spacing:4px;animation:glow 2s ease-in-out infinite alternate}
@keyframes glow{from{filter:drop-shadow(0 0 10px rgba(239,68,68,0.3))}to{filter:drop-shadow(0 0 20px rgba(251,191,36,0.5))}}
header p{color:var(--dim);margin-top:0.5rem;font-size:1.1rem}
.dashboard{display:grid;grid-template-columns:repeat(4,1fr);gap:1rem;margin-bottom:2rem}
.stat-card{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:1.5rem;text-align:center;transition:all 0.3s}
.stat-card:hover{border-color:var(--accent);transform:translateY(-2px)}
.stat-card .value{font-size:2.5rem;font-weight:700}
.stat-card .label{color:var(--dim);font-size:0.85rem;text-transform:uppercase;letter-spacing:1px}
.stat-card.critical .value{color:var(--danger)}
.stat-card.high .value{color:#f97316}
.stat-card.medium .value{color:var(--warning)}
.tabs{display:flex;gap:0.5rem;margin-bottom:1.5rem;border-bottom:1px solid var(--border);padding-bottom:0.5rem}
.tab{padding:0.5rem 1rem;background:transparent;border:none;color:var(--dim);cursor:pointer;border-radius:8px 8px 0 0;transition:all 0.2s}
.tab:hover{color:var(--text)}
.tab.active{background:var(--surface);color:var(--accent)}
.card{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:1.5rem;margin-bottom:1.5rem}
.card h2{color:var(--accent);margin-bottom:1rem;font-size:1.2rem}
.alerts-list{max-height:500px;overflow-y:auto}
.alert{background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:1rem;margin-bottom:0.8rem;border-left:4px solid var(--border)}
.alert.critical{border-left-color:var(--danger)}
.alert.high{border-left-color:#f97316}
.alert.medium{border-left-color:var(--warning)}
.alert.low{border-left-color:var(--cyan)}
.alert .header{display:flex;justify-content:space-between;align-items:center}
.alert .type{font-weight:600;color:var(--text)}
.alert .severity{font-size:0.75rem;padding:0.2rem 0.5rem;border-radius:4px;font-weight:600}
.alert .severity.critical{background:rgba(255,68,102,0.2);color:var(--danger)}
.alert .severity.high{background:rgba(249,115,22,0.2);color:#f97316}
.alert .severity.medium{background:rgba(255,170,0,0.2);color:var(--warning)}
.alert .severity.low{background:rgba(0,204,255,0.2);color:var(--cyan)}
.alert .detail{color:var(--dim);font-size:0.85rem;margin-top:0.5rem}
.alert .time{color:var(--dim);font-size:0.75rem;margin-top:0.3rem}
.rule-card{background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:1rem;margin-bottom:0.5rem}
.rule-card .name{font-weight:600;color:var(--accent)}
.rule-card .desc{color:var(--dim);font-size:0.85rem;margin-top:0.3rem}
.rule-card .meta{font-size:0.75rem;color:var(--dim);margin-top:0.5rem}
.hidden{display:none}
.type-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:0.8rem}
.type-card{background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:1rem;text-align:center}
.type-card .type{font-weight:600;color:var(--accent)}
.type-card .count{font-size:1.5rem;font-weight:700}
</style>
</head>
<body>
<div class="container">
    <header>
        <h1>AEGIS</h1>
        <p>Behavioral IDS for Agentic Attacks</p>
    </header>

    <div class="dashboard">
        <div class="stat-card">
            <div class="value" id="totalAlerts">0</div>
            <div class="label">Total Alerts</div>
        </div>
        <div class="stat-card critical">
            <div class="value" id="criticalCount">0</div>
            <div class="label">Critical</div>
        </div>
        <div class="stat-card high">
            <div class="value" id="highCount">0</div>
            <div class="label">High</div>
        </div>
        <div class="stat-card">
            <div class="value" id="analysesCount">0</div>
            <div class="label">Analyses</div>
        </div>
    </div>

    <div class="tabs">
        <button class="tab active" data-tab="alerts">Alerts</button>
        <button class="tab" data-tab="rules">Detection Rules</button>
        <button class="tab" data-tab="analyses">Analyses</button>
        <button class="tab" data-tab="types">By Type</button>
    </div>

    <div id="tab-alerts" class="tab-content">
        <div class="card">
            <h2>Recent Alerts</h2>
            <div class="alerts-list" id="alertsList">
                <p style="color:var(--dim)">No alerts detected</p>
            </div>
        </div>
    </div>

    <div id="tab-rules" class="tab-content hidden">
        <div class="card">
            <h2>Detection Rules</h2>
            <div class="alerts-list" id="rulesList">
                <p style="color:var(--dim)">Loading rules...</p>
            </div>
        </div>
    </div>

    <div id="tab-analyses" class="tab-content hidden">
        <div class="card">
            <h2>Analysis History</h2>
            <div class="alerts-list" id="analysesList">
                <p style="color:var(--dim)">No analyses yet</p>
            </div>
        </div>
    </div>

    <div id="tab-types" class="tab-content hidden">
        <div class="card">
            <h2>Alerts by Type</h2>
            <div class="type-grid" id="typeGrid">
                <p style="color:var(--dim)">No data</p>
            </div>
        </div>
    </div>
</div>

<script>
const API = '';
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

async function loadStats() {
    try {
        const d = await fetch(API + '/api/stats').then(r => r.json());
        document.getElementById('totalAlerts').textContent = d.total_alerts || 0;
        document.getElementById('criticalCount').textContent = (d.by_severity && d.by_severity.critical) || 0;
        document.getElementById('highCount').textContent = (d.by_severity && d.by_severity.high) || 0;
        document.getElementById('analysesCount').textContent = d.total_analyses || 0;
        
        const types = d.by_type || {};
        const grid = document.getElementById('typeGrid');
        if (Object.keys(types).length) {
            grid.innerHTML = Object.entries(types).map(([type, count]) => `
                <div class="type-card">
                    <div class="type">${esc(type)}</div>
                    <div class="count">${esc(count)}</div>
                </div>
            `).join('');
        }
    } catch(e) {
        console.error(e);
    }
}

async function loadAlerts() {
    try {
        const d = await fetch(API + '/api/alerts?limit=20').then(r => r.json());
        const list = document.getElementById('alertsList');
        if (!d.alerts || !d.alerts.length) {
            list.innerHTML = '<p style="color:var(--dim)">No alerts detected</p>';
            return;
        }
        list.innerHTML = d.alerts.map(a => {
            const sev = safeSev(a.severity);
            return `
            <div class="alert ${sev}">
                <div class="header">
                    <span class="type">${esc(a.title || a.type || a.rule_name || 'Unknown Alert')}</span>
                    <span class="severity ${sev}">${esc(sev.toUpperCase())}</span>
                </div>
                <div class="detail">${esc(a.description || '')}</div>
                <div class="time">${esc(a.timestamp || '')}</div>
            </div>
        `}).join('');
    } catch(e) {
        console.error(e);
    }
}

async function loadRules() {
    try {
        const d = await fetch(API + '/api/rules').then(r => r.json());
        const list = document.getElementById('rulesList');
        if (!d.rules || !d.rules.length) {
            list.innerHTML = '<p style="color:var(--dim)">No rules loaded</p>';
            return;
        }
        list.innerHTML = d.rules.map(r => `
            <div class="rule-card">
                <div class="name">${esc(r.name)}</div>
                <div class="desc">${esc(r.description || '')}</div>
                <div class="meta">Severity: ${esc(r.severity || 'low')} | ID: ${esc(r.id || '')}</div>
            </div>
        `).join('');
    } catch(e) {
        console.error(e);
    }
}

async function loadAnalyses() {
    try {
        const d = await fetch(API + '/api/analyses').then(r => r.json());
        const list = document.getElementById('analysesList');
        if (!d.analyses || !d.analyses.length) {
            list.innerHTML = '<p style="color:var(--dim)">No analyses yet</p>';
            return;
        }
        list.innerHTML = d.analyses.slice().reverse().map(a => `
            <div class="alert">
                <div class="header">
                    <span class="type">${esc(a.target || a.flow_key || 'Unknown')}</span>
                    <span class="severity low">${esc(a.status || a.classification || 'completed')}</span>
                </div>
                <div class="time">${esc(a.timestamp || '')}</div>
            </div>
        `).join('');
    } catch(e) {
        console.error(e);
    }
}

document.querySelectorAll('.tab').forEach(tab => {
    tab.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
        document.querySelectorAll('.tab-content').forEach(c => c.classList.add('hidden'));
        tab.classList.add('active');
        document.getElementById('tab-' + tab.dataset.tab).classList.remove('hidden');
    });
});

loadStats();
loadAlerts();
loadRules();
loadAnalyses();
if (window.EventSource) {
    try {
        const es = new EventSource(API + '/api/events');
        es.addEventListener('alert', () => { loadStats(); loadAlerts(); });
    } catch(e) {}
}
setInterval(() => { loadStats(); loadAlerts(); }, 5000);
</script>
</body>
</html>"""
