#!/usr/bin/env python3
"""Generate deploy/elastic/aegis-kibana.ndjson (Kibana 8.x saved objects).

Run from the repository root: python3 scripts/gen-kibana-objects.py
(--check exits 1 if the committed file differs from what would be written).
Import with: Stack Management > Saved Objects > Import, or
  curl -X POST "$KIBANA/api/saved_objects/_import?overwrite=true" \
       -H "kbn-xsrf: true" --form file=@deploy/elastic/aegis-kibana.ndjson
"""
import json
import sys

IP = "aegis-alerts"
VERSION = "8.17.0"


def search_source(query):
    return json.dumps({"query": {"query": query, "language": "kuery"}, "filter": [],
                       "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})


def saved_search(oid, title, query, columns):
    return {"id": oid, "type": "search", "attributes": {
        "title": title, "description": "", "columns": columns, "sort": [["@timestamp", "desc"]],
        "kibanaSavedObjectMeta": {"searchSourceJSON": search_source(query)}},
        "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": IP}]}


def lens(oid, title, vis_type, columns, order, visualization):
    return {"id": oid, "type": "lens", "attributes": {
        "title": title, "description": "", "visualizationType": vis_type,
        "state": {"datasourceStates": {"formBased": {"layers": {"layer1": {
            "columns": columns, "columnOrder": order, "incompleteColumns": {}}}}},
            "visualization": visualization, "query": {"query": "", "language": "kuery"}, "filters": []}},
        "references": [{"type": "index-pattern", "id": IP, "name": "indexpattern-datasource-layer-layer1"}],
        # The state above uses the current (formBased) schema; without these
        # Kibana would run the pre-8.x Lens migrations on it.
        "coreMigrationVersion": "8.8.0", "typeMigrationVersion": "8.9.0"}


count = {"label": "Alerts", "dataType": "number", "operationType": "count", "isBucketed": False,
         "scale": "ratio", "sourceField": "___records___", "params": {"emptyAsNull": True}}


def terms(field, label, size=10):
    return {"label": label, "dataType": "string", "operationType": "terms", "sourceField": field,
            "isBucketed": True, "scale": "ordinal",
            "params": {"size": size, "orderBy": {"type": "column", "columnId": "count"}, "orderDirection": "desc",
                       "otherBucket": True, "missingBucket": False}}


objects = [
    {"id": IP, "type": "index-pattern", "attributes": {
        "title": "aegis-alerts*", "name": "Aegis alerts", "timeFieldName": "@timestamp"}, "references": []},
    saved_search("aegis-all-alerts", "Aegis: all alerts", "",
                 ["rule.id", "aegis.severity", "source.ip", "destination.domain", "aegis.confidence", "rule.name"]),
    saved_search("aegis-correlated-leads", "Aegis: correlated leads (AEGIS-C01)", 'rule.id : "AEGIS-C01"',
                 ["aegis.severity", "source.ip", "aegis.class", "aegis.confidence", "event.reason"]),
    saved_search("aegis-llm-egress", "Aegis: LLM egress from unapproved hosts", 'aegis.detector : "llm_egress"',
                 ["source.ip", "destination.domain", "aegis.class", "process.name", "aegis.confidence"]),
    lens("aegis-alerts-over-time", "Aegis: alerts over time by rule", "lnsXY",
         {"date": {"label": "@timestamp", "dataType": "date", "operationType": "date_histogram",
                   "sourceField": "@timestamp", "isBucketed": True, "scale": "interval",
                   "params": {"interval": "auto", "includeEmptyRows": True, "dropPartials": False}},
          "count": count, "rule": terms("rule.id", "Rule")},
         ["rule", "date", "count"],
         {"legend": {"isVisible": True, "position": "right"}, "preferredSeriesType": "bar_stacked",
          "valueLabels": "hide", "fittingFunction": "None",
          "layers": [{"layerId": "layer1", "accessors": ["count"], "position": "top", "seriesType": "bar_stacked",
                      "showGridlines": False, "layerType": "data", "xAccessor": "date", "splitAccessor": "rule"}]}),
    lens("aegis-top-hosts", "Aegis: hosts with the most alerts", "lnsDatatable",
         {"host": terms("source.ip", "Host", 20), "count": count},
         ["host", "count"],
         {"layerId": "layer1", "layerType": "data", "columns": [{"columnId": "host"}, {"columnId": "count"}]}),
]

panels = [
    ("aegis-alerts-over-time", "lens", 0, 0, 32, 12),
    ("aegis-top-hosts", "lens", 32, 0, 16, 12),
    ("aegis-correlated-leads", "search", 0, 12, 48, 12),
    ("aegis-llm-egress", "search", 0, 24, 24, 15),
    ("aegis-all-alerts", "search", 24, 24, 24, 15),
]
panels_json, refs = [], []
for i, (oid, typ, x, y, w, h) in enumerate(panels):
    panels_json.append({"version": VERSION, "type": typ, "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(i + 1)},
                        "panelIndex": str(i + 1), "embeddableConfig": {"enhancements": {}}, "panelRefName": f"panel_{i}"})
    refs.append({"name": f"panel_{i}", "type": typ, "id": oid})
objects.append({"id": "aegis-overview", "type": "dashboard", "attributes": {
    "title": "Aegis overview", "description": "Aegis alerts: correlated leads, LLM egress, operator behavior and beaconing.",
    "panelsJSON": json.dumps(panels_json), "optionsJSON": json.dumps({"useMargins": True, "syncColors": False, "hidePanelTitles": False}),
    "timeRestore": False, "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}},
    "references": refs})

OUT = "deploy/elastic/aegis-kibana.ndjson"
text = "".join(json.dumps(o, separators=(",", ":")) + "\n" for o in objects)
if "--check" in sys.argv[1:]:
    with open(OUT) as f:
        if f.read() != text:
            sys.exit(f"{OUT} is out of date: run python3 scripts/gen-kibana-objects.py")
    print(f"{OUT} is up to date")
else:
    with open(OUT, "w") as f:
        f.write(text)
    print(f"wrote {len(objects)} saved objects")
