#!/usr/bin/env python3
"""Add traffic analysis to the provisioned SafeLine access dashboard."""

import argparse
import json
from pathlib import Path


OVERVIEW_IDS = {
    1001: "请求数",
    1002: "4xx 响应",
    1003: "5xx 响应",
    1004: "P95 请求耗时",
    1005: "各站点请求速率",
    1006: "各站点 5xx 速率",
    1007: "WAF 拦截数",
    1008: "全球访问来源",
}


def panel(panel_id, kind, datasource, query, grid, *, unit, legend=None):
    target = {
        "refId": "A",
        "datasource": datasource,
        "queryType": "stats" if kind == "stat" else "statsRange",
        "expr": query,
    }
    if legend:
        target["legendFormat"] = legend
    if kind == "stat":
        options = {
            "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
            "textMode": "value",
            "colorMode": "none",
            "graphMode": "none",
        }
    else:
        options = {
            "legend": {"showLegend": True, "displayMode": "list", "placement": "bottom"},
            "tooltip": {"mode": "multi", "sort": "desc"},
        }
    return {
        "id": panel_id,
        "title": OVERVIEW_IDS[panel_id],
        "type": kind,
        "datasource": datasource,
        "gridPos": dict(zip(("x", "y", "w", "h"), grid)),
        "fieldConfig": {
            "defaults": {"unit": unit, "min": 0},
            "overrides": [],
        },
        "options": options,
        "targets": [target],
    }


def access_map(datasource, base):
    query = (
        f'{base} | stats by (src_ip) count() as requests '
        '| join by (src_ip) (options(ignore_global_time_filter=true) {app="safeline_geo"} '
        '| sort by (_time desc) partition by (src_ip) limit 1 '
        '| fields src_ip,latitude,longitude,country,city) inner '
        '| stats by (latitude,longitude,country,city) sum(requests) as requests '
        '| sort by (requests desc) limit 1000'
    )
    return {
        "id": 1008,
        "title": OVERVIEW_IDS[1008],
        "type": "geomap",
        "description": "按公网源 IP 估算位置。圆点大小表示请求量。[地理数据由 DB-IP 提供](https://db-ip.com/)。",
        "links": [{"title": "地理数据由 DB-IP 提供", "url": "https://db-ip.com/", "targetBlank": True}],
        "datasource": datasource,
        "gridPos": {"x": 0, "y": 12, "w": 24, "h": 12},
        "targets": [{"refId": "A", "datasource": datasource, "queryType": "instant",
                     "maxLines": 1000, "expr": query}],
        "transformations": [
            {"id": "extractFields", "options": {"source": "labels", "format": "auto",
                                                  "replace": False}},
            {"id": "convertFieldType", "options": {"conversions": [
                {"targetField": name, "destinationType": "number"}
                for name in ("latitude", "longitude", "requests")
            ]}},
            {"id": "filterFieldsByName", "options": {"include": {"names": [
                "latitude", "longitude", "country", "city", "requests"
            ]}}},
        ],
        "options": {
            "view": {"id": "zero", "zoom": 1},
            "controls": {"showZoom": True, "showAttribution": True},
            "basemap": {"type": "default", "name": "底图"},
            "layers": [{
                "type": "markers", "name": "公网访问",
                "location": {"mode": "coords", "latitude": "latitude", "longitude": "longitude"},
                "config": {"showLegend": True, "style": {
                    "color": {"fixed": "blue"},
                    "size": {"field": "requests", "fixed": 7, "min": 5, "max": 22},
                    "opacity": 0.75,
                }},
                "tooltip": True,
            }],
        },
    }


def augment(dashboard, *, geolocation=False):
    panels = dashboard["panels"]
    table = next(p for p in panels if p.get("id") == 1 and p["type"] == "table")
    target = table["targets"][0]
    base, found, _ = target["expr"].partition(" | sort by (")
    if not found or "safeline_access" not in base or "site:$site" not in base:
        raise ValueError("The access table does not have the expected shared filters")
    datasource = target["datasource"]

    # Take the site and text filters from the access table so selecting a site
    # has the same meaning in the table, aggregate cards and time series.
    cards = (
        ('count() as requests', "short"),
        ('count() if (status:~"^4[0-9]{2}$") as client_errors', "short"),
        ('count() if (status:~"^5[0-9]{2}$") as server_errors', "short"),
        ('quantile(0.95, duration_s) as p95', "s"),
    )
    overview = [
        panel(1001 + i, "stat", datasource, f"{base} | stats {stats}",
              (i * 5, 0, 5, 4), unit=unit)
        for i, (stats, unit) in enumerate(cards)
    ]
    blocks = panel(
        1007, "stat", datasource,
        '{app="safeline_block"} | format "<host>:<port>" as site '
        '| filter site:$site src_ip:~${source:doublequote} | stats count_uniq(event_key) as blocks',
        (20, 0, 4, 4), unit="short",
    )
    blocks["description"] = "按雷池原生拦截事件去重，支持站点和源 IP 筛选。"
    overview.append(blocks)
    overview.extend([
        panel(1005, "timeseries", datasource, f"{base} | stats by (site) rate() as requests",
              (0, 4, 12, 8), unit="reqps", legend="{{site}}"),
        panel(1006, "timeseries", datasource,
              f'{base} | stats by (site) rate() if (status:~"^5[0-9]{{2}}$") as errors',
              (12, 4, 12, 8), unit="reqps", legend="{{site}}"),
    ])
    if geolocation:
        overview.append(access_map(datasource, base))

    original = []
    for entry in panels:
        panel_id = entry.get("id")
        if panel_id in OVERVIEW_IDS:
            if entry["title"] != OVERVIEW_IDS[panel_id]:
                raise ValueError(f"Panel {panel_id} is already in use")
        else:
            original.append(entry)
    bottom = max(p["gridPos"]["y"] + p["gridPos"]["h"] for p in overview)
    gap = max(0, bottom - min(entry["gridPos"]["y"] for entry in original))
    for entry in original:
        entry["gridPos"]["y"] += gap
    dashboard["panels"] = overview + original
    return dashboard


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="Existing provisioned dashboard JSON")
    parser.add_argument("--geolocation", action="store_true", help="Show the GeoIP access map")
    args = parser.parse_args()
    dashboard = augment(json.loads(args.source.read_text(encoding="utf-8")), geolocation=args.geolocation)
    print(json.dumps(dashboard, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
