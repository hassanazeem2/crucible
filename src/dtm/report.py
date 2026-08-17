from __future__ import annotations

import html
import json
import re
from pathlib import Path
from typing import Any

from .io import read_jsonl
from .scenario import Scenario


ATTACK_TECHNIQUE_TAG = re.compile(r"attack\.(t\d{4}(?:\.\d{3})?)", re.IGNORECASE)


def build_attack_heatmap(
    raw_dir: Path,
    alert_path: Path,
    scenario: Scenario | None = None,
) -> list[dict[str, Any]]:
    """Summarize technique detection for one recorded scenario run."""
    actions = list(read_jsonl(raw_dir / "actions.jsonl"))
    run_scenario_ids = {
        str(action["scenario_id"])
        for action in actions
        if action.get("scenario_id") is not None
    }
    if scenario is not None:
        run_scenario_ids.add(scenario.id)

    techniques: dict[str, dict[str, Any]] = {}
    if scenario is not None:
        for step in scenario.steps:
            technique_id = str(step.get("technique_id", "")).upper()
            if technique_id and technique_id not in techniques:
                techniques[technique_id] = {
                    "technique_id": technique_id,
                    "actions": [],
                    "action_count": 0,
                    "alert_count": 0,
                }

    for action in actions:
        technique_id = str(action.get("technique_id", "")).upper()
        if not technique_id:
            continue
        item = techniques.setdefault(
            technique_id,
            {
                "technique_id": technique_id,
                "actions": [],
                "action_count": 0,
                "alert_count": 0,
            },
        )
        item["action_count"] += 1
        action_name = str(action.get("action", ""))
        if action_name and action_name not in item["actions"]:
            item["actions"].append(action_name)

    for alert in read_jsonl(alert_path):
        alert_scenario_id = alert.get("scenario_id")
        if (
            alert_scenario_id is not None
            and run_scenario_ids
            and str(alert_scenario_id) not in run_scenario_ids
        ):
            continue
        alert_techniques = {
            match.group(1).upper()
            for tag in alert.get("tags", [])
            if isinstance(tag, str)
            for match in [ATTACK_TECHNIQUE_TAG.fullmatch(tag)]
            if match
        }
        for technique_id in alert_techniques:
            if technique_id in techniques:
                techniques[technique_id]["alert_count"] += 1

    for item in techniques.values():
        if item["alert_count"]:
            item["status"] = "detected"
        elif item["action_count"]:
            item["status"] = "missed"
        else:
            item["status"] = "not_exercised"
    return list(techniques.values())


def build_timeline(raw_dir: Path, event_path: Path, alert_path: Path) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for action in read_jsonl(raw_dir / "actions.jsonl"):
        items.append(
            {
                "time": action["timestamp"],
                "kind": "action",
                "title": f"{action['action']} ({action['technique_id']})",
                "detail": action["description"],
            }
        )
    for event in read_jsonl(event_path):
        items.append(
            {
                "time": event["time"],
                "kind": "telemetry",
                "title": f"{event['activity_name']} / OCSF {event['class_uid']}",
                "detail": event["metadata"]["uid"],
            }
        )
    for alert in read_jsonl(alert_path):
        items.append(
            {
                "time": alert["time"],
                "kind": "alert",
                "title": alert["title"],
                "detail": f"{alert['rule_id']} · {', '.join(alert['tags'])}",
            }
        )
    return sorted(items, key=lambda item: (item["time"], item["kind"]))


def render_report(
    raw_dir: Path,
    event_path: Path,
    alert_path: Path,
    metrics: dict[str, Any],
    output_path: Path,
    scenario: Scenario | None = None,
) -> None:
    timeline = build_timeline(raw_dir, event_path, alert_path)
    heatmap = build_attack_heatmap(raw_dir, alert_path, scenario)
    rows = "\n".join(
        f"""<li class="{html.escape(item['kind'])}">
          <time>{html.escape(item['time'])}</time>
          <div><strong>{html.escape(item['title'])}</strong><small>{html.escape(item['detail'])}</small></div>
        </li>"""
        for item in timeline
    )
    metric_cards = "\n".join(
        f"<div class='metric'><span>{html.escape(key.replace('_', ' ').title())}</span>"
        f"<strong>{html.escape(str(value))}</strong></div>"
        for key, value in metrics.items()
        if key in {"coverage_percent", "alert_count", "time_to_detect_seconds", "false_positive_rate"}
    )
    heatmap_cells = "\n".join(
        f"""<article class="technique {html.escape(item['status'])}">
          <span class="technique-id">{html.escape(item['technique_id'])}</span>
          <strong>{html.escape(item['status'].replace('_', ' ').title())}</strong>
          <small>{item['action_count']} action(s) · {item['alert_count']} alert(s)</small>
        </article>"""
        for item in heatmap
    )
    document = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Detection Time Machine Report</title>
<style>
:root{{--ink:#eef4ff;--muted:#8ea0ba;--panel:#111a2a;--line:#26364e;--action:#f2b84b;--telemetry:#55c2ff;--alert:#ff637d}}
*{{box-sizing:border-box}} body{{margin:0;background:#08101d;color:var(--ink);font:15px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}}
main{{max-width:1050px;margin:auto;padding:48px 24px}} h1{{font-size:clamp(30px,6vw,64px);letter-spacing:-.06em;margin:0}}
.eyebrow{{color:#55c2ff;text-transform:uppercase;letter-spacing:.16em}} .subtitle{{color:var(--muted);max-width:700px}}
.metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin:32px 0}}
.metric{{background:var(--panel);border:1px solid var(--line);padding:18px}} .metric span,.metric strong{{display:block}} .metric span{{color:var(--muted);font-size:12px}} .metric strong{{font-size:25px;margin-top:7px}}
.heatmap{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin:16px 0 34px}}
.technique{{background:var(--panel);border:1px solid var(--line);border-top:4px solid var(--muted);padding:16px}} .technique span,.technique strong,.technique small{{display:block}}
.technique-id{{color:var(--muted);font-size:12px}} .technique strong{{margin:5px 0}} .technique.detected{{border-top-color:#62d68b}} .technique.detected strong{{color:#62d68b}} .technique.missed{{border-top-color:var(--alert)}} .technique.missed strong{{color:var(--alert)}} .technique.not_exercised{{opacity:.7}}
ol{{list-style:none;padding:0;margin:34px 0}} li{{display:grid;grid-template-columns:210px 12px 1fr;gap:18px;position:relative;padding-bottom:25px}}
li:before{{content:"";grid-column:2;width:10px;height:10px;border-radius:50%;margin-top:7px;background:currentColor;z-index:1}}
li:after{{content:"";position:absolute;left:215px;top:17px;bottom:-7px;width:1px;background:var(--line)}} li:last-child:after{{display:none}}
time{{color:var(--muted);font-size:12px;padding-top:3px}} small{{display:block;color:var(--muted);margin-top:4px}}
.action{{color:var(--action)}} .telemetry{{color:var(--telemetry)}} .alert{{color:var(--alert)}} li div{{color:var(--ink)}}
pre{{white-space:pre-wrap;background:var(--panel);border:1px solid var(--line);padding:18px;color:var(--muted)}}
@media(max-width:650px){{li{{grid-template-columns:12px 1fr}}li time{{grid-column:2}}li:before{{grid-column:1;grid-row:1/3}}li:after{{left:5px}}}}
</style>
</head>
<body><main>
<p class="eyebrow">Reproducible detection experiment</p>
<h1>Detection Time Machine</h1>
<p class="subtitle">Attack actions, normalized OCSF telemetry, and Sigma alerts on one deterministic timeline.</p>
<section class="metrics">{metric_cards}</section>
<h2>Run ATT&amp;CK technique detection</h2>
<section class="heatmap">{heatmap_cells}</section>
<h2>Attack → telemetry → alert</h2>
<ol>{rows}</ol>
<h2>Experiment record</h2>
<pre>{html.escape(json.dumps(metrics, indent=2, sort_keys=True))}</pre>
</main></body></html>"""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(document, encoding="utf-8")

