import json
from typing import List, Dict
from datetime import datetime
from jinja2 import Template


class ReportFormatter:
    def __init__(self):
        pass

    def format_console(self, findings: List[Dict]) -> str:
        if not findings:
            return "Уязвимостей не обнаружено.\n"

        output = []
        output.append("=" * 80)
        output.append("ОТЧЁТ ОБ ОБНАРУЖЕНИИ УЯЗВИМОСТЕЙ")
        output.append("=" * 80)
        output.append(f"Всего обнаружено: {len(findings)}\n")

        for i, finding in enumerate(findings, 1):
            output.append(f"\n[{i}] {finding.get('type', 'unknown').upper()}")
            output.append("-" * 80)
            output.append(f"Уровень риска: {finding.get('risk_level', 'UNKNOWN')}")
            output.append(f"Ресурс: {finding.get('resource_id', 'N/A')}")
            output.append(f"Описание: {finding.get('description', 'N/A')}")

            if finding.get('evidence'):
                evidence = finding['evidence']
                if evidence.get('formal_statement'):
                    output.append(f"\nФормальное доказательство:")
                    output.append(f"  {evidence['formal_statement']}")

                if evidence.get('timeline'):
                    output.append(f"\nВременная шкала:")
                    for item in evidence['timeline']:
                        output.append(
                            f"  [{item['relative_time_ms']:.2f} мс] "
                            f"{item['timestamp']} | "
                            f"{item['user_id']} | "
                            f"{item['operation']}"
                        )

            if finding.get('type') == 'race_condition':
                events = finding.get('events', [])
                output.append(f"\nСобытия ({len(events)}):")
                for event in events:
                    output.append(
                        f"  - {event.get('timestamp')} | "
                        f"{event.get('user_id')} | "
                        f"{event.get('operation')}"
                    )

                if finding.get('evidence') and finding['evidence'].get('conflicting_operations'):
                    output.append(f"\nКонфликтующие операции:")
                    for conflict in finding['evidence']['conflicting_operations']:
                        output.append(
                            f"  {conflict['event1']['operation']} ({conflict['event1']['user_id']}) "
                            f"<-> {conflict['event2']['operation']} ({conflict['event2']['user_id']}) "
                            f"[dt={conflict['time_diff_ms']:.2f} мс]"
                        )

            elif finding.get('type') == 'toctou':
                check = finding.get('check_event', {})
                use = finding.get('use_event', {})
                interfere = finding.get('interfere_events', [])
                output.append(f"\nПроверка: {check.get('timestamp')} | {check.get('operation')}")
                output.append(f"Вмешательство ({len(interfere)} событий):")
                for event in interfere:
                    output.append(
                        f"  - {event.get('timestamp')} | "
                        f"{event.get('user_id')} | "
                        f"{event.get('operation')}"
                    )
                output.append(f"Использование: {use.get('timestamp')} | {use.get('operation')}")

                if finding.get('evidence'):
                    evidence = finding['evidence']
                    if evidence.get('check_to_interfere_ms'):
                        output.append(
                            f"\nВременные интервалы:"
                            f"\n  CHECK -> INTERFERE: {evidence['check_to_interfere_ms']:.2f} мс"
                            f"\n  INTERFERE -> USE: {evidence['interfere_to_use_ms']:.2f} мс"
                            f"\n  Общее окно: {evidence['total_window_ms']:.2f} мс"
                        )

            elif finding.get('type') == 'invariant_violation':
                event = finding.get('event', {})
                output.append(f"\nСобытие: {event.get('timestamp')} | {event.get('operation')}")
                output.append(f"Инвариант: {finding.get('invariant', 'N/A')}")
                if finding.get('invariant_description'):
                    output.append(f"Описание инварианта: {finding.get('invariant_description')}")
                if finding.get('condition'):
                    output.append(f"Условие: {finding.get('condition')}")

            output.append("")

        output.append("=" * 80)
        return "\n".join(output)

    def format_json(self, findings: List[Dict]) -> str:
        report = {
            "timestamp": datetime.now().isoformat(),
            "total_findings": len(findings),
            "findings": findings,
            "metadata": {
                "report_version": "2.0",
                "evidence_included": True
            }
        }
        return json.dumps(report, indent=2, ensure_ascii=False)

    def format_html(self, findings: List[Dict]) -> str:
        html_template = """
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Отчёт об обнаружении уязвимостей</title>
    <style>
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            margin: 0;
            padding: 20px;
            background-color: #f5f5f5;
        }
        .container {
            max-width: 1400px;
            margin: 0 auto;
            background: white;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        h1 {
            color: #333;
            border-bottom: 3px solid #4CAF50;
            padding-bottom: 10px;
        }
        .summary {
            background: #e8f5e9;
            padding: 15px;
            border-radius: 5px;
            margin-bottom: 30px;
        }
        .finding {
            margin-bottom: 30px;
            border-left: 4px solid #ff9800;
            padding: 20px;
            background: #fafafa;
            border-radius: 5px;
        }
        .finding.high {
            border-left-color: #f44336;
        }
        .finding.medium {
            border-left-color: #ff9800;
        }
        .finding.low {
            border-left-color: #4CAF50;
        }
        .risk-badge {
            display: inline-block;
            padding: 5px 15px;
            border-radius: 20px;
            font-weight: bold;
            margin-bottom: 10px;
        }
        .risk-high {
            background: #ffebee;
            color: #c62828;
        }
        .risk-medium {
            background: #fff3e0;
            color: #e65100;
        }
        .risk-low {
            background: #e8f5e9;
            color: #2e7d32;
        }
        .evidence-box {
            background: #fff3cd;
            border-left: 4px solid #ffc107;
            padding: 15px;
            margin: 15px 0;
            border-radius: 5px;
        }
        .timeline {
            background: white;
            padding: 15px;
            border-radius: 5px;
            margin-top: 10px;
            position: relative;
        }
        .timeline-item {
            padding: 8px;
            border-left: 3px solid #2196F3;
            margin: 5px 0;
            background: #f8f9fa;
        }
        .timeline-item.check {
            border-left-color: #4CAF50;
        }
        .timeline-item.interfere {
            border-left-color: #f44336;
        }
        .timeline-item.use {
            border-left-color: #ff9800;
        }
        .event-list {
            background: white;
            padding: 15px;
            border-radius: 5px;
            margin-top: 10px;
        }
        .event-item {
            padding: 8px;
            border-bottom: 1px solid #eee;
        }
        .event-item:last-child {
            border-bottom: none;
        }
        .timestamp {
            color: #666;
            font-size: 0.9em;
        }
        .relative-time {
            color: #2196F3;
            font-weight: bold;
        }
        code {
            background: #f5f5f5;
            padding: 2px 6px;
            border-radius: 3px;
            font-family: 'Courier New', monospace;
        }
        .formal-proof {
            background: #e3f2fd;
            padding: 15px;
            border-radius: 5px;
            margin: 10px 0;
            font-style: italic;
        }
        .conflict-item {
            background: #ffebee;
            padding: 10px;
            margin: 5px 0;
            border-radius: 5px;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>Отчёт об обнаружении уязвимостей</h1>
        <div class="summary">
            <strong>Дата генерации:</strong> {{ timestamp }}<br>
            <strong>Всего обнаружено:</strong> {{ total_findings }}
        </div>

        {% if findings %}
            {% for finding in findings %}
            <div class="finding {{ finding.risk_level.lower() }}">
                <h2>[{{ loop.index }}] {{ finding.type.upper() }}</h2>
                <span class="risk-badge risk-{{ finding.risk_level.lower() }}">
                    {{ finding.risk_level }}
                </span>
                <p><strong>Ресурс:</strong> <code>{{ finding.resource_id }}</code></p>
                <p><strong>Описание:</strong> {{ finding.description }}</p>

                {% if finding.evidence %}
                <div class="evidence-box">
                    <h3>Доказательство</h3>
                    {% if finding.evidence.formal_statement %}
                    <div class="formal-proof">
                        {{ finding.evidence.formal_statement }}
                    </div>
                    {% endif %}

                    {% if finding.evidence.timeline %}
                    <div class="timeline">
                        <strong>Временная шкала:</strong>
                        {% for item in finding.evidence.timeline %}
                        <div class="timeline-item {{ item.operation_type if item.operation_type else '' }}">
                            <span class="relative-time">+{{ "%.2f"|format(item.relative_time_ms) }} мс</span> |
                            <span class="timestamp">{{ item.timestamp }}</span> |
                            <strong>{{ item.user_id }}</strong> |
                            <code>{{ item.operation }}</code>
                        </div>
                        {% endfor %}
                    </div>
                    {% endif %}
                </div>
                {% endif %}

                {% if finding.type == 'race_condition' %}
                    <div class="event-list">
                        <strong>События ({{ finding.events|length }}):</strong>
                        {% for event in finding.events %}
                        <div class="event-item">
                            <span class="timestamp">{{ event.timestamp }}</span> |
                            <strong>{{ event.user_id }}</strong> |
                            <code>{{ event.operation }}</code>
                        </div>
                        {% endfor %}
                    </div>

                    {% if finding.evidence and finding.evidence.conflicting_operations %}
                    <div class="event-list">
                        <strong>Конфликтующие операции:</strong>
                        {% for conflict in finding.evidence.conflicting_operations %}
                        <div class="conflict-item">
                            <code>{{ conflict.event1.operation }}</code> ({{ conflict.event1.user_id }}) 
                            ↔ 
                            <code>{{ conflict.event2.operation }}</code> ({{ conflict.event2.user_id }})
                            [dt={{ "%.2f"|format(conflict.time_diff_ms) }} мс]
                        </div>
                        {% endfor %}
                    </div>
                    {% endif %}

                {% elif finding.type == 'toctou' %}
                    <div class="event-list">
                        <strong>Проверка:</strong>
                        <div class="event-item check">
                            <span class="timestamp">{{ finding.check_event.timestamp }}</span> |
                            <code>{{ finding.check_event.operation }}</code>
                        </div>
                        <strong>Вмешательство ({{ finding.interfere_events|length }}):</strong>
                        {% for event in finding.interfere_events %}
                        <div class="event-item interfere">
                            <span class="timestamp">{{ event.timestamp }}</span> |
                            <strong>{{ event.user_id }}</strong> |
                            <code>{{ event.operation }}</code>
                        </div>
                        {% endfor %}
                        <strong>Использование:</strong>
                        <div class="event-item use">
                            <span class="timestamp">{{ finding.use_event.timestamp }}</span> |
                            <code>{{ finding.use_event.operation }}</code>
                        </div>
                    </div>

                    {% if finding.evidence %}
                    <div class="event-list">
                        <strong>Временные интервалы:</strong>
                        <ul>
                            <li>CHECK → INTERFERE: {{ "%.2f"|format(finding.evidence.check_to_interfere_ms) }} мс</li>
                            <li>INTERFERE → USE: {{ "%.2f"|format(finding.evidence.interfere_to_use_ms) }} мс</li>
                            <li>Общее окно: {{ "%.2f"|format(finding.evidence.total_window_ms) }} мс</li>
                        </ul>
                    </div>
                    {% endif %}

                {% elif finding.type == 'invariant_violation' %}
                    <div class="event-list">
                        <strong>Событие:</strong>
                        <div class="event-item">
                            <span class="timestamp">{{ finding.event.timestamp }}</span> |
                            <code>{{ finding.event.operation }}</code>
                        </div>
                        <strong>Инвариант:</strong> <code>{{ finding.invariant }}</code>
                        {% if finding.invariant_description %}
                        <p><em>{{ finding.invariant_description }}</em></p>
                        {% endif %}
                        {% if finding.condition %}
                        <p><strong>Условие:</strong> <code>{{ finding.condition }}</code></p>
                        {% endif %}
                    </div>
                {% endif %}
            </div>
            {% endfor %}
        {% else %}
            <p>Уязвимостей не обнаружено.</p>
        {% endif %}
    </div>
</body>
</html>
        """

        template = Template(html_template)
        return template.render(
            timestamp=datetime.now().isoformat(),
            total_findings=len(findings),
            findings=findings
        )
