import json
from typing import List, Dict, Optional, Set
from datetime import timedelta
from pathlib import Path
from event import Event


class TOCTOUPattern:
    def __init__(
        self,
        name: str,
        description: str,
        check_ops: List[str],
        interfere_ops: List[str],
        use_ops: List[str],
        severity: str
    ):
        self.name = name
        self.description = description
        self.check_ops = set(check_ops)
        self.interfere_ops = set(interfere_ops)
        self.use_ops = set(use_ops)
        self.severity = severity

    def matches_check(self, operation: str) -> bool:
        return any(
            op.lower() in operation.lower()
            for op in self.check_ops
        )

    def matches_use(self, operation: str) -> bool:
        return any(
            op.lower() in operation.lower()
            for op in self.use_ops
        )

    def matches_interfere(self, operation: str) -> bool:
        return any(
            op.lower() in operation.lower()
            for op in self.interfere_ops
        )


class TOCTOUDetector:
    def __init__(
        self,
        time_window_ms: int = 1000,
        interference_window_ms: int = 500,
        config_path: Optional[str] = None
    ):
        if config_path is None:
            config_path = "config/toctou_patterns.json"

        self.time_window = timedelta(milliseconds=time_window_ms)
        self.interference_window = timedelta(milliseconds=interference_window_ms)
        self.patterns = self._load_patterns(config_path)

    def _load_patterns(self, config_path: str) -> List[TOCTOUPattern]:
        patterns = []

        try:
            config_file = Path(config_path)
            if not config_file.exists():
                return self._get_default_patterns()

            with open(config_file, "r", encoding="utf-8") as f:
                config = json.load(f)

            for pattern_config in config.get("patterns", []):
                pattern = TOCTOUPattern(
                    name=pattern_config["name"],
                    description=pattern_config["description"],
                    check_ops=pattern_config["check_ops"],
                    interfere_ops=pattern_config["interfere_ops"],
                    use_ops=pattern_config["use_ops"],
                    severity=pattern_config.get("severity", "high")
                )
                patterns.append(pattern)

            if config.get("default_time_window_ms"):
                self.time_window = timedelta(
                    milliseconds=config["default_time_window_ms"]
                )
            if config.get("interference_window_ms"):
                self.interference_window = timedelta(
                    milliseconds=config["interference_window_ms"]
                )

        except Exception:
            return self._get_default_patterns()

        return patterns

    def _get_default_patterns(self) -> List[TOCTOUPattern]:
        return [
            TOCTOUPattern(
                name="Default",
                description="Базовый шаблон TOCTOU",
                check_ops=["check_balance", "check_owner", "check_permission"],
                interfere_ops=["withdraw", "change_owner", "modify"],
                use_ops=["withdraw", "delete", "modify"],
                severity="high"
            )
        ]

    def find_toctou_pattern(
        self, events: List[Event]
    ) -> List[Dict]:
        findings = []
        events = sorted(events)

        for pattern in self.patterns:
            pattern_findings = self._detect_pattern(events, pattern)
            findings.extend(pattern_findings)

        return findings

    def _detect_pattern(
        self, events: List[Event], pattern: TOCTOUPattern
    ) -> List[Dict]:
        findings = []
        events = sorted(events)

        for i, check_event in enumerate(events):
            if not pattern.matches_check(check_event.operation):
                continue

            for j, use_event in enumerate(events[i + 1:], start=i + 1):
                if not pattern.matches_use(use_event.operation):
                    continue

                if check_event.user_id != use_event.user_id:
                    continue

                if check_event.resource_id != use_event.resource_id:
                    continue

                time_diff = use_event.timestamp - check_event.timestamp
                if time_diff > self.time_window:
                    break

                interfere_events = []
                interference_window_start = check_event.timestamp
                interference_window_end = use_event.timestamp

                for k, interfere_event in enumerate(events[i + 1:j], start=i + 1):
                    if not pattern.matches_interfere(interfere_event.operation):
                        continue

                    if interfere_event.resource_id != check_event.resource_id:
                        continue

                    if (interfere_event.timestamp > interference_window_start and
                            interfere_event.timestamp < interference_window_end):
                        interfere_events.append(interfere_event)

                if interfere_events:
                    check_to_interfere = (
                        interfere_events[0].timestamp - check_event.timestamp
                    )
                    interfere_to_use = (
                        use_event.timestamp - interfere_events[-1].timestamp
                    )

                    findings.append({
                        "type": "toctou",
                        "pattern_name": pattern.name,
                        "pattern_description": pattern.description,
                        "resource_id": check_event.resource_id,
                        "check_event": check_event.to_dict(),
                        "interfere_events": [e.to_dict() for e in interfere_events],
                        "use_event": use_event.to_dict(),
                        "time_window_ms": self.time_window.total_seconds() * 1000,
                        "check_to_interfere_ms": check_to_interfere.total_seconds() * 1000,
                        "interfere_to_use_ms": interfere_to_use.total_seconds() * 1000,
                        "severity": pattern.severity,
                        "description": (
                            f"Обнаружена уязвимость TOCTOU ({pattern.name}): "
                            f"проверка {check_event.operation} -> "
                            f"вмешательство {len(interfere_events)} операций -> "
                            f"использование {use_event.operation}"
                        )
                    })

        return findings

    def analyze(
        self, correlated_events: Dict[str, List[List[Event]]]
    ) -> List[Dict]:
        all_findings = []

        for resource_id, parallel_groups in correlated_events.items():
            all_resource_events = []
            for group in parallel_groups:
                all_resource_events.extend(group)

            if not all_resource_events:
                continue

            all_resource_events = sorted(all_resource_events)
            findings = self.find_toctou_pattern(all_resource_events)
            all_findings.extend(findings)

        return all_findings
