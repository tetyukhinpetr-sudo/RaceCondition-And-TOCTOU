from typing import List, Dict, Optional, Tuple
from datetime import datetime, timedelta
from event import Event


class EventTrace:
    def __init__(self, events: List[Event]):
        self.events = sorted(events)
        self.start_time = self.events[0].timestamp if self.events else None
        self.end_time = self.events[-1].timestamp if self.events else None
        self.duration = (
            self.end_time - self.start_time
            if self.start_time and self.end_time
            else timedelta(0)
        )

    def get_timeline(self) -> List[Dict]:
        timeline = []
        for i, event in enumerate(self.events):
            relative_time = (
                (event.timestamp - self.start_time).total_seconds() * 1000
                if self.start_time
                else 0
            )
            timeline.append({
                "index": i,
                "timestamp": event.timestamp.isoformat(),
                "relative_time_ms": relative_time,
                "resource_id": event.resource_id,
                "operation": event.operation,
                "user_id": event.user_id,
                "details": event.details
            })
        return timeline

    def to_dict(self) -> Dict:
        return {
            "events": [e.to_dict() for e in self.events],
            "start_time": self.start_time.isoformat() if self.start_time else None,
            "end_time": self.end_time.isoformat() if self.end_time else None,
            "duration_ms": self.duration.total_seconds() * 1000 if self.duration else 0,
            "event_count": len(self.events)
        }


class EvidenceBuilder:
    def __init__(self):
        pass

    def build_race_condition_evidence(
        self, events: List[Event], resource_id: str
    ) -> Dict:
        trace = EventTrace(events)

        conflicting_ops = []
        for i, event1 in enumerate(events):
            for event2 in events[i + 1:]:
                if (event1.operation != event2.operation or
                        event1.user_id != event2.user_id):
                    conflicting_ops.append({
                        "event1": event1.to_dict(),
                        "event2": event2.to_dict(),
                        "time_diff_ms": (
                            abs((event1.timestamp - event2.timestamp).total_seconds() * 1000)
                        )
                    })

        formal_statement = (
            f"Последовательность {len(events)} событий над ресурсом {resource_id} "
            f"в временном окне {trace.duration.total_seconds() * 1000:.2f} мс "
            f"создает состояние гонки: операции выполняются параллельно, "
            f"результат зависит от порядка выполнения."
        )

        return {
            "type": "race_condition_evidence",
            "resource_id": resource_id,
            "trace": trace.to_dict(),
            "timeline": trace.get_timeline(),
            "conflicting_operations": conflicting_ops,
            "parallel_operations_count": len(events),
            "time_window_ms": trace.duration.total_seconds() * 1000,
            "formal_statement": formal_statement,
            "evidence_chain": [e.to_dict() for e in events]
        }

    def build_toctou_evidence(
        self,
        check_event: Event,
        interfere_events: List[Event],
        use_event: Event,
        pattern_name: str
    ) -> Dict:
        all_events = [check_event] + interfere_events + [use_event]
        trace = EventTrace(all_events)

        check_to_interfere = (
            interfere_events[0].timestamp - check_event.timestamp
            if interfere_events
            else timedelta(0)
        )
        interfere_to_use = (
            use_event.timestamp - interfere_events[-1].timestamp
            if interfere_events
            else timedelta(0)
        )

        formal_statement = (
            f"Обнаружен паттерн TOCTOU ({pattern_name}): "
            f"CHECK ({check_event.operation}) в {check_event.timestamp.isoformat()} -> "
            f"INTERFERE ({len(interfere_events)} операций) -> "
            f"USE ({use_event.operation}) в {use_event.timestamp.isoformat()}. "
            f"Временное окно вмешательства: {check_to_interfere.total_seconds() * 1000:.2f} мс, "
            f"время до использования: {interfere_to_use.total_seconds() * 1000:.2f} мс. "
            f"Состояние ресурса было изменено между проверкой и использованием."
        )

        return {
            "type": "toctou_evidence",
            "pattern_name": pattern_name,
            "resource_id": check_event.resource_id,
            "trace": trace.to_dict(),
            "timeline": trace.get_timeline(),
            "check_event": check_event.to_dict(),
            "interfere_events": [e.to_dict() for e in interfere_events],
            "use_event": use_event.to_dict(),
            "check_to_interfere_ms": check_to_interfere.total_seconds() * 1000,
            "interfere_to_use_ms": interfere_to_use.total_seconds() * 1000,
            "total_window_ms": trace.duration.total_seconds() * 1000,
            "formal_statement": formal_statement,
            "evidence_chain": [e.to_dict() for e in all_events]
        }

    def build_invariant_violation_evidence(
        self,
        event: Event,
        invariant_name: str,
        invariant_condition: str,
        violation_details: Dict
    ) -> Dict:
        formal_statement = (
            f"Событие {event.operation} в {event.timestamp.isoformat()} "
            f"нарушает инвариант {invariant_name}: {invariant_condition}. "
            f"Ресурс: {event.resource_id}, пользователь: {event.user_id}. "
            f"Детали нарушения: {violation_details}"
        )

        return {
            "type": "invariant_violation_evidence",
            "invariant_name": invariant_name,
            "invariant_condition": invariant_condition,
            "resource_id": event.resource_id,
            "violating_event": event.to_dict(),
            "violation_time": event.timestamp.isoformat(),
            "violation_details": violation_details,
            "formal_statement": formal_statement,
            "evidence_chain": [event.to_dict()]
        }

    def build_temporal_analysis(
        self, events: List[Event]
    ) -> Dict:
        if not events:
            return {}

        sorted_events = sorted(events)
        intervals = []

        for i in range(len(sorted_events) - 1):
            interval = (
                sorted_events[i + 1].timestamp - sorted_events[i].timestamp
            )
            intervals.append({
                "from": sorted_events[i].to_dict(),
                "to": sorted_events[i + 1].to_dict(),
                "duration_ms": interval.total_seconds() * 1000
            })

        return {
            "total_events": len(events),
            "time_span_ms": (
                (sorted_events[-1].timestamp - sorted_events[0].timestamp).total_seconds() * 1000
                if len(sorted_events) > 1
                else 0
            ),
            "intervals": intervals,
            "average_interval_ms": (
                sum(i["duration_ms"] for i in intervals) / len(intervals)
                if intervals
                else 0
            )
        }

    def enhance_finding_with_evidence(
        self, finding: Dict, all_events: List[Event]
    ) -> Dict:
        enhanced = finding.copy()

        if finding.get("type") == "race_condition":
            events = [
                Event(
                    timestamp=datetime.fromisoformat(e["timestamp"]),
                    resource_id=e["resource_id"],
                    operation=e["operation"],
                    user_id=e["user_id"],
                    details=e.get("details", {})
                )
                for e in finding.get("events", [])
            ]
            evidence = self.build_race_condition_evidence(
                events, finding.get("resource_id", "")
            )
            enhanced["evidence"] = evidence
            enhanced["formal_proof"] = evidence["formal_statement"]

        elif finding.get("type") == "toctou":
            check_event = Event(
                timestamp=datetime.fromisoformat(finding["check_event"]["timestamp"]),
                resource_id=finding["check_event"]["resource_id"],
                operation=finding["check_event"]["operation"],
                user_id=finding["check_event"]["user_id"],
                details=finding["check_event"].get("details", {})
            )
            interfere_events = [
                Event(
                    timestamp=datetime.fromisoformat(e["timestamp"]),
                    resource_id=e["resource_id"],
                    operation=e["operation"],
                    user_id=e["user_id"],
                    details=e.get("details", {})
                )
                for e in finding.get("interfere_events", [])
            ]
            use_event = Event(
                timestamp=datetime.fromisoformat(finding["use_event"]["timestamp"]),
                resource_id=finding["use_event"]["resource_id"],
                operation=finding["use_event"]["operation"],
                user_id=finding["use_event"]["user_id"],
                details=finding["use_event"].get("details", {})
            )
            evidence = self.build_toctou_evidence(
                check_event,
                interfere_events,
                use_event,
                finding.get("pattern_name", "Unknown")
            )
            enhanced["evidence"] = evidence
            enhanced["formal_proof"] = evidence["formal_statement"]

        elif finding.get("type") == "invariant_violation":
            event = Event(
                timestamp=datetime.fromisoformat(finding["event"]["timestamp"]),
                resource_id=finding["event"]["resource_id"],
                operation=finding["event"]["operation"],
                user_id=finding["event"]["user_id"],
                details=finding["event"].get("details", {})
            )
            violation_details = {
                k: v for k, v in finding.items()
                if k not in ["type", "invariant", "resource_id", "event", "description"]
            }
            evidence = self.build_invariant_violation_evidence(
                event,
                finding.get("invariant", "Unknown"),
                finding.get("condition", "Unknown"),
                violation_details
            )
            enhanced["evidence"] = evidence
            enhanced["formal_proof"] = evidence["formal_statement"]

        temporal_analysis = self.build_temporal_analysis(all_events)
        enhanced["temporal_analysis"] = temporal_analysis

        return enhanced
