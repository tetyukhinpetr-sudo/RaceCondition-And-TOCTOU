from typing import List, Dict
from event import Event


class RaceConditionDetector:
    STATE_CHANGING_OPERATIONS = {
        "withdraw", "deposit", "update", "delete", "modify",
        "transfer", "change_owner", "lock", "unlock"
    }

    def __init__(self):
        pass

    def is_state_changing(self, operation: str) -> bool:
        return operation.lower() in self.STATE_CHANGING_OPERATIONS

    def detect_race_condition(
        self, parallel_events: List[Event]
    ) -> bool:
        if len(parallel_events) < 2:
            return False

        state_changing = [
            e for e in parallel_events
            if self.is_state_changing(e.operation)
        ]

        if len(state_changing) < 2:
            return False

        unique_users = set(e.user_id for e in state_changing)
        if len(unique_users) < 2:
            return True

        return True

    def analyze(
        self, correlated_events: Dict[str, List[List[Event]]]
    ) -> List[Dict]:
        findings = []

        for resource_id, parallel_groups in correlated_events.items():
            for group in parallel_groups:
                if self.detect_race_condition(group):
                    findings.append({
                        "type": "race_condition",
                        "resource_id": resource_id,
                        "events": [e.to_dict() for e in group],
                        "severity": "high",
                        "description": (
                            f"Обнаружена гонка состояний: "
                            f"{len(group)} параллельных операций изменения "
                            f"над ресурсом {resource_id}"
                        )
                    })

        return findings
