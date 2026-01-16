from typing import List, Dict


class RiskAssessor:
    def __init__(self):
        self.severity_map = {
            "race_condition": "HIGH",
            "toctou": "HIGH",
            "invariant_violation": "MEDIUM"
        }

        self.invariant_severity_map = {
            "balance_non_negative": "HIGH",
            "owner_only_operations": "HIGH",
            "no_duplicate_operations": "MEDIUM",
            "status_based_operations": "MEDIUM"
        }

    def assess_race_condition(self, finding: Dict) -> str:
        events = finding.get("events", [])
        unique_users = len(set(e.get("user_id") for e in events))

        if unique_users > 1:
            return "HIGH"
        return "MEDIUM"

    def assess_toctou(self, finding: Dict) -> str:
        interfere_count = len(finding.get("interfere_events", []))
        if interfere_count > 1:
            return "HIGH"
        return "MEDIUM"

    def assess_invariant_violation(self, finding: Dict) -> str:
        invariant = finding.get("invariant", "")
        return self.invariant_severity_map.get(invariant, "MEDIUM")

    def assess(self, finding: Dict) -> str:
        finding_type = finding.get("type", "")

        if finding_type == "race_condition":
            return self.assess_race_condition(finding)
        elif finding_type == "toctou":
            return self.assess_toctou(finding)
        elif finding_type == "invariant_violation":
            return self.assess_invariant_violation(finding)

        return "LOW"

    def assess_all(self, findings: List[Dict]) -> List[Dict]:
        assessed = []
        for finding in findings:
            risk_level = self.assess(finding)
            finding["risk_level"] = risk_level
            assessed.append(finding)
        return assessed
