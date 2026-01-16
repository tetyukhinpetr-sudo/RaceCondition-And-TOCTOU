import json
import re
from typing import List, Dict, Optional, Set, Tuple
from pathlib import Path
from event import Event


class InvariantRule:
    def __init__(
        self,
        name: str,
        description: str,
        rule_type: str,
        condition: str,
        trigger_ops: List[str],
        severity: str,
        state_field: Optional[str] = None,
        enabled: bool = True
    ):
        self.name = name
        self.description = description
        self.rule_type = rule_type
        self.condition = condition
        self.trigger_ops = trigger_ops
        self.severity = severity
        self.state_field = state_field
        self.enabled = enabled

    def should_check(self, operation: str) -> bool:
        if not self.enabled:
            return False
        if "*" in self.trigger_ops:
            return True
        return any(
            op.lower() in operation.lower()
            for op in self.trigger_ops
        )


class InvariantChecker:
    def __init__(self, config_path: Optional[str] = None):
        if config_path is None:
            config_path = "config/invariants.json"

        self.resource_balances = {}
        self.operation_history = set()
        self.resource_owners = {}
        self.resource_statuses = {}
        self.resource_states = {}
        self.rules = self._load_invariants(config_path)

    def _load_invariants(self, config_path: str) -> List[InvariantRule]:
        rules = []

        try:
            config_file = Path(config_path)
            if not config_file.exists():
                return self._get_default_rules()

            with open(config_file, "r", encoding="utf-8") as f:
                config = json.load(f)

            for inv_config in config.get("invariants", []):
                if not inv_config.get("enabled", True):
                    continue

                rule = InvariantRule(
                    name=inv_config["name"],
                    description=inv_config["description"],
                    rule_type=inv_config["rule_type"],
                    condition=inv_config["condition"],
                    trigger_ops=inv_config["trigger_ops"],
                    severity=inv_config.get("severity", "medium"),
                    state_field=inv_config.get("state_field"),
                    enabled=inv_config.get("enabled", True)
                )
                rules.append(rule)

        except Exception:
            return self._get_default_rules()

        return rules

    def _get_default_rules(self) -> List[InvariantRule]:
        return [
            InvariantRule(
                name="BalanceNonNegative",
                description="Баланс не может быть отрицательным",
                rule_type="state_constraint",
                condition="balance >= 0",
                trigger_ops=["withdraw", "transfer"],
                severity="high",
                state_field="balance"
            ),
            InvariantRule(
                name="NoDuplicateOperations",
                description="Операция не может выполняться дважды",
                rule_type="uniqueness",
                condition="unique(timestamp, resource_id, operation, user_id)",
                trigger_ops=["*"],
                severity="medium"
            )
        ]

    def _update_resource_state(
        self, resource_id: str, event: Event, all_events: List[Event]
    ):
        if resource_id not in self.resource_states:
            self.resource_states[resource_id] = {}

        for prev_event in all_events:
            if prev_event.timestamp >= event.timestamp:
                break

            if prev_event.resource_id != resource_id:
                continue

            if prev_event.operation == "create":
                self.resource_states[resource_id]["created"] = True
                if "owner" not in self.resource_states[resource_id]:
                    self.resource_states[resource_id]["owner"] = prev_event.user_id
                if "status" not in self.resource_states[resource_id]:
                    self.resource_states[resource_id]["status"] = "active"
            elif prev_event.operation == "deposit":
                if "balance" not in self.resource_states[resource_id]:
                    self.resource_states[resource_id]["balance"] = 0.0
                amount = float(prev_event.details.get("amount", "0"))
                self.resource_states[resource_id]["balance"] += amount
            elif prev_event.operation == "withdraw":
                if "balance" not in self.resource_states[resource_id]:
                    self.resource_states[resource_id]["balance"] = 0.0
                amount = float(prev_event.details.get("amount", "0"))
                self.resource_states[resource_id]["balance"] -= amount
            elif prev_event.operation == "set_status":
                status = prev_event.details.get("status", "unknown")
                self.resource_states[resource_id]["status"] = status
            elif prev_event.operation == "change_owner":
                new_owner = prev_event.details.get("new_owner", prev_event.user_id)
                self.resource_states[resource_id]["owner"] = new_owner

    def _check_state_constraint(
        self, rule: InvariantRule, event: Event, all_events: List[Event]
    ) -> Optional[Dict]:
        resource_id = event.resource_id
        self._update_resource_state(resource_id, event, all_events)

        if resource_id not in self.resource_states:
            return None

        state = self.resource_states[resource_id]

        if rule.condition == "balance >= 0":
            if "balance" not in state:
                state["balance"] = 0.0

            amount_str = event.details.get("amount", "0")
            try:
                amount = float(amount_str)
            except (ValueError, TypeError):
                return None

            new_balance = state["balance"] - amount

            if new_balance < 0:
                return {
                    "type": "invariant_violation",
                    "invariant": rule.name,
                    "invariant_description": rule.description,
                    "resource_id": resource_id,
                    "event": event.to_dict(),
                    "rule_type": rule.rule_type,
                    "condition": rule.condition,
                    "current_balance": state["balance"],
                    "attempted_amount": amount,
                    "violation_time": event.timestamp.isoformat(),
                    "description": (
                        f"Нарушение инварианта {rule.name}: {rule.description}. "
                        f"Текущий баланс: {state['balance']}, "
                        f"попытка снятия: {amount}"
                    )
                }

            state["balance"] = new_balance

        elif "status" in rule.condition:
            if "status" not in state:
                return None

            status = state["status"]
            if "in ['active', 'enabled']" in rule.condition:
                if status not in ["active", "enabled"]:
                    return {
                        "type": "invariant_violation",
                        "invariant": rule.name,
                        "invariant_description": rule.description,
                        "resource_id": resource_id,
                        "event": event.to_dict(),
                        "rule_type": rule.rule_type,
                        "condition": rule.condition,
                        "current_status": status,
                        "violation_time": event.timestamp.isoformat(),
                        "description": (
                            f"Нарушение инварианта {rule.name}: {rule.description}. "
                            f"Текущий статус: {status}"
                        )
                    }

        return None

    def _check_uniqueness(
        self, rule: InvariantRule, event: Event
    ) -> Optional[Dict]:
        event_key = (
            event.timestamp.isoformat(),
            event.resource_id,
            event.operation,
            event.user_id
        )

        if event_key in self.operation_history:
            return {
                "type": "invariant_violation",
                "invariant": rule.name,
                "invariant_description": rule.description,
                "resource_id": event.resource_id,
                "event": event.to_dict(),
                "rule_type": rule.rule_type,
                "condition": rule.condition,
                "violation_time": event.timestamp.isoformat(),
                "description": (
                    f"Нарушение инварианта {rule.name}: {rule.description}. "
                    f"Операция {event.operation} уже выполнялась для "
                    f"ресурса {event.resource_id}"
                )
            }

        self.operation_history.add(event_key)
        return None

    def _check_authorization(
        self, rule: InvariantRule, event: Event, all_events: List[Event]
    ) -> Optional[Dict]:
        resource_id = event.resource_id
        self._update_resource_state(resource_id, event, all_events)

        if resource_id not in self.resource_states:
            return None

        state = self.resource_states[resource_id]

        if "owner" in rule.condition.lower():
            if "owner" not in state:
                return None

            owner = state["owner"]
            if event.user_id != owner:
                return {
                    "type": "invariant_violation",
                    "invariant": rule.name,
                    "invariant_description": rule.description,
                    "resource_id": resource_id,
                    "event": event.to_dict(),
                    "rule_type": rule.rule_type,
                    "condition": rule.condition,
                    "expected_owner": owner,
                    "actual_user": event.user_id,
                    "violation_time": event.timestamp.isoformat(),
                    "description": (
                        f"Нарушение инварианта {rule.name}: {rule.description}. "
                        f"Операция {event.operation} может выполняться только "
                        f"владельцем {owner}, но выполнена пользователем {event.user_id}"
                    )
                }

            if event.operation == "change_owner":
                new_owner = event.details.get("new_owner", event.user_id)
                state["owner"] = new_owner

        return None

    def check_all(
        self, event: Event, all_events: List[Event]
    ) -> List[Dict]:
        violations = []

        for rule in self.rules:
            if not rule.should_check(event.operation):
                continue

            violation = None

            if rule.rule_type == "state_constraint":
                violation = self._check_state_constraint(rule, event, all_events)
            elif rule.rule_type == "uniqueness":
                violation = self._check_uniqueness(rule, event)
            elif rule.rule_type == "authorization":
                violation = self._check_authorization(rule, event, all_events)

            if violation:
                violation["severity"] = rule.severity
                violations.append(violation)

        return violations
