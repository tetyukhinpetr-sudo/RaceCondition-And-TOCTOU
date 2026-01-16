from datetime import datetime
from typing import Dict, Optional


class Event:
    def __init__(
        self,
        timestamp: datetime,
        resource_id: str,
        operation: str,
        user_id: str,
        details: Dict[str, str]
    ):
        self.timestamp = timestamp
        self.resource_id = resource_id
        self.operation = operation
        self.user_id = user_id
        self.details = details

    def __repr__(self):
        return (
            f"Event(timestamp={self.timestamp}, "
            f"resource_id={self.resource_id}, "
            f"operation={self.operation}, "
            f"user_id={self.user_id})"
        )

    def __eq__(self, other):
        if not isinstance(other, Event):
            return False
        return (
            self.timestamp == other.timestamp and
            self.resource_id == other.resource_id and
            self.operation == other.operation and
            self.user_id == other.user_id
        )

    def __lt__(self, other):
        return self.timestamp < other.timestamp

    def to_dict(self):
        return {
            "timestamp": self.timestamp.isoformat(),
            "resource_id": self.resource_id,
            "operation": self.operation,
            "user_id": self.user_id,
            "details": self.details
        }
