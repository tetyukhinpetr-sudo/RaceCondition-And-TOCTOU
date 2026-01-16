from datetime import datetime
from typing import List, Optional
from event import Event


class LogParser:
    @staticmethod
    def parse_line(line: str) -> Optional[Event]:
        line = line.strip()
        if not line or line.startswith("#"):
            return None

        parts = line.split(" | ")
        if len(parts) < 4:
            return None

        try:
            timestamp_str = parts[0].strip()
            resource_id = parts[1].strip()
            operation = parts[2].strip()
            user_id = parts[3].strip()

            timestamp = datetime.fromisoformat(timestamp_str)

            details = {}
            if len(parts) > 4:
                details_str = parts[4].strip()
                for pair in details_str.split(", "):
                    if "=" in pair:
                        key, value = pair.split("=", 1)
                        details[key.strip()] = value.strip()

            return Event(timestamp, resource_id, operation, user_id, details)
        except (ValueError, IndexError) as e:
            return None

    @staticmethod
    def parse_file(filepath: str) -> List[Event]:
        events = []
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                for line_num, line in enumerate(f, 1):
                    event = LogParser.parse_line(line)
                    if event:
                        events.append(event)
        except FileNotFoundError:
            pass
        except Exception as e:
            pass
        return events

    @staticmethod
    def parse_lines(lines: List[str]) -> List[Event]:
        events = []
        for line in lines:
            event = LogParser.parse_line(line)
            if event:
                events.append(event)
        return events
