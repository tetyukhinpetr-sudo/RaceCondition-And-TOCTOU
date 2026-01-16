import json
import statistics
from typing import List, Dict, Set, Tuple, Optional
from datetime import timedelta
from pathlib import Path
from event import Event


class CorrelationProfile:
    def __init__(
        self,
        name: str,
        base_window_ms: int,
        adaptive_factor: float,
        min_window_ms: int,
        max_window_ms: int
    ):
        self.name = name
        self.base_window_ms = base_window_ms
        self.adaptive_factor = adaptive_factor
        self.min_window_ms = min_window_ms
        self.max_window_ms = max_window_ms

    def calculate_adaptive_window(
        self, event_delays: List[float]
    ) -> timedelta:
        if not event_delays:
            return timedelta(milliseconds=self.base_window_ms)

        median_delay = statistics.median(event_delays)
        adaptive_window = median_delay * self.adaptive_factor

        adaptive_window = max(self.min_window_ms, adaptive_window)
        adaptive_window = min(self.max_window_ms, adaptive_window)

        return timedelta(milliseconds=adaptive_window)


class EventCorrelator:
    def __init__(
        self,
        profile_name: str = "balanced",
        config_path: Optional[str] = None
    ):
        if config_path is None:
            config_path = "config/correlation_profiles.json"

        self.profile = self._load_profile(profile_name, config_path)
        self.correlation_dimensions = ["resource_id", "operation", "user_id"]

    def _load_profile(
        self, profile_name: str, config_path: str
    ) -> CorrelationProfile:
        try:
            config_file = Path(config_path)
            if not config_file.exists():
                return CorrelationProfile(
                    "balanced", 50, 1.0, 10, 200
                )

            with open(config_file, "r", encoding="utf-8") as f:
                config = json.load(f)

            profiles = config.get("profiles", {})
            if profile_name not in profiles:
                profile_name = config.get("default_profile", "balanced")

            profile_config = profiles[profile_name]
            return CorrelationProfile(
                name=profile_name,
                base_window_ms=profile_config["base_window_ms"],
                adaptive_factor=profile_config["adaptive_factor"],
                min_window_ms=profile_config["min_window_ms"],
                max_window_ms=profile_config["max_window_ms"]
            )
        except Exception:
            return CorrelationProfile("balanced", 50, 1.0, 10, 200)

    def _calculate_event_delays(self, events: List[Event]) -> List[float]:
        if len(events) < 2:
            return []

        sorted_events = sorted(events)
        delays = []

        for i in range(1, len(sorted_events)):
            time_diff = (
                sorted_events[i].timestamp - sorted_events[i - 1].timestamp
            )
            delays.append(time_diff.total_seconds() * 1000)

        return delays

    def correlate_by_dimensions(
        self, events: List[Event], dimensions: List[str]
    ) -> Dict[Tuple, List[Event]]:
        correlated = {}

        for event in events:
            key_parts = []
            for dim in dimensions:
                if dim == "resource_id":
                    key_parts.append(event.resource_id)
                elif dim == "operation":
                    key_parts.append(event.operation)
                elif dim == "user_id":
                    key_parts.append(event.user_id)

            key = tuple(key_parts)

            if key not in correlated:
                correlated[key] = []
            correlated[key].append(event)

        for key in correlated:
            correlated[key].sort()

        return correlated

    def correlate_by_resource(self, events: List[Event]) -> Dict[str, List[Event]]:
        correlated = {}
        for event in events:
            if event.resource_id not in correlated:
                correlated[event.resource_id] = []
            correlated[event.resource_id].append(event)

        for resource_id in correlated:
            correlated[resource_id].sort()

        return correlated

    def find_parallel_events(
        self, events: List[Event]
    ) -> List[List[Event]]:
        if len(events) < 2:
            return []

        events = sorted(events)
        delays = self._calculate_event_delays(events)
        adaptive_window = self.profile.calculate_adaptive_window(delays)

        parallel_groups = []
        current_group = [events[0]]

        for i in range(1, len(events)):
            prev_event = events[i - 1]
            curr_event = events[i]

            time_diff = curr_event.timestamp - prev_event.timestamp

            if time_diff <= adaptive_window:
                if prev_event not in current_group:
                    current_group.append(prev_event)
                current_group.append(curr_event)
            else:
                if len(current_group) > 1:
                    parallel_groups.append(current_group)
                current_group = [curr_event]

        if len(current_group) > 1:
            parallel_groups.append(current_group)

        return parallel_groups

    def correlate(
        self, events: List[Event]
    ) -> Dict[str, List[List[Event]]]:
        correlated = self.correlate_by_resource(events)
        result = {}

        for resource_id, resource_events in correlated.items():
            parallel = self.find_parallel_events(resource_events)
            if parallel:
                result[resource_id] = parallel

        return result

    def correlate_multi_dimensional(
        self, events: List[Event]
    ) -> Dict[Tuple, List[List[Event]]]:
        correlated = self.correlate_by_dimensions(
            events, self.correlation_dimensions
        )
        result = {}

        for key, key_events in correlated.items():
            parallel = self.find_parallel_events(key_events)
            if parallel:
                result[key] = parallel

        return result

    def get_correlation_metadata(self) -> Dict:
        return {
            "profile": self.profile.name,
            "base_window_ms": self.profile.base_window_ms,
            "adaptive_factor": self.profile.adaptive_factor,
            "dimensions": self.correlation_dimensions
        }
