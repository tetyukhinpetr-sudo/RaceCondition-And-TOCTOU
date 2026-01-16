import random
from datetime import datetime, timedelta
from typing import List
from event import Event


class AttackSimulator:
    def __init__(self, base_time: Optional[datetime] = None):
        if base_time is None:
            base_time = datetime.now()
        self.base_time = base_time
        self.current_time = base_time

    def _advance_time(self, milliseconds: int):
        self.current_time += timedelta(milliseconds=milliseconds)

    def generate_race_condition_attack(
        self,
        resource_id: str,
        num_attacks: int = 3,
        time_window_ms: int = 50
    ) -> List[Event]:
        events = []
        start_time = self.current_time

        for i in range(num_attacks):
            user_id = f"user_{1000 + i}"
            amount = random.randint(50, 200)

            event = Event(
                timestamp=start_time + timedelta(milliseconds=i * 10),
                resource_id=resource_id,
                operation="withdraw",
                user_id=user_id,
                details={"amount": str(amount)}
            )
            events.append(event)

        self._advance_time(time_window_ms + 100)
        return events

    def generate_toctou_attack(
        self,
        resource_id: str,
        check_user: str,
        interfere_user: str,
        check_to_interfere_ms: int = 10,
        interfere_to_use_ms: int = 5
    ) -> List[Event]:
        events = []
        start_time = self.current_time

        check_event = Event(
            timestamp=start_time,
            resource_id=resource_id,
            operation="check_owner",
            user_id=check_user,
            details={}
        )
        events.append(check_event)

        self._advance_time(check_to_interfere_ms)

        interfere_event = Event(
            timestamp=self.current_time,
            resource_id=resource_id,
            operation="change_owner",
            user_id=interfere_user,
            details={"new_owner": interfere_user}
        )
        events.append(interfere_event)

        self._advance_time(interfere_to_use_ms)

        use_event = Event(
            timestamp=self.current_time,
            resource_id=resource_id,
            operation="delete",
            user_id=check_user,
            details={}
        )
        events.append(use_event)

        self._advance_time(100)
        return events

    def generate_balance_race_attack(
        self,
        resource_id: str,
        initial_balance: float = 100.0,
        num_withdrawals: int = 5
    ) -> List[Event]:
        events = []
        start_time = self.current_time

        deposit_event = Event(
            timestamp=start_time,
            resource_id=resource_id,
            operation="deposit",
            user_id="admin",
            details={"amount": str(initial_balance)}
        )
        events.append(deposit_event)

        self._advance_time(10)

        for i in range(num_withdrawals):
            user_id = f"user_{2000 + i}"
            amount = initial_balance / 2

            withdraw_event = Event(
                timestamp=start_time + timedelta(milliseconds=20 + i * 5),
                resource_id=resource_id,
                operation="withdraw",
                user_id=user_id,
                details={"amount": str(amount)}
            )
            events.append(withdraw_event)

        self._advance_time(100)
        return events

    def generate_file_access_toctou(
        self,
        file_id: str,
        owner_user: str,
        attacker_user: str
    ) -> List[Event]:
        events = []
        start_time = self.current_time

        create_event = Event(
            timestamp=start_time,
            resource_id=file_id,
            operation="create",
            user_id=owner_user,
            details={}
        )
        events.append(create_event)

        self._advance_time(50)

        check_event = Event(
            timestamp=self.current_time,
            resource_id=file_id,
            operation="check_exists",
            user_id=owner_user,
            details={}
        )
        events.append(check_event)

        self._advance_time(10)

        interfere_event = Event(
            timestamp=self.current_time,
            resource_id=file_id,
            operation="delete",
            user_id=attacker_user,
            details={}
        )
        events.append(interfere_event)

        self._advance_time(5)

        use_event = Event(
            timestamp=self.current_time,
            resource_id=file_id,
            operation="read",
            user_id=owner_user,
            details={}
        )
        events.append(use_event)

        self._advance_time(100)
        return events

    def save_events_to_log(self, events: List[Event], filepath: str):
        with open(filepath, "w", encoding="utf-8") as f:
            for event in events:
                details_str = ", ".join(
                    f"{k}={v}" for k, v in event.details.items()
                )
                f.write(
                    f"{event.timestamp.isoformat()} | "
                    f"{event.resource_id} | "
                    f"{event.operation} | "
                    f"{event.user_id} | "
                    f"{details_str}\n"
                )


if __name__ == "__main__":
    simulator = AttackSimulator()

    print("Генерация тестовых атак...")

    race_events = simulator.generate_race_condition_attack("account_race_1", 4)
    simulator.save_events_to_log(race_events, "simulated_race_attack.log")
    print(f"Создан файл: simulated_race_attack.log ({len(race_events)} событий)")

    toctou_events = simulator.generate_toctou_attack(
        "file_toctou_1", "user_owner", "user_attacker"
    )
    simulator.save_events_to_log(toctou_events, "simulated_toctou_attack.log")
    print(f"Создан файл: simulated_toctou_attack.log ({len(toctou_events)} событий)")

    balance_race = simulator.generate_balance_race_attack("account_balance_1", 100.0, 3)
    simulator.save_events_to_log(balance_race, "simulated_balance_race.log")
    print(f"Создан файл: simulated_balance_race.log ({len(balance_race)} событий)")

    file_toctou = simulator.generate_file_access_toctou(
        "file_access_1", "user_owner", "user_attacker"
    )
    simulator.save_events_to_log(file_toctou, "simulated_file_toctou.log")
    print(f"Создан файл: simulated_file_toctou.log ({len(file_toctou)} событий)")

    print("\nГенерация завершена!")
