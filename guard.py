import threading
import queue
import hashlib
from typing import List, Set, Optional
from pathlib import Path
from datetime import datetime
from parser import LogParser
from correlator import EventCorrelator
from race_detector import RaceConditionDetector
from toctou_detector import TOCTOUDetector
from invariants import InvariantChecker
from risk_assessor import RiskAssessor
from formatter import ReportFormatter
from evidence import EvidenceBuilder
from watcher import LogWatcher


class GuardMode:
    MODE_MONITOR = "monitor"
    MODE_DETECT = "detect"
    MODE_ENFORCE = "enforce"

    def __init__(
        self,
        log_directory: str,
        reports_dir: str = "reports",
        mode: str = MODE_DETECT,
        correlation_profile: str = "balanced"
    ):
        self.log_directory = Path(log_directory)
        self.reports_dir = Path(reports_dir)
        self.reports_dir.mkdir(exist_ok=True)
        self.mode = mode

        self.parser = LogParser()
        self.correlator = EventCorrelator(profile_name=correlation_profile)
        self.race_detector = RaceConditionDetector()
        self.toctou_detector = TOCTOUDetector()
        self.invariant_checker = InvariantChecker()
        self.risk_assessor = RiskAssessor()
        self.formatter = ReportFormatter()
        self.evidence_builder = EvidenceBuilder()

        self.processed_events = []
        self.processed_hashes: Set[str] = set()
        self.event_queue = queue.Queue()
        self.lock = threading.Lock()
        self.running = False

    def _hash_finding(self, finding: Dict) -> str:
        finding_str = json.dumps(finding, sort_keys=True, default=str)
        return hashlib.md5(finding_str.encode()).hexdigest()

    def _deduplicate_findings(self, findings: List[Dict]) -> List[Dict]:
        seen_hashes = set()
        unique_findings = []

        for finding in findings:
            finding_hash = self._hash_finding(finding)
            if finding_hash not in seen_hashes:
                seen_hashes.add(finding_hash)
                unique_findings.append(finding)

        return unique_findings

    def _analyze_events(self, events: List) -> List[Dict]:
        with self.lock:
            all_events = sorted(self.processed_events + events)
            self.processed_events = all_events

        correlated = self.correlator.correlate(all_events)

        race_findings = self.race_detector.analyze(correlated)
        toctou_findings = self.toctou_detector.analyze(correlated)

        invariant_violations = []
        for event in all_events:
            violations = self.invariant_checker.check_all(event, all_events)
            invariant_violations.extend(violations)

        all_findings = race_findings + toctou_findings + invariant_violations
        assessed_findings = self.risk_assessor.assess_all(all_findings)

        enhanced_findings = []
        for finding in assessed_findings:
            enhanced = self.evidence_builder.enhance_finding_with_evidence(
                finding, all_events
            )
            enhanced_findings.append(enhanced)

        return self._deduplicate_findings(enhanced_findings)

    def _should_block(self, findings: List[Dict]) -> bool:
        if self.mode != self.MODE_ENFORCE:
            return False

        for finding in findings:
            if finding.get("risk_level") == "HIGH":
                return True

        return False

    def analyze_file(self, filepath: str):
        self.event_queue.put(("file", filepath))

    def _process_file(self, filepath: str):
        print(f"\n[GUARD] Обнаружены изменения в {filepath}")
        print(f"[GUARD] Запуск анализа...")

        events = self.parser.parse_file(filepath)
        if not events:
            return

        new_events = [e for e in events if e not in self.processed_events]
        if not new_events:
            return

        findings = self._analyze_events(new_events)

        if findings:
            print(f"[GUARD] ⚠️  Обнаружено {len(findings)} уязвимостей!")

            if self._should_block(findings):
                print(f"[GUARD] 🚫 БЛОКИРОВКА: Обнаружены критические уязвимости!")
                print(f"[GUARD] Режим ENFORCE активен - операции должны быть заблокированы")

            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            report_name = f"report_{timestamp}"

            json_path = self.reports_dir / f"{report_name}.json"
            html_path = self.reports_dir / f"{report_name}.html"

            with open(json_path, "w", encoding="utf-8") as f:
                f.write(self.formatter.format_json(findings))

            with open(html_path, "w", encoding="utf-8") as f:
                f.write(self.formatter.format_html(findings))

            print(f"[GUARD] Отчёты сохранены:")
            print(f"[GUARD]   - {json_path}")
            print(f"[GUARD]   - {html_path}")

            if self.mode == self.MODE_MONITOR:
                print(f"[GUARD] Режим MONITOR: только логирование")
            elif self.mode == self.MODE_DETECT:
                console_output = self.formatter.format_console(findings)
                print(console_output)
        else:
            print(f"[GUARD] ✓ Уязвимостей не обнаружено")

    def _worker_thread(self):
        while self.running:
            try:
                item = self.event_queue.get(timeout=1)
                if item is None:
                    break

                item_type, data = item
                if item_type == "file":
                    self._process_file(data)

                self.event_queue.task_done()
            except queue.Empty:
                continue
            except Exception as e:
                print(f"[GUARD] Ошибка обработки: {e}")

    def start(self):
        print("=" * 80)
        print("GUARD MODE - Фоновый мониторинг логов")
        print("=" * 80)
        print(f"Каталог логов: {self.log_directory}")
        print(f"Каталог отчётов: {self.reports_dir}")
        print(f"Режим: {self.mode.upper()}")
        print(f"Профиль корреляции: {self.correlator.profile.name}")
        print("Нажмите Ctrl+C для остановки")
        print("=" * 80)

        initial_files = [
            str(f) for f in self.log_directory.iterdir()
            if f.is_file() and f.suffix == ".log"
        ]

        for filepath in initial_files:
            self._process_file(filepath)

        self.running = True
        worker = threading.Thread(target=self._worker_thread, daemon=True)
        worker.start()

        watcher = LogWatcher(str(self.log_directory), self.analyze_file)

        try:
            watcher.watch()
        except KeyboardInterrupt:
            print("\n[GUARD] Остановка мониторинга...")
            self.running = False
            self.event_queue.put(None)
            worker.join(timeout=5)