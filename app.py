import sys
import argparse
from pathlib import Path
from parser import LogParser
from correlator import EventCorrelator
from race_detector import RaceConditionDetector
from toctou_detector import TOCTOUDetector
from invariants import InvariantChecker
from risk_assessor import RiskAssessor
from formatter import ReportFormatter
from evidence import EvidenceBuilder
from guard import GuardMode


def analyze_log_file(
    logfile: str,
    correlation_profile: str = "balanced"
):
    parser = LogParser()
    correlator = EventCorrelator(profile_name=correlation_profile)
    race_detector = RaceConditionDetector()
    toctou_detector = TOCTOUDetector()
    invariant_checker = InvariantChecker()
    risk_assessor = RiskAssessor()
    formatter = ReportFormatter()
    evidence_builder = EvidenceBuilder()

    print(f"Анализ файла: {logfile}")
    print("=" * 80)
    print(f"Профиль корреляции: {correlation_profile}")
    print("=" * 80)

    events = parser.parse_file(logfile)
    if not events:
        print("События не найдены в логе.")
        return

    print(f"Загружено событий: {len(events)}")

    correlated = correlator.correlate(events)
    correlation_meta = correlator.get_correlation_metadata()
    print(f"Метаданные корреляции: {correlation_meta}")

    race_findings = race_detector.analyze(correlated)
    toctou_findings = toctou_detector.analyze(correlated)

    all_events = sorted(events)
    invariant_violations = []
    for event in all_events:
        violations = invariant_checker.check_all(event, all_events)
        invariant_violations.extend(violations)

    all_findings = race_findings + toctou_findings + invariant_violations
    assessed_findings = risk_assessor.assess_all(all_findings)

    enhanced_findings = []
    for finding in assessed_findings:
        enhanced = evidence_builder.enhance_finding_with_evidence(
            finding, all_events
        )
        enhanced_findings.append(enhanced)

    console_output = formatter.format_console(enhanced_findings)
    print(console_output)

    reports_dir = Path("reports")
    reports_dir.mkdir(exist_ok=True)

    from datetime import datetime
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_name = f"report_{timestamp}"

    json_path = reports_dir / f"{report_name}.json"
    html_path = reports_dir / f"{report_name}.html"

    with open(json_path, "w", encoding="utf-8") as f:
        f.write(formatter.format_json(enhanced_findings))

    with open(html_path, "w", encoding="utf-8") as f:
        f.write(formatter.format_html(enhanced_findings))

    print(f"\nОтчёты сохранены:")
    print(f"  - {json_path}")
    print(f"  - {html_path}")


def main():
    parser = argparse.ArgumentParser(
        description="Обнаружение уязвимостей Race Condition и TOCTOU в логах"
    )
    parser.add_argument(
        "logfile",
        nargs="?",
        help="Путь к файлу лога для анализа"
    )
    parser.add_argument(
        "--guard",
        metavar="DIRECTORY",
        help="Запустить фоновый режим мониторинга указанного каталога"
    )
    parser.add_argument(
        "--mode",
        choices=["monitor", "detect", "enforce"],
        default="detect",
        help="Режим работы Guard Mode (monitor/detect/enforce)"
    )
    parser.add_argument(
        "--profile",
        choices=["strict", "balanced", "wide"],
        default="balanced",
        help="Профиль корреляции (strict/balanced/wide)"
    )

    args = parser.parse_args()

    if args.guard:
        guard = GuardMode(
            log_directory=args.guard,
            mode=args.mode,
            correlation_profile=args.profile
        )
        guard.start()
    elif args.logfile:
        analyze_log_file(args.logfile, correlation_profile=args.profile)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
