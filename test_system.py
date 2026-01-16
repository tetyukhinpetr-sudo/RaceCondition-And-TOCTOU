#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Тестовый скрипт для проверки всех функций системы"""

import sys
from pathlib import Path

def test_imports():
    print("Тест 1: Проверка импортов...")
    try:
        from parser import LogParser
        from event import Event
        from correlator import EventCorrelator
        from race_detector import RaceConditionDetector
        from toctou_detector import TOCTOUDetector
        from invariants import InvariantChecker
        from risk_assessor import RiskAssessor
        from formatter import ReportFormatter
        from evidence import EvidenceBuilder
        from guard import GuardMode
        from attack_simulator import AttackSimulator
        print("[OK] Все импорты успешны")
        return True
    except Exception as e:
        print(f"[ERROR] Ошибка импорта: {e}")
        return False

def test_parser():
    print("\nТест 2: Парсинг логов...")
    try:
        from parser import LogParser
        parser = LogParser()
        events = parser.parse_file("normal.log")
        print(f"[OK] Парсинг успешен: {len(events)} событий")
        return True
    except Exception as e:
        print(f"[ERROR] Ошибка парсинга: {e}")
        return False

def test_correlator():
    print("\nТест 3: Корреляция событий...")
    try:
        from parser import LogParser
        from correlator import EventCorrelator
        parser = LogParser()
        events = parser.parse_file("race_attack.log")
        correlator = EventCorrelator("balanced")
        correlated = correlator.correlate(events)
        print(f"[OK] Корреляция успешна: {len(correlated)} ресурсов")
        return True
    except Exception as e:
        print(f"[ERROR] Ошибка корреляции: {e}")
        return False

def test_detectors():
    print("\nТест 4: Детекторы...")
    try:
        from parser import LogParser
        from correlator import EventCorrelator
        from race_detector import RaceConditionDetector
        from toctou_detector import TOCTOUDetector
        
        parser = LogParser()
        events = parser.parse_file("race_attack.log")
        correlator = EventCorrelator()
        correlated = correlator.correlate(events)
        
        race_detector = RaceConditionDetector()
        race_findings = race_detector.analyze(correlated)
        
        toctou_detector = TOCTOUDetector()
        toctou_findings = toctou_detector.analyze(correlated)
        
        print(f"[OK] Детекторы работают: {len(race_findings)} Race, {len(toctou_findings)} TOCTOU")
        return True
    except Exception as e:
        print(f"[ERROR] Ошибка детекторов: {e}")
        import traceback
        traceback.print_exc()
        return False

def test_invariants():
    print("\nТест 5: Проверка инвариантов...")
    try:
        from parser import LogParser
        from invariants import InvariantChecker
        
        parser = LogParser()
        events = parser.parse_file("race_attack.log")
        checker = InvariantChecker()
        
        violations = []
        for event in sorted(events):
            v = checker.check_all(event, sorted(events))
            violations.extend(v)
        
        print(f"[OK] Инварианты работают: {len(violations)} нарушений")
        return True
    except Exception as e:
        print(f"[ERROR] Ошибка инвариантов: {e}")
        import traceback
        traceback.print_exc()
        return False

def test_evidence():
    print("\nТест 6: Построение доказательств...")
    try:
        from parser import LogParser
        from correlator import EventCorrelator
        from race_detector import RaceConditionDetector
        from evidence import EvidenceBuilder
        
        parser = LogParser()
        events = parser.parse_file("race_attack.log")
        correlator = EventCorrelator()
        correlated = correlator.correlate(events)
        
        race_detector = RaceConditionDetector()
        findings = race_detector.analyze(correlated)
        
        evidence_builder = EvidenceBuilder()
        if findings:
            enhanced = evidence_builder.enhance_finding_with_evidence(findings[0], events)
            print(f"[OK] Доказательства работают: {len(enhanced.get('evidence', {}))} элементов")
        else:
            print("[OK] Доказательства работают (нет находок для теста)")
        return True
    except Exception as e:
        print(f"[ERROR] Ошибка доказательств: {e}")
        import traceback
        traceback.print_exc()
        return False

def test_formatter():
    print("\nТест 7: Форматирование отчётов...")
    try:
        from formatter import ReportFormatter
        
        formatter = ReportFormatter()
        test_findings = [{
            "type": "race_condition",
            "resource_id": "test",
            "risk_level": "HIGH",
            "description": "Test finding"
        }]
        
        console = formatter.format_console(test_findings)
        json_out = formatter.format_json(test_findings)
        html_out = formatter.format_html(test_findings)
        
        print(f"[OK] Форматирование работает: console={len(console)}, json={len(json_out)}, html={len(html_out)}")
        return True
    except Exception as e:
        print(f"[ERROR] Ошибка форматирования: {e}")
        import traceback
        traceback.print_exc()
        return False

def test_full_analysis():
    print("\nТест 8: Полный анализ...")
    try:
        from parser import LogParser
        from correlator import EventCorrelator
        from race_detector import RaceConditionDetector
        from toctou_detector import TOCTOUDetector
        from invariants import InvariantChecker
        from risk_assessor import RiskAssessor
        from formatter import ReportFormatter
        from evidence import EvidenceBuilder
        
        parser = LogParser()
        events = parser.parse_file("toctou_attack.log")
        
        correlator = EventCorrelator("balanced")
        correlated = correlator.correlate(events)
        
        race_detector = RaceConditionDetector()
        race_findings = race_detector.analyze(correlated)
        
        toctou_detector = TOCTOUDetector()
        toctou_findings = toctou_detector.analyze(correlated)
        
        checker = InvariantChecker()
        violations = []
        for event in sorted(events):
            v = checker.check_all(event, sorted(events))
            violations.extend(v)
        
        all_findings = race_findings + toctou_findings + violations
        assessor = RiskAssessor()
        assessed = assessor.assess_all(all_findings)
        
        evidence_builder = EvidenceBuilder()
        enhanced = []
        for finding in assessed:
            e = evidence_builder.enhance_finding_with_evidence(finding, events)
            enhanced.append(e)
        
        formatter = ReportFormatter()
        json_out = formatter.format_json(enhanced)
        
        print(f"[OK] Полный анализ успешен: {len(enhanced)} находок")
        return True
    except Exception as e:
        print(f"[ERROR] Ошибка полного анализа: {e}")
        import traceback
        traceback.print_exc()
        return False

def main():
    print("=" * 80)
    print("ТЕСТИРОВАНИЕ СИСТЕМЫ ОБНАРУЖЕНИЯ УЯЗВИМОСТЕЙ")
    print("=" * 80)
    
    tests = [
        test_imports,
        test_parser,
        test_correlator,
        test_detectors,
        test_invariants,
        test_evidence,
        test_formatter,
        test_full_analysis
    ]
    
    results = []
    for test in tests:
        try:
            result = test()
            results.append(result)
        except Exception as e:
            print(f"[ERROR] Критическая ошибка в тесте: {e}")
            results.append(False)
    
    print("\n" + "=" * 80)
    print("РЕЗУЛЬТАТЫ ТЕСТИРОВАНИЯ")
    print("=" * 80)
    passed = sum(results)
    total = len(results)
    print(f"Пройдено: {passed}/{total}")
    
    if passed == total:
        print("[SUCCESS] ВСЕ ТЕСТЫ ПРОЙДЕНЫ")
        return 0
    else:
        print("[FAILED] НЕКОТОРЫЕ ТЕСТЫ НЕ ПРОЙДЕНЫ")
        return 1

if __name__ == "__main__":
    sys.exit(main())
