"""
Unit tests for formatter module.

Tests result formatting, deduplication, sorting, and explanation generation.
"""

import pytest
import json
import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from formatter import (
    format_results,
    remove_duplicates,
    sort_vulnerabilities,
    calculate_summary,
    get_explanation,
    format_for_display
)


# Fixtures
@pytest.fixture
def sample_vulnerabilities():
    """Sample vulnerability data for testing."""
    return [
        {
            "id": "sql-injection-fstring",
            "severity": "CRITICAL",
            "title": "SQL Injection via f-string",
            "line_number": 10,
            "code_snippet": 'query = f"SELECT * FROM users WHERE id={user_id}"',
            "file_path": "test.py",
            "scanner": "sql_injection"
        },
        {
            "id": "hardcoded-api-key",
            "severity": "HIGH",
            "title": "Hardcoded API Key",
            "line_number": 5,
            "code_snippet": 'api_key = "sk-1234567890"',
            "file_path": "test.py",
            "scanner": "pattern_detector"
        },
        {
            "id": "bandit-B301",
            "severity": "MEDIUM",
            "title": "Pickle usage detected",
            "line_number": 15,
            "code_snippet": "pickle.loads(data)",
            "file_path": "test.py",
            "scanner": "bandit"
        }
    ]


@pytest.fixture
def duplicate_vulnerabilities():
    """Sample vulnerabilities with duplicates."""
    return [
        {
            "id": "sql-injection-fstring",
            "severity": "CRITICAL",
            "line_number": 10,
            "file_path": "test.py"
        },
        {
            "id": "sql-injection-fstring-2",  # Different suffix
            "severity": "CRITICAL",
            "line_number": 10,  # Same line
            "file_path": "test.py"  # Same file
        },
        {
            "id": "sql-injection-concat",
            "severity": "CRITICAL",
            "line_number": 20,  # Different line
            "file_path": "test.py"
        }
    ]


# Test remove_duplicates
class TestRemoveDuplicates:
    """Tests for duplicate removal."""

    def test_remove_exact_duplicates(self, duplicate_vulnerabilities):
        """Test removal of exact duplicates."""
        unique = remove_duplicates(duplicate_vulnerabilities)

        # Should remove one duplicate (same line, same base ID)
        assert len(unique) == 2, "Should remove duplicates on same line"

    def test_preserve_different_lines(self):
        """Test that issues on different lines are preserved."""
        vulns = [
            {"id": "test-1", "line_number": 10, "file_path": "test.py"},
            {"id": "test-1", "line_number": 20, "file_path": "test.py"}
        ]
        unique = remove_duplicates(vulns)
        assert len(unique) == 2, "Different lines should not be deduplicated"

    def test_preserve_different_files(self):
        """Test that issues in different files are preserved."""
        vulns = [
            {"id": "test-1", "line_number": 10, "file_path": "test1.py"},
            {"id": "test-1", "line_number": 10, "file_path": "test2.py"}
        ]
        unique = remove_duplicates(vulns)
        assert len(unique) == 2, "Different files should not be deduplicated"

    def test_empty_list(self):
        """Test handling of empty list."""
        unique = remove_duplicates([])
        assert unique == [], "Empty list should return empty list"


# Test sort_vulnerabilities
class TestSortVulnerabilities:
    """Tests for vulnerability sorting."""

    def test_sort_by_severity(self, sample_vulnerabilities):
        """Test sorting by severity."""
        sorted_vulns = sort_vulnerabilities(sample_vulnerabilities)

        # Should be sorted: CRITICAL -> HIGH -> MEDIUM
        severities = [v["severity"] for v in sorted_vulns]
        assert severities == ["CRITICAL", "HIGH", "MEDIUM"], "Should sort by severity"

    def test_sort_by_line_within_severity(self):
        """Test sorting by line number within same severity."""
        vulns = [
            {"severity": "HIGH", "line_number": 20, "id": "test-2"},
            {"severity": "HIGH", "line_number": 10, "id": "test-1"},
            {"severity": "HIGH", "line_number": 15, "id": "test-3"}
        ]
        sorted_vulns = sort_vulnerabilities(vulns)

        line_numbers = [v["line_number"] for v in sorted_vulns]
        assert line_numbers == [10, 15, 20], "Should sort by line number within severity"

    def test_handle_missing_line_number(self):
        """Test handling of missing line numbers."""
        vulns = [
            {"severity": "HIGH", "line_number": 10},
            {"severity": "HIGH"},  # Missing line_number
        ]
        sorted_vulns = sort_vulnerabilities(vulns)
        assert len(sorted_vulns) == 2, "Should handle missing line numbers"

    def test_empty_list(self):
        """Test sorting empty list."""
        sorted_vulns = sort_vulnerabilities([])
        assert sorted_vulns == [], "Empty list should return empty list"


# Test calculate_summary
class TestCalculateSummary:
    """Tests for summary calculation."""

    def test_count_total_issues(self, sample_vulnerabilities):
        """Test counting total issues."""
        summary = calculate_summary(sample_vulnerabilities)
        assert summary["total_issues"] == 3, "Should count all vulnerabilities"

    def test_count_by_severity(self, sample_vulnerabilities):
        """Test counting by severity."""
        summary = calculate_summary(sample_vulnerabilities)

        assert summary["critical"] == 1, "Should count CRITICAL"
        assert summary["high"] == 1, "Should count HIGH"
        assert summary["medium"] == 1, "Should count MEDIUM"
        assert summary["low"] == 0, "Should have 0 LOW"

    def test_include_timestamp(self, sample_vulnerabilities):
        """Test that timestamp is included."""
        summary = calculate_summary(sample_vulnerabilities)
        assert "scan_timestamp" in summary, "Should include timestamp"
        assert "Z" in summary["scan_timestamp"], "Timestamp should be UTC"

    def test_empty_vulnerabilities(self):
        """Test summary with no vulnerabilities."""
        summary = calculate_summary([])
        assert summary["total_issues"] == 0
        assert summary["critical"] == 0
        assert summary["high"] == 0


# Test get_explanation
class TestGetExplanation:
    """Tests for explanation generation."""

    def test_sql_injection_explanation(self):
        """Test SQL injection explanation."""
        vuln = {"id": "sql-injection-fstring", "pattern_type": "sql_injection"}
        explanation = get_explanation(vuln)

        assert "what" in explanation
        assert "why" in explanation
        assert "how_to_fix" in explanation
        assert "example" in explanation
        assert "references" in explanation

    def test_hardcoded_api_key_explanation(self):
        """Test API key explanation."""
        vuln = {"id": "hardcoded-api-key", "pattern_type": "hardcoded_api_key"}
        explanation = get_explanation(vuln)

        assert "API" in explanation["what"] or "api" in explanation["what"].lower()
        assert len(explanation["references"]) > 0

    def test_pickle_explanation(self):
        """Test pickle explanation."""
        vuln = {"id": "B301", "pattern_type": "pickle_usage"}
        explanation = get_explanation(vuln)

        assert "pickle" in explanation["what"].lower()
        assert "how_to_fix" in explanation

    def test_generic_explanation(self):
        """Test generic explanation for unknown types."""
        vuln = {"id": "unknown-type", "pattern_type": "unknown"}
        explanation = get_explanation(vuln)

        # Should still have all required fields
        assert "what" in explanation
        assert "why" in explanation
        assert "how_to_fix" in explanation

    def test_explanation_by_id_matching(self):
        """Test explanation matching by ID pattern."""
        # Should match "password" in ID
        vuln = {"id": "hardcoded-password-123", "pattern_type": ""}
        explanation = get_explanation(vuln)
        assert "password" in explanation["what"].lower()

        # Should match "exec" in ID
        vuln = {"id": "dangerous-exec-call", "pattern_type": ""}
        explanation = get_explanation(vuln)
        assert "exec" in explanation["what"].lower()


# Test format_results
class TestFormatResults:
    """Tests for complete result formatting."""

    def test_format_complete_results(self, sample_vulnerabilities):
        """Test formatting complete results."""
        results = format_results(sample_vulnerabilities, "MEDIUM")

        assert "summary" in results
        assert "vulnerabilities" in results

    def test_add_explanations(self, sample_vulnerabilities):
        """Test that explanations are added to vulnerabilities."""
        results = format_results(sample_vulnerabilities, "MEDIUM")

        for vuln in results["vulnerabilities"]:
            assert "explanation" in vuln, "Each vulnerability should have explanation"
            assert "what" in vuln["explanation"]
            assert "why" in vuln["explanation"]
            assert "how_to_fix" in vuln["explanation"]

    def test_results_are_sorted(self, sample_vulnerabilities):
        """Test that results are sorted by severity."""
        results = format_results(sample_vulnerabilities, "MEDIUM")

        severities = [v["severity"] for v in results["vulnerabilities"]]
        # First should be CRITICAL
        assert severities[0] == "CRITICAL"

    def test_duplicates_removed(self, duplicate_vulnerabilities):
        """Test that duplicates are removed."""
        results = format_results(duplicate_vulnerabilities, "MEDIUM")

        # Should have 2 unique vulnerabilities (duplicates removed)
        assert results["summary"]["total_issues"] == 2

    def test_summary_accuracy(self, sample_vulnerabilities):
        """Test that summary matches actual vulnerabilities."""
        results = format_results(sample_vulnerabilities, "MEDIUM")

        summary = results["summary"]
        vulnerabilities = results["vulnerabilities"]

        # Total should match
        assert summary["total_issues"] == len(vulnerabilities)

        # Severity counts should match
        critical_count = len([v for v in vulnerabilities if v["severity"] == "CRITICAL"])
        assert summary["critical"] == critical_count

    def test_severity_threshold_in_summary(self, sample_vulnerabilities):
        """Test that severity threshold is included in summary."""
        results = format_results(sample_vulnerabilities, "HIGH")
        assert results["summary"]["severity_threshold"] == "HIGH"

    def test_empty_vulnerabilities(self):
        """Test formatting with no vulnerabilities."""
        results = format_results([], "MEDIUM")

        assert results["summary"]["total_issues"] == 0
        assert len(results["vulnerabilities"]) == 0


# Test format_for_display
class TestFormatForDisplay:
    """Tests for console display formatting."""

    def test_display_format_includes_summary(self, sample_vulnerabilities):
        """Test that display format includes summary."""
        results = format_results(sample_vulnerabilities, "MEDIUM")
        display = format_for_display(results)

        assert "보안 스캔 결과" in display
        assert "총 발견된 이슈" in display
        assert "CRITICAL" in display

    def test_display_format_includes_vulnerabilities(self, sample_vulnerabilities):
        """Test that display format includes vulnerability details."""
        results = format_results(sample_vulnerabilities, "MEDIUM")
        display = format_for_display(results)

        # Should include vulnerability titles
        assert "SQL Injection" in display or "API Key" in display

    def test_display_format_includes_explanations(self, sample_vulnerabilities):
        """Test that display format includes explanations."""
        results = format_results(sample_vulnerabilities, "MEDIUM")
        display = format_for_display(results)

        assert "문제:" in display or "위험성:" in display or "해결방법:" in display

    def test_display_format_valid_string(self, sample_vulnerabilities):
        """Test that display format returns valid string."""
        results = format_results(sample_vulnerabilities, "MEDIUM")
        display = format_for_display(results)

        assert isinstance(display, str)
        assert len(display) > 0

    def test_empty_results_display(self):
        """Test display format with empty results."""
        results = format_results([], "MEDIUM")
        display = format_for_display(results)

        assert isinstance(display, str)
        assert "총 발견된 이슈: 0" in display


# Test JSON serialization
class TestJSONSerialization:
    """Tests for JSON serialization of results."""

    def test_results_are_json_serializable(self, sample_vulnerabilities):
        """Test that formatted results can be serialized to JSON."""
        results = format_results(sample_vulnerabilities, "MEDIUM")

        # Should not raise an exception
        json_str = json.dumps(results, ensure_ascii=False)
        assert isinstance(json_str, str)

    def test_json_round_trip(self, sample_vulnerabilities):
        """Test JSON serialization and deserialization."""
        results = format_results(sample_vulnerabilities, "MEDIUM")

        # Serialize and deserialize
        json_str = json.dumps(results, ensure_ascii=False)
        restored = json.loads(json_str)

        # Should have same structure
        assert "summary" in restored
        assert "vulnerabilities" in restored
        assert restored["summary"]["total_issues"] == results["summary"]["total_issues"]


# Integration tests
class TestFormatterIntegration:
    """Integration tests for formatter."""

    def test_full_pipeline(self, sample_vulnerabilities):
        """Test complete formatting pipeline."""
        # Format results
        results = format_results(sample_vulnerabilities, "MEDIUM")

        # Should have all components
        assert "summary" in results
        assert "vulnerabilities" in results

        # Each vulnerability should be complete
        for vuln in results["vulnerabilities"]:
            assert "id" in vuln
            assert "severity" in vuln
            assert "title" in vuln
            assert "line_number" in vuln
            assert "explanation" in vuln

        # Summary should be accurate
        summary = results["summary"]
        assert summary["total_issues"] == len(results["vulnerabilities"])

        # Should be JSON serializable
        json.dumps(results, ensure_ascii=False)

        # Should be displayable
        display = format_for_display(results)
        assert len(display) > 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
