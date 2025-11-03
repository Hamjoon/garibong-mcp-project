"""
Unit tests for scanner modules.

Tests pattern_detector, bandit_wrapper, sql_injection, and semgrep_wrapper.
"""

import pytest
import sys
import tempfile
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from scanner.pattern_detector import scan_patterns, is_false_positive
from scanner.sql_injection import scan_sql_injection
from scanner.bandit_wrapper import scan_with_bandit, is_bandit_available
from scanner.semgrep_wrapper import scan_with_semgrep, check_semgrep_installed


# Fixtures
@pytest.fixture
def fixtures_dir():
    """Return path to fixtures directory."""
    return Path(__file__).parent / "fixtures"


@pytest.fixture
def aws_key_code(fixtures_dir):
    """Load AWS key sample code."""
    return (fixtures_dir / "aws_key_sample.py").read_text()


@pytest.fixture
def sql_injection_code(fixtures_dir):
    """Load SQL injection sample code."""
    return (fixtures_dir / "sql_injection_sample.py").read_text()


@pytest.fixture
def safe_code(fixtures_dir):
    """Load safe code sample."""
    return (fixtures_dir / "safe_code_sample.py").read_text()


@pytest.fixture
def pickle_code(fixtures_dir):
    """Load pickle sample code."""
    return (fixtures_dir / "pickle_sample.py").read_text()


# PatternDetector Tests
class TestPatternDetector:
    """Tests for pattern_detector module."""

    def test_detect_aws_access_key(self, aws_key_code):
        """Test detection of AWS access key."""
        results = scan_patterns("test.py", aws_key_code)

        # Should detect AWS access key
        aws_findings = [v for v in results if "aws" in v.get("id", "").lower()]
        assert len(aws_findings) >= 1, "Should detect AWS access key"

        # Check severity
        assert any(v.get("severity") == "CRITICAL" for v in aws_findings)

    def test_detect_api_keys(self):
        """Test detection of API keys."""
        code = '''
api_key = "sk-1234567890abcdefghijklmnop"
github_token = "ghp_abcdefghijklmnopqrstuvwxyz123456"
'''
        results = scan_patterns("test.py", code)
        assert len(results) >= 2, "Should detect API keys"

    def test_detect_korean_ssn(self):
        """Test detection of Korean SSN (주민등록번호)."""
        code = '''
ssn = "900101-1234567"
'''
        results = scan_patterns("test.py", code)
        ssn_findings = [v for v in results if "ssn" in v.get("id", "").lower()]
        assert len(ssn_findings) >= 1, "Should detect Korean SSN"

    def test_false_positive_comments(self, safe_code):
        """Test that comments with examples don't trigger false positives."""
        results = scan_patterns("test.py", safe_code)

        # Comments should be filtered out by false positive detection
        aws_findings = [v for v in results if "aws" in v.get("id", "").lower()]
        assert len(aws_findings) == 0, "Should not detect keys in comments"

    def test_is_false_positive_function(self):
        """Test the is_false_positive helper function."""
        # Comments should be false positive
        assert is_false_positive("# AWS_ACCESS_KEY = 'AKIA...'", "aws_access_key")

        # Example code should be false positive
        assert is_false_positive('Example: api_key = "sk-..."', "api_key")

        # Real code should not be false positive
        assert not is_false_positive('api_key = "sk-1234567890"', "api_key")

    def test_empty_code(self):
        """Test handling of empty code."""
        results = scan_patterns("test.py", "")
        assert results == [], "Empty code should return empty results"

    @pytest.mark.parametrize("pattern_type,code_snippet", [
        ("jwt", 'token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.test"'),
        ("db_url", 'db = "postgresql://user:pass@localhost/db"'),
        ("private_key", 'key = "-----BEGIN PRIVATE KEY-----\\nMIIE..."'),
    ])
    def test_various_patterns(self, pattern_type, code_snippet):
        """Test detection of various security patterns."""
        results = scan_patterns("test.py", code_snippet)
        assert len(results) >= 1, f"Should detect {pattern_type}"


# SqlInjectionDetector Tests
class TestSqlInjectionDetector:
    """Tests for sql_injection module."""

    def test_detect_fstring_injection(self, sql_injection_code):
        """Test detection of f-string SQL injection."""
        results = scan_sql_injection("test.py", sql_injection_code)

        fstring_findings = [v for v in results if "fstring" in v.get("id", "")]
        assert len(fstring_findings) >= 1, "Should detect f-string SQL injection"

    def test_detect_string_concatenation(self, sql_injection_code):
        """Test detection of string concatenation SQL injection."""
        results = scan_sql_injection("test.py", sql_injection_code)

        concat_findings = [v for v in results if "concat" in v.get("id", "")]
        assert len(concat_findings) >= 1, "Should detect concatenation SQL injection"

    def test_safe_parameterized_query(self, safe_code):
        """Test that parameterized queries are not flagged."""
        results = scan_sql_injection("test.py", safe_code)

        # Parameterized queries with %s should be safe
        assert len(results) == 0, "Parameterized queries should be safe"

    def test_format_method_injection(self):
        """Test detection of .format() SQL injection."""
        code = '''
def get_user(username):
    query = "SELECT * FROM users WHERE name='{}'".format(username)
    return query
'''
        results = scan_sql_injection("test.py", code)
        assert len(results) >= 1, "Should detect .format() SQL injection"

    def test_percent_formatting_injection(self):
        """Test detection of % formatting SQL injection."""
        code = '''
query = "SELECT * FROM users WHERE id='%s'" % user_id
'''
        results = scan_sql_injection("test.py", code)
        percent_findings = [v for v in results if "percent" in v.get("id", "")]
        assert len(percent_findings) >= 1, "Should detect % formatting SQL injection"

    def test_syntax_error_handling(self):
        """Test handling of code with syntax errors."""
        code = "def broken function( syntax error"
        results = scan_sql_injection("test.py", code)
        # Should return empty list, not crash
        assert isinstance(results, list)


# BanditWrapper Tests
class TestBanditWrapper:
    """Tests for bandit_wrapper module."""

    def test_bandit_installed(self):
        """Test that bandit is installed."""
        assert is_bandit_available(), "Bandit should be installed"

    def test_detect_pickle(self, pickle_code, fixtures_dir):
        """Test detection of pickle usage."""
        # Use the actual pickle sample file
        pickle_file = fixtures_dir / "pickle_sample.py"
        results = scan_with_bandit(str(pickle_file))

        pickle_findings = [v for v in results if "pickle" in v.get("id", "").lower() or "B301" in v.get("id", "")]
        assert len(pickle_findings) >= 1, "Should detect pickle usage"

    def test_detect_exec(self):
        """Test detection of exec() usage."""
        code = '''
def run_code(user_input):
    exec(user_input)
'''
        # Write to temp file
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write(code)
            temp_path = f.name

        try:
            results = scan_with_bandit(temp_path)
            exec_findings = [v for v in results if "exec" in v.get("id", "").lower() or "B102" in v.get("id", "")]
            assert len(exec_findings) >= 1, "Should detect exec() usage"
        finally:
            Path(temp_path).unlink(missing_ok=True)

    def test_detect_eval(self):
        """Test detection of eval() usage."""
        code = '''
result = eval(user_input)
'''
        # Write to temp file
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write(code)
            temp_path = f.name

        try:
            results = scan_with_bandit(temp_path)
            eval_findings = [v for v in results if "eval" in v.get("id", "").lower() or "B307" in v.get("id", "")]
            assert len(eval_findings) >= 1, "Should detect eval() usage"
        finally:
            Path(temp_path).unlink(missing_ok=True)

    def test_severity_mapping(self, fixtures_dir):
        """Test that bandit severities are mapped correctly."""
        pickle_file = fixtures_dir / "pickle_sample.py"
        results = scan_with_bandit(str(pickle_file))

        if results:
            # Check that severity is one of our standard values
            severities = {v.get("severity") for v in results}
            valid_severities = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
            assert severities.issubset(valid_severities), "Severities should be mapped to standard values"

    def test_empty_code(self):
        """Test handling of empty code."""
        # Write empty temp file
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write("")
            temp_path = f.name

        try:
            results = scan_with_bandit(temp_path)
            assert isinstance(results, list), "Should return list for empty code"
        finally:
            Path(temp_path).unlink(missing_ok=True)


# SemgrepWrapper Tests
class TestSemgrepWrapper:
    """Tests for semgrep_wrapper module."""

    def test_semgrep_installed(self):
        """Test that semgrep is installed."""
        assert check_semgrep_installed(), "Semgrep should be installed"

    def test_basic_scan(self, pickle_code):
        """Test basic semgrep scan."""
        results = scan_with_semgrep("test.py", pickle_code)

        # Should be able to scan (may or may not find issues depending on rules)
        assert isinstance(results, list), "Should return list of results"

    def test_sql_injection_detection(self, sql_injection_code):
        """Test semgrep SQL injection detection."""
        results = scan_with_semgrep("test.py", sql_injection_code)

        # Semgrep might detect SQL issues
        assert isinstance(results, list), "Should return list of results"

    def test_result_format(self, pickle_code):
        """Test that semgrep results have correct format."""
        results = scan_with_semgrep("test.py", pickle_code)

        for vuln in results:
            # Check required fields
            assert "id" in vuln, "Result should have id"
            assert "severity" in vuln, "Result should have severity"
            assert "line_number" in vuln, "Result should have line_number"
            assert "scanner" in vuln, "Result should have scanner"
            assert vuln["scanner"] == "semgrep", "Scanner should be 'semgrep'"

    def test_empty_code(self):
        """Test handling of empty code."""
        results = scan_with_semgrep("test.py", "")
        assert isinstance(results, list), "Should return list for empty code"


# Integration Tests
class TestScannerIntegration:
    """Integration tests across multiple scanners."""

    def test_multiple_scanners_on_same_code(self, aws_key_code, fixtures_dir):
        """Test that multiple scanners can analyze the same code."""
        pattern_results = scan_patterns("test.py", aws_key_code)

        # Use actual file for bandit
        aws_file = fixtures_dir / "aws_key_sample.py"
        bandit_results = scan_with_bandit(str(aws_file))

        # Both should successfully scan
        assert isinstance(pattern_results, list)
        assert isinstance(bandit_results, list)

        # Pattern detector should find AWS keys
        assert len(pattern_results) > 0, "Pattern detector should find issues"

    def test_all_scanners_return_standard_format(self, pickle_code, fixtures_dir):
        """Test that all scanners return standardized format."""
        all_results = []
        all_results.extend(scan_patterns("test.py", pickle_code))
        all_results.extend(scan_sql_injection("test.py", pickle_code))

        # Use actual file for bandit
        pickle_file = fixtures_dir / "pickle_sample.py"
        all_results.extend(scan_with_bandit(str(pickle_file)))
        all_results.extend(scan_with_semgrep(str(pickle_file), pickle_code))

        # Check each result has required fields
        required_fields = {"id", "severity", "line_number", "scanner"}
        for result in all_results:
            assert required_fields.issubset(result.keys()), f"Result missing required fields: {result}"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
