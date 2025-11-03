#!/usr/bin/env python3
"""
Demo script for Simple Security Scanner MCP.

Demonstrates the security scanning capabilities by analyzing intentionally
vulnerable code samples.
"""

import argparse
import json
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, Any

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

# Import scanner modules
from scanner.pattern_detector import scan_patterns
from scanner.sql_injection import scan_sql_injection
from scanner.bandit_wrapper import scan_with_bandit
from scanner.semgrep_wrapper import scan_with_semgrep
from formatter import format_results

# Try to import colorama for colored output
try:
    from colorama import init, Fore, Style
    init(autoreset=True)
    COLORS_AVAILABLE = True
except ImportError:
    # Fallback if colorama not installed
    COLORS_AVAILABLE = False

    class Fore:
        RED = ""
        YELLOW = ""
        GREEN = ""
        CYAN = ""
        MAGENTA = ""
        RESET = ""

    class Style:
        BRIGHT = ""
        RESET_ALL = ""


def print_colored(text: str, color: str = "", bright: bool = False):
    """Print colored text if colorama is available."""
    if COLORS_AVAILABLE:
        prefix = Style.BRIGHT if bright else ""
        print(f"{prefix}{color}{text}{Style.RESET_ALL}")
    else:
        print(text)


def get_severity_color(severity: str) -> str:
    """Get color for severity level."""
    severity_colors = {
        "CRITICAL": Fore.RED,
        "HIGH": Fore.YELLOW,
        "MEDIUM": Fore.CYAN,
        "LOW": Fore.GREEN
    }
    return severity_colors.get(severity.upper(), "")


def get_severity_emoji(severity: str) -> str:
    """Get emoji for severity level."""
    severity_emojis = {
        "CRITICAL": "🔴",
        "HIGH": "🟠",
        "MEDIUM": "🟡",
        "LOW": "🟢"
    }
    return severity_emojis.get(severity.upper(), "⚪")


def scan_file(file_path: Path, verbose: bool = False) -> Dict[str, Any]:
    """
    Scan a single file with all scanners.

    Args:
        file_path: Path to file to scan
        verbose: Show detailed progress

    Returns:
        Scan results dictionary
    """
    if verbose:
        print_colored(f"\n📄 Scanning: {file_path.name}", Fore.CYAN, bright=True)

    # Read file content
    try:
        code = file_path.read_text()
    except Exception as e:
        print_colored(f"❌ Error reading file: {e}", Fore.RED)
        return {"error": str(e), "vulnerabilities": []}

    all_vulnerabilities = []
    scanner_times = {}

    # 1. Pattern Detector
    if verbose:
        print("  Running Pattern Detector...", end="", flush=True)
    start_time = time.time()
    try:
        pattern_vulns = scan_patterns(str(file_path), code)
        all_vulnerabilities.extend(pattern_vulns)
        elapsed = time.time() - start_time
        scanner_times["pattern_detector"] = elapsed
        if verbose:
            print(f" ✓ ({elapsed:.2f}s, {len(pattern_vulns)} issues)")
    except Exception as e:
        if verbose:
            print(f" ✗ Error: {e}")
        scanner_times["pattern_detector"] = -1

    # 2. SQL Injection Detector
    if verbose:
        print("  Running SQL Injection Detector...", end="", flush=True)
    start_time = time.time()
    try:
        sql_vulns = scan_sql_injection(str(file_path), code)
        all_vulnerabilities.extend(sql_vulns)
        elapsed = time.time() - start_time
        scanner_times["sql_injection"] = elapsed
        if verbose:
            print(f" ✓ ({elapsed:.2f}s, {len(sql_vulns)} issues)")
    except Exception as e:
        if verbose:
            print(f" ✗ Error: {e}")
        scanner_times["sql_injection"] = -1

    # 3. Bandit
    if verbose:
        print("  Running Bandit...", end="", flush=True)
    start_time = time.time()
    try:
        bandit_vulns = scan_with_bandit(str(file_path), code)
        all_vulnerabilities.extend(bandit_vulns)
        elapsed = time.time() - start_time
        scanner_times["bandit"] = elapsed
        if verbose:
            print(f" ✓ ({elapsed:.2f}s, {len(bandit_vulns)} issues)")
    except Exception as e:
        if verbose:
            print(f" ✗ Error: {e}")
        scanner_times["bandit"] = -1

    # 4. Semgrep
    if verbose:
        print("  Running Semgrep...", end="", flush=True)
    start_time = time.time()
    try:
        semgrep_vulns = scan_with_semgrep(str(file_path), code)
        all_vulnerabilities.extend(semgrep_vulns)
        elapsed = time.time() - start_time
        scanner_times["semgrep"] = elapsed
        if verbose:
            print(f" ✓ ({elapsed:.2f}s, {len(semgrep_vulns)} issues)")
    except Exception as e:
        if verbose:
            print(f" ✗ Error: {e}")
        scanner_times["semgrep"] = -1

    # Format results
    formatted_results = format_results(all_vulnerabilities, "MEDIUM")
    formatted_results["scanner_times"] = scanner_times
    formatted_results["file_path"] = str(file_path)

    return formatted_results


def print_summary(results: Dict[str, Any], verbose: bool = False):
    """Print summary of scan results."""
    summary = results.get("summary", {})
    vulnerabilities = results.get("vulnerabilities", [])

    print_colored(f"\n📊 발견된 이슈: {summary.get('total_issues', 0)}개",
                  Fore.CYAN, bright=True)

    # Print severity breakdown
    for severity in ["critical", "high", "medium", "low"]:
        count = summary.get(severity, 0)
        if count > 0:
            emoji = get_severity_emoji(severity)
            color = get_severity_color(severity)
            print_colored(f"  {emoji} {severity.upper()}: {count}", color)

    # Print top findings
    if vulnerabilities and verbose:
        print_colored("\n🔍 주요 발견사항:", Fore.MAGENTA, bright=True)
        for i, vuln in enumerate(vulnerabilities[:5], 1):
            severity = vuln.get("severity", "UNKNOWN")
            title = vuln.get("title", "Unknown issue")
            line = vuln.get("line_number", "?")
            color = get_severity_color(severity)
            print_colored(f"  [{severity}] {title} (line {line})", color)

    # Print scanner times if available
    if verbose and "scanner_times" in results:
        print_colored("\n⏱️  Scanner Performance:", Fore.CYAN)
        for scanner, elapsed in results["scanner_times"].items():
            if elapsed >= 0:
                print(f"  {scanner}: {elapsed:.2f}s")


def save_results(results: Dict[str, Any], output_path: Path):
    """Save results to JSON file."""
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
        print_colored(f"\n💾 결과 저장: {output_path}", Fore.GREEN)
    except Exception as e:
        print_colored(f"❌ Error saving results: {e}", Fore.RED)


def main():
    """Main demo script."""
    parser = argparse.ArgumentParser(
        description="Demo script for Simple Security Scanner MCP"
    )
    parser.add_argument(
        "--sample",
        type=str,
        help="Specific sample to scan (e.g., hardcoded_secrets, sql_injection)"
    )
    parser.add_argument(
        "--output",
        type=str,
        help="Output file path (default: demo/results/scan_results_TIMESTAMP.json)"
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Verbose output with detailed progress"
    )

    args = parser.parse_args()

    # Print header
    print_colored("\n🔍 Simple Security Scanner - Demo", Fore.MAGENTA, bright=True)
    print_colored("=" * 50, Fore.MAGENTA)

    # Determine samples directory
    samples_dir = Path(__file__).parent / "vulnerable_samples"

    if not samples_dir.exists():
        print_colored(f"❌ Samples directory not found: {samples_dir}", Fore.RED)
        return 1

    # Get files to scan
    if args.sample:
        # Scan specific sample
        sample_file = samples_dir / f"{args.sample}.py"
        if not sample_file.exists():
            print_colored(f"❌ Sample not found: {args.sample}.py", Fore.RED)
            print_colored("\nAvailable samples:", Fore.YELLOW)
            for f in sorted(samples_dir.glob("*.py")):
                print(f"  - {f.stem}")
            return 1
        files_to_scan = [sample_file]
    else:
        # Scan all samples
        files_to_scan = sorted(samples_dir.glob("*.py"))
        if not files_to_scan:
            print_colored(f"❌ No Python files found in {samples_dir}", Fore.RED)
            return 1

    # Scan files
    all_results = {}
    total_issues = 0

    for file_path in files_to_scan:
        results = scan_file(file_path, args.verbose)
        all_results[file_path.stem] = results
        total_issues += results.get("summary", {}).get("total_issues", 0)

        if not args.verbose:
            # Show brief progress
            issues = results.get("summary", {}).get("total_issues", 0)
            print(f"✓ {file_path.name}: {issues} issues found")

    # Print overall summary
    if len(files_to_scan) > 1:
        print_colored(f"\n{'=' * 50}", Fore.MAGENTA)
        print_colored("📈 전체 요약", Fore.MAGENTA, bright=True)
        print_colored(f"{'=' * 50}", Fore.MAGENTA)
        print(f"스캔된 파일: {len(files_to_scan)}개")
        print(f"발견된 이슈: {total_issues}개")

        # Aggregate severity counts
        severity_totals = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for result in all_results.values():
            summary = result.get("summary", {})
            for severity in severity_totals:
                severity_totals[severity] += summary.get(severity, 0)

        print_colored("\n심각도별 분류:", Fore.CYAN)
        for severity, count in severity_totals.items():
            if count > 0:
                emoji = get_severity_emoji(severity)
                color = get_severity_color(severity)
                print_colored(f"  {emoji} {severity.upper()}: {count}", color)
    else:
        # Single file - show detailed summary
        if files_to_scan:
            print_summary(all_results[files_to_scan[0].stem], args.verbose)

    # Save results
    if args.output:
        output_path = Path(args.output)
    else:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = Path(__file__).parent / "results" / f"scan_results_{timestamp}.json"

    save_results(all_results, output_path)

    return 0


if __name__ == "__main__":
    sys.exit(main())
