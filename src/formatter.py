"""
Result formatter for security scan results.

Transforms raw vulnerability data into beginner-friendly explanations.
"""

from datetime import datetime
from typing import Dict, List, Any
import sys
from pathlib import Path

# Import utilities
sys.path.insert(0, str(Path(__file__).parent))
from utils import get_severity_order

# Explanation templates for common vulnerabilities
EXPLANATION_TEMPLATES = {
    "hardcoded_api_key": {
        "what": "API 키가 소스 코드에 직접 하드코딩되어 있습니다",
        "why": "소스 코드는 버전 관리 시스템(Git)에 저장되고, 여러 개발자가 접근할 수 있습니다. "
               "코드에 접근할 수 있는 누구나 이 API 키를 복사하여 악용할 수 있으며, "
               "심지어 공개 저장소에 실수로 올릴 경우 전 세계에 노출됩니다. "
               "공격자는 이 키로 무단 API 호출을 하여 비용을 발생시키거나 데이터를 탈취할 수 있습니다.",
        "how_to_fix": "API 키는 환경 변수나 별도의 설정 파일(예: .env)에 저장하고, "
                      "이 파일은 .gitignore에 추가하여 버전 관리에서 제외하세요.",
        "example": "# 나쁜 예\napi_key = 'sk-1234567890abcdef'\n\n"
                   "# 좋은 예\nimport os\napi_key = os.getenv('API_KEY')\n\n"
                   "# .env 파일에\n# API_KEY=sk-1234567890abcdef",
        "references": [
            "https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password",
            "https://12factor.net/config"
        ]
    },
    "sql_injection": {
        "what": "사용자 입력을 SQL 쿼리에 직접 삽입하여 SQL 인젝션 취약점이 발생합니다",
        "why": "공격자가 악의적인 SQL 코드를 입력하면, 데이터베이스의 모든 데이터를 조회하거나 삭제할 수 있습니다. "
               "예를 들어 'admin' OR '1'='1' 같은 입력으로 인증을 우회하거나, "
               "; DROP TABLE users-- 같은 입력으로 전체 테이블을 삭제할 수 있습니다.",
        "how_to_fix": "파라미터화된 쿼리(Prepared Statement)를 사용하여 사용자 입력을 SQL 코드와 분리하세요. "
                      "ORM(SQLAlchemy, Django ORM 등)을 사용하면 자동으로 안전하게 처리됩니다.",
        "example": "# 나쁜 예\nquery = f\"SELECT * FROM users WHERE id={user_id}\"\n\n"
                   "# 좋은 예\nquery = \"SELECT * FROM users WHERE id=%s\"\ncursor.execute(query, (user_id,))\n\n"
                   "# ORM 사용\nuser = User.objects.filter(id=user_id).first()",
        "references": [
            "https://owasp.org/www-community/attacks/SQL_Injection",
            "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"
        ]
    },
    "password": {
        "what": "비밀번호가 소스 코드에 평문으로 저장되어 있습니다",
        "why": "코드에 접근할 수 있는 누구나 이 비밀번호를 볼 수 있으며, "
               "Git 히스토리에 영구히 남아 나중에 삭제해도 복구할 수 있습니다. "
               "같은 비밀번호를 다른 서비스에서도 재사용했다면 피해가 더 커질 수 있습니다.",
        "how_to_fix": "비밀번호는 환경 변수에 저장하고, 가능하면 비밀번호 관리 서비스(AWS Secrets Manager, HashiCorp Vault 등)를 사용하세요.",
        "example": "# 나쁜 예\npassword = 'MyPassword123'\n\n"
                   "# 좋은 예\nimport os\npassword = os.getenv('DB_PASSWORD')",
        "references": [
            "https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password"
        ]
    },
    "pickle_usage": {
        "what": "pickle.loads()를 사용하여 신뢰할 수 없는 데이터를 역직렬화하고 있습니다",
        "why": "pickle은 Python 객체를 복원할 때 임의의 코드를 실행할 수 있습니다. "
               "공격자가 악의적으로 조작한 pickle 데이터를 제공하면, "
               "서버에서 임의의 명령을 실행하거나 시스템을 완전히 장악할 수 있습니다.",
        "how_to_fix": "신뢰할 수 없는 데이터는 pickle 대신 JSON, YAML(safe_load), 또는 Protocol Buffers 같은 "
                      "안전한 직렬화 형식을 사용하세요.",
        "example": "# 나쁜 예\nimport pickle\ndata = pickle.loads(untrusted_input)\n\n"
                   "# 좋은 예\nimport json\ndata = json.loads(untrusted_input)",
        "references": [
            "https://docs.python.org/3/library/pickle.html#module-pickle",
            "https://owasp.org/www-community/vulnerabilities/Deserialization_of_untrusted_data"
        ]
    },
    "exec_usage": {
        "what": "exec() 또는 eval()을 사용하여 동적으로 코드를 실행하고 있습니다",
        "why": "사용자 입력이나 외부 데이터를 exec()/eval()로 실행하면, "
               "공격자가 임의의 Python 코드를 실행할 수 있습니다. "
               "이는 서버의 모든 파일에 접근하거나, 다른 시스템을 공격하거나, "
               "악성코드를 설치하는 등 치명적인 결과를 초래할 수 있습니다.",
        "how_to_fix": "exec()와 eval()은 가능한 한 사용하지 마세요. "
                      "필요하다면 ast.literal_eval()로 안전하게 평가하거나, "
                      "화이트리스트 기반의 명령어 매핑을 사용하세요.",
        "example": "# 나쁜 예\nexec(user_input)\n\n"
                   "# 좋은 예 (리터럴만)\nimport ast\nvalue = ast.literal_eval(user_input)\n\n"
                   "# 또는 화이트리스트\nallowed_commands = {'start': start_func, 'stop': stop_func}\ncommand = allowed_commands.get(user_input)",
        "references": [
            "https://docs.python.org/3/library/functions.html#eval",
            "https://nedbatchelder.com/blog/201206/eval_really_is_dangerous.html"
        ]
    },
    "shell_injection": {
        "what": "subprocess에서 shell=True를 사용하여 명령어를 실행하고 있습니다",
        "why": "shell=True는 명령어를 셸을 통해 실행하므로, 사용자 입력에 세미콜론(;)이나 파이프(|) 같은 "
               "셸 메타문자가 포함되면 추가 명령어를 실행할 수 있습니다. "
               "예를 들어 '; rm -rf /' 같은 입력으로 시스템 전체를 삭제할 수 있습니다.",
        "how_to_fix": "shell=True를 제거하고 명령어를 리스트로 전달하세요. "
                      "또는 shlex.quote()로 입력을 이스케이프하세요.",
        "example": "# 나쁜 예\nimport subprocess\nsubprocess.call(f'ls {user_dir}', shell=True)\n\n"
                   "# 좋은 예\nsubprocess.call(['ls', user_dir])\n\n"
                   "# 또는 shlex 사용\nimport shlex\nsafe_dir = shlex.quote(user_dir)\nsubprocess.call(f'ls {safe_dir}', shell=True)",
        "references": [
            "https://docs.python.org/3/library/subprocess.html#security-considerations",
            "https://owasp.org/www-community/attacks/Command_Injection"
        ]
    }
}


def get_explanation(vulnerability: Dict[str, Any]) -> Dict[str, Any]:
    """
    Generate beginner-friendly explanation for a vulnerability.

    Args:
        vulnerability: Vulnerability dictionary from scanner

    Returns:
        Explanation dictionary with what, why, how_to_fix, example, references
    """
    vuln_id = vulnerability.get("id", "")
    vuln_type = vulnerability.get("pattern_type", "")

    # Try to find a matching template
    template = None

    # Check by pattern type first
    if vuln_type in EXPLANATION_TEMPLATES:
        template = EXPLANATION_TEMPLATES[vuln_type]
    # Check by ID pattern
    elif "sql-injection" in vuln_id:
        template = EXPLANATION_TEMPLATES["sql_injection"]
    elif "api" in vuln_id.lower() or "api_key" in vuln_type:
        template = EXPLANATION_TEMPLATES["hardcoded_api_key"]
    elif "password" in vuln_id.lower() or "password" in vuln_type:
        template = EXPLANATION_TEMPLATES["password"]
    elif "pickle" in vuln_id.lower() or "B301" in vuln_id:
        template = EXPLANATION_TEMPLATES["pickle_usage"]
    elif "exec" in vuln_id.lower() or "eval" in vuln_id.lower() or "B102" in vuln_id:
        template = EXPLANATION_TEMPLATES["exec_usage"]
    elif "shell" in vuln_id.lower() or "B602" in vuln_id:
        template = EXPLANATION_TEMPLATES["shell_injection"]

    # Use template or create generic explanation
    if template:
        explanation = template.copy()
    else:
        # Generic explanation
        description = vulnerability.get("description", "보안 취약점이 발견되었습니다")
        explanation = {
            "what": description,
            "why": "이 패턴은 보안 취약점을 일으킬 수 있으며, 공격자가 악용할 경우 시스템에 피해를 줄 수 있습니다.",
            "how_to_fix": vulnerability.get("recommendation", "보안 모범 사례를 따르고, 신뢰할 수 없는 입력을 검증하세요."),
            "example": "# 안전한 코드 작성을 위해 보안 가이드를 참고하세요",
            "references": [
                "https://owasp.org/www-project-top-ten/",
                "https://cheatsheetseries.owasp.org/"
            ]
        }

    return explanation


def remove_duplicates(vulnerabilities: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Remove duplicate vulnerabilities based on line number and issue type.

    Args:
        vulnerabilities: List of vulnerability dictionaries

    Returns:
        Deduplicated list
    """
    seen = set()
    unique = []

    for vuln in vulnerabilities:
        # Create a key based on line number and vulnerability type
        key = (
            vuln.get("line_number"),
            vuln.get("id", "").split("-")[0],  # Base ID without suffix
            vuln.get("file_path", "")
        )

        if key not in seen:
            seen.add(key)
            unique.append(vuln)

    return unique


def sort_vulnerabilities(vulnerabilities: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Sort vulnerabilities by severity and line number.

    Args:
        vulnerabilities: List of vulnerability dictionaries

    Returns:
        Sorted list
    """
    severity_order = get_severity_order()

    def sort_key(vuln):
        severity = vuln.get("severity", "LOW").upper()
        severity_value = severity_order.get(severity, 99)
        line_number = vuln.get("line_number", 0)
        return (severity_value, line_number)

    return sorted(vulnerabilities, key=sort_key)


def calculate_summary(vulnerabilities: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Calculate summary statistics for vulnerabilities.

    Args:
        vulnerabilities: List of vulnerability dictionaries

    Returns:
        Summary dictionary with counts
    """
    summary = {
        "total_issues": len(vulnerabilities),
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "scan_timestamp": datetime.utcnow().isoformat() + "Z"
    }

    for vuln in vulnerabilities:
        severity = vuln.get("severity", "LOW").lower()
        if severity in summary:
            summary[severity] += 1

    return summary


def format_results(
    vulnerabilities: List[Dict[str, Any]],
    severity_threshold: str = "MEDIUM"
) -> Dict[str, Any]:
    """
    Format scan results into beginner-friendly output.

    Args:
        vulnerabilities: List of vulnerability dictionaries from scanners
        severity_threshold: Minimum severity threshold used

    Returns:
        Formatted results dictionary
    """
    # Remove duplicates
    unique_vulns = remove_duplicates(vulnerabilities)

    # Sort by severity and line number
    sorted_vulns = sort_vulnerabilities(unique_vulns)

    # Add explanations to each vulnerability
    formatted_vulns = []
    for vuln in sorted_vulns:
        formatted_vuln = vuln.copy()

        # Add explanation if not already present
        if "explanation" not in formatted_vuln:
            formatted_vuln["explanation"] = get_explanation(vuln)

        formatted_vulns.append(formatted_vuln)

    # Calculate summary
    summary = calculate_summary(formatted_vulns)
    summary["severity_threshold"] = severity_threshold

    # Create final result
    result = {
        "summary": summary,
        "vulnerabilities": formatted_vulns
    }

    return result


def format_for_display(results: Dict[str, Any]) -> str:
    """
    Format results for console display.

    Args:
        results: Formatted results dictionary

    Returns:
        Human-readable string
    """
    summary = results.get("summary", {})
    vulns = results.get("vulnerabilities", [])

    output = []
    output.append("\n" + "=" * 70)
    output.append("보안 스캔 결과")
    output.append("=" * 70)
    output.append(f"\n총 발견된 이슈: {summary.get('total_issues', 0)}")
    output.append(f"  - CRITICAL: {summary.get('critical', 0)}")
    output.append(f"  - HIGH: {summary.get('high', 0)}")
    output.append(f"  - MEDIUM: {summary.get('medium', 0)}")
    output.append(f"  - LOW: {summary.get('low', 0)}")
    output.append(f"\n스캔 시각: {summary.get('scan_timestamp', 'N/A')}")
    output.append("\n" + "-" * 70)

    for i, vuln in enumerate(vulns, 1):
        output.append(f"\n[{i}] {vuln.get('title', 'Unknown Issue')}")
        output.append(f"심각도: {vuln.get('severity', 'UNKNOWN')}")
        output.append(f"위치: 라인 {vuln.get('line_number', 'N/A')}")
        output.append(f"코드: {vuln.get('code_snippet', '')[:60]}...")

        explanation = vuln.get("explanation", {})
        if explanation:
            output.append(f"\n문제: {explanation.get('what', '')}")
            output.append(f"위험성: {explanation.get('why', '')[:100]}...")
            output.append(f"해결방법: {explanation.get('how_to_fix', '')[:100]}...")

        output.append("\n" + "-" * 70)

    return "\n".join(output)