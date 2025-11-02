# Semgrep 통합 래퍼 구현

## 목표
`src/scanner/semgrep_wrapper.py`에 semgrep을 통합하는 래퍼를 구현하세요.

## 요구사항

### Semgrep 실행
- 입력된 코드를 임시 파일로 저장
- semgrep을 subprocess로 실행하여 JSON 형식 결과 수신
- `--json` 플래그 사용
- `--config=auto` 또는 커스텀 규칙 파일 사용

### 커스텀 규칙 지원
- `rules/skt_guidelines.yaml` 파일이 있으면 자동 로드
- mcp_config.json의 custom_rules 설정 읽기
- 여러 규칙 파일 동시 적용 가능

### 결과 파싱
Semgrep JSON 출력을 표준 형식으로 변환:
```
{
    "id": "python.lang.security.audit.exec-used",
    "severity": "HIGH",
    "title": "Semgrep: exec 함수 사용 탐지",
    "line_number": 42,
    "code_snippet": "...",
    "semgrep_rule_id": "...",
    "semgrep_message": "..."
}
```

### 심각도 매핑
Semgrep severity → 표준 severity:
- ERROR → CRITICAL
- WARNING → HIGH
- INFO → MEDIUM

### Python 특화 규칙
기본적으로 다음 카테고리의 규칙 활성화:
- python.lang.security
- python.flask.security
- python.django.security
- python.requests.security

### 성능 최적화
- 타임아웃 설정 (기본 30초)
- 캐시 활용 (--enable-metrics)
- 불필요한 규칙 제외

### 에러 처리
- semgrep 미설치 시 명확한 에러 메시지
- 규칙 파일 파싱 에러 처리
- 네트워크 연결 문제 (규칙 다운로드 실패)

## 참고사항
- semgrep 공식 문서 참조
- rules/ 폴더의 YAML 규칙 파일 구조 이해
- CLAUDE.md의 "semgrep_wrapper.py" 섹션 참조
