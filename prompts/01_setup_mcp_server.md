# MCP 서버 기본 구조 구현

## 목표
Python MCP SDK를 사용하여 기본 MCP 서버 구조를 `src/server.py`에 구현하세요.

## 요구사항

### MCP 서버 설정
- MCP Python SDK의 공식 문서를 참고하여 서버 초기화
- 서버 이름: "security-scanner-mcp"
- 서버 버전: "0.1.0"

### Tool 정의
`scan_security` 도구를 정의하세요:
- **입력 파라미터:**
  - `code` (string, required): 분석할 Python 소스 코드
  - `severity_threshold` (string, optional): 최소 심각도 수준 (CRITICAL/HIGH/MEDIUM/LOW, 기본값: MEDIUM)

- **설명:** "Python 코드의 보안 취약점을 스캔하고 초보자도 이해할 수 있는 설명을 제공합니다"

### 핸들러 구현
- `scan_security` 도구가 호출되면:
  1. 입력된 코드를 임시 파일로 저장
  2. scanner 모듈들을 순차적으로 호출 (pattern_detector, bandit_wrapper, semgrep_wrapper, sql_injection)
  3. 모든 결과를 수집하여 집계
  4. formatter를 통해 사용자 친화적인 형식으로 변환
  5. JSON 형식으로 결과 반환

### 에러 처리
- 입력 검증 (빈 코드, 잘못된 severity_threshold 등)
- 스캐너 실행 중 에러 처리
- 명확한 에러 메시지 반환

### 로깅
- 디버그 모드 지원 (--debug 플래그)
- 주요 작업 단계별 로그 출력

## 참고사항
- CLAUDE.md의 "MCP Tool 스키마" 섹션 참조
- 실제 스캐닝 로직은 별도 모듈에서 구현되므로, 여기서는 오케스트레이션만 담당
