# 결과 포매터 구현

## 목표
`src/formatter.py`에 스캔 결과를 초보자 친화적인 형식으로 변환하는 포매터를 구현하세요.

## 주요 기능

### 1. 결과 집계
여러 스캐너에서 받은 결과를 통합:
- 중복 제거 (같은 라인, 같은 이슈)
- 심각도별 카운트
- 전체 요약 생성

### 2. 초보자 친화적 설명 생성
각 취약점에 대해 다음 항목 포함:

**what (무엇이 문제인지)**
- 기술적 용어 최소화
- 한 문장으로 명확하게 설명

**why (왜 위험한지)**
- 실제 공격 시나리오 예시
- 발생 가능한 피해 설명
- 2-3 문장으로 구체적으로

**how_to_fix (어떻게 수정하는지)**
- 구체적인 수정 방법
- 대안 코드 제시
- 단계별 가이드

**example (좋은 예제)**
- 안전한 코드 예제 제공
- Before/After 비교

**references (참고 자료)**
- OWASP 링크
- Python 보안 가이드
- 관련 문서

### 3. 심각도별 정렬
- CRITICAL → HIGH → MEDIUM → LOW 순서
- 같은 심각도 내에서는 라인 번호 순

### 4. 출력 형식
```
{
  "summary": {
    "total_issues": 10,
    "critical": 2,
    "high": 3,
    "medium": 4,
    "low": 1,
    "scan_timestamp": "2025-01-15T10:30:00Z"
  },
  "vulnerabilities": [
    {
      "id": "...",
      "severity": "...",
      "title": "...",
      "line_number": 42,
      "code_snippet": "...",
      "explanation": {
        "what": "...",
        "why": "...",
        "how_to_fix": "...",
        "example": "...",
        "references": [...]
      }
    }
  ]
}
```

## 설명 템플릿 예시

각 취약점 유형별로 설명 템플릿을 미리 정의:
- 하드코딩된 API 키
- SQL Injection
- 경로 탐색 (Path Traversal)
- 안전하지 않은 역직렬화
- 등등...

## 참고사항
- datetime 모듈로 타임스탬프 생성
- JSON 출력 시 indent=2로 가독성 확보
- CLAUDE.md의 "출력 형식" 및 "결과 포매터" 섹션 참조
