# Bandit 통합 래퍼 구현

## 목표
`src/scanner/bandit_wrapper.py`에 bandit 보안 스캐너를 통합하는 래퍼를 구현하세요.

## 요구사항

### Bandit 실행
- 입력된 Python 코드를 임시 파일로 저장
- bandit을 subprocess로 실행하여 JSON 형식 결과 수신
- 임시 파일은 스캔 후 정리

### Bandit 옵션
- JSON 출력 형식 사용 (`-f json`)
- 모든 심각도 레벨 스캔
- 재귀 검사는 불필요 (단일 파일)

### 결과 파싱 및 변환
Bandit의 JSON 출력을 표준 형식으로 변환:
```
{
    "id": "B102",  # Bandit 테스트 ID
    "severity": "HIGH",  # Bandit의 severity를 표준 형식으로 매핑
    "title": "exec 함수 사용",
    "line_number": 42,
    "code_snippet": "exec(user_input)",
    "bandit_confidence": "HIGH",
    "bandit_test_name": "exec_used"
}
```

### 심각도 매핑
Bandit severity → 표준 severity:
- HIGH → CRITICAL
- MEDIUM → HIGH
- LOW → MEDIUM

### 필터링
- `severity_threshold` 파라미터에 따라 결과 필터링
- confidence가 너무 낮은 결과는 제외 옵션

### 에러 처리
- bandit이 설치되지 않은 경우 명확한 에러 메시지
- 실행 실패 시 적절한 예외 처리
- 타임아웃 설정 (대용량 파일 대비)

## 참고사항
- subprocess 모듈 사용
- tempfile 모듈로 안전한 임시 파일 처리
- bandit 공식 문서 참조
- CLAUDE.md의 "bandit_wrapper.py" 섹션 참조
