# 단위 테스트 작성

## 목표
`tests/` 폴더에 각 모듈에 대한 단위 테스트를 작성하세요.

## 테스트 파일 구조

### tests/test_scanner.py
모든 스캐너 모듈 테스트:

**PatternDetector 테스트:**
- 하드코딩된 AWS 키 탐지
- API 키 탐지
- 주민등록번호 탐지
- 거짓 양성 테스트 (주석 내 예제는 제외)
- 빈 코드 입력 처리

**BanditWrapper 테스트:**
- exec() 사용 탐지
- eval() 사용 탐지
- pickle 사용 탐지
- 심각도 매핑 확인
- bandit 미설치 시 에러 처리

**SqlInjectionDetector 테스트:**
- f-string SQL injection 탐지
- 문자열 연결 SQL 탐지
- 파라미터화된 쿼리는 안전으로 판단
- ORM 안전한 사용 구분

**SemgrepWrapper 테스트:**
- 기본 규칙 실행
- 커스텀 규칙 로드
- 결과 파싱
- semgrep 미설치 시 처리

### tests/test_formatter.py
포매터 테스트:

**결과 집계:**
- 여러 스캐너 결과 통합
- 중복 제거 (같은 라인, 같은 이슈)
- 심각도별 카운트 정확성

**설명 생성:**
- 각 취약점 유형별 설명 포함 확인
- what, why, how_to_fix 필드 존재
- 빈 설명 없음

**정렬:**
- 심각도 순 정렬
- 같은 심각도 내 라인 번호 순

**JSON 출력:**
- 유효한 JSON 형식
- 모든 필수 필드 포함

## 테스트 데이터 (fixtures)

`tests/fixtures/` 폴더에 테스트용 코드 샘플 저장:
- `aws_key_sample.py` - AWS 키 포함 코드
- `sql_injection_sample.py` - SQL injection 코드
- `safe_code_sample.py` - 안전한 코드 (거짓 양성 테스트)

## 요구사항

### pytest 활용
- pytest fixtures 사용
- parametrize로 여러 케이스 테스트
- 적절한 assertions

### 커버리지 목표
- 각 스캐너 모듈: >90%
- 포매터: >80%
- 전체: >85%

### 테스트 격리
- 각 테스트는 독립적으로 실행 가능
- 임시 파일 사용 후 정리
- Mock 사용 (외부 의존성 제거)

## 실행 방법
```bash
# 모든 테스트
pytest

# 특정 파일
pytest tests/test_scanner.py

# 커버리지
pytest --cov=src --cov-report=html

# 상세 출력
pytest -v
```

## 참고사항
- pytest 공식 문서
- unittest.mock 모듈 활용
- tempfile로 안전한 임시 파일 처리
