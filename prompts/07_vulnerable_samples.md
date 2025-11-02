# 취약한 데모 샘플 코드 작성

## 목표
`demo/vulnerable_samples/` 폴더에 의도적으로 취약한 Python 코드 샘플을 작성하세요.

## 작성할 파일

### 1. hardcoded_secrets.py
다양한 유형의 하드코딩된 비밀정보를 포함:
- AWS Access Key와 Secret Key
- GitHub Personal Access Token
- API 키 (Stripe, OpenAI 등)
- 데이터베이스 연결 문자열 (비밀번호 포함)
- JWT 토큰
- 비밀번호 하드코딩
- 개인 키 (BEGIN PRIVATE KEY)

**요구사항:**
- 각 유형을 명확히 구분
- 주석으로 어떤 취약점인지 표시
- 실제로 동작하지 않는 가짜 키 사용
- 최소 7-8가지 다른 패턴

### 2. sql_injection.py
SQL Injection 취약점 예제:
- f-string을 사용한 SQL 쿼리 생성
- 문자열 연결(+)을 사용한 쿼리
- % 포맷팅을 사용한 쿼리
- .format()을 사용한 쿼리
- ORM raw() 메서드의 안전하지 않은 사용

**요구사항:**
- 각 패턴마다 함수로 분리
- 안전한 버전을 주석으로 비교 제시
- 최소 5가지 다른 SQL injection 패턴

### 3. path_traversal.py
경로 탐색(Path Traversal) 취약점:
- 사용자 입력을 직접 파일 경로에 사용
- os.path.join()의 안전하지 않은 사용
- 상위 디렉토리 접근 (../)
- 절대 경로 우회

**요구사항:**
- 파일 읽기/쓰기 시나리오
- 각 취약점 유형 명확히 구분
- 최소 4가지 패턴

### 4. insecure_deserialization.py
안전하지 않은 역직렬화:
- pickle.loads()의 안전하지 않은 사용
- eval()을 사용한 JSON 파싱
- exec()를 통한 코드 실행
- yaml.load() (safe_load 대신)

**요구사항:**
- 각 위험한 함수 사용 예제
- 왜 위험한지 주석으로 설명
- 최소 4가지 패턴

## 공통 요구사항
- 모든 파일에 docstring으로 목적 명시
- 각 함수에 주석으로 취약점 설명
- 실제 피해를 줄 수 없는 예제 코드
- PEP 8 스타일 가이드 준수
- 각 파일 30-50줄 정도

## 주의사항
**이 샘플들은 절대 프로덕션에 사용해서는 안 됩니다!**
파일 상단에 명확한 경고 주석 추가.
