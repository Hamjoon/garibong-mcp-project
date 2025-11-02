# SQL Injection 탐지기 구현

## 목표
`src/scanner/sql_injection.py`에 SQL 인젝션 취약점 탐지기를 구현하세요.

## 탐지 대상 패턴

### 1. 문자열 연결로 만들어진 SQL 쿼리
- f-string으로 변수 삽입: `f"SELECT * FROM users WHERE id={user_id}"`
- % 연산자: `"SELECT * FROM users WHERE name='%s'" % username`
- + 연산자: `"SELECT * FROM " + table_name`
- .format(): `"SELECT * FROM {}".format(table)`

### 2. execute() 호출 패턴 분석
- `cursor.execute()` 또는 `connection.execute()` 호출 찾기
- 첫 번째 인자가 문자열 연결로 만들어졌는지 확인
- 파라미터화된 쿼리(안전)와 구분

### 3. ORM 우회 패턴
- `.raw()` 메서드 사용 시 문자열 연결 확인
- `.extra()` 메서드의 안전하지 않은 사용

## 안전한 패턴 (거짓 양성 제외)
- 파라미터화된 쿼리: `cursor.execute("SELECT * FROM users WHERE id=%s", (user_id,))`
- ORM 쿼리 빌더: `User.objects.filter(id=user_id)`
- 하드코딩된 문자열만 사용 (변수 삽입 없음)

## 구현 요구사항

### AST 분석 활용
- Python의 `ast` 모듈을 사용하여 코드 구조 분석
- 문자열 연결 연산 탐지
- execute() 함수 호출 위치 찾기

### 반환 형식
```
{
    "id": "sql-injection-string-concat",
    "severity": "CRITICAL",
    "title": "SQL Injection: 문자열 연결로 쿼리 생성",
    "line_number": 25,
    "code_snippet": 'cursor.execute(f"SELECT * FROM users WHERE id={uid}")',
    "vulnerable_pattern": "f-string interpolation",
    "recommendation": "파라미터화된 쿼리 사용"
}
```

### 심각도 기준
- CRITICAL: execute()에 직접 사용된 문자열 연결
- HIGH: SQL 키워드가 포함된 동적 문자열
- MEDIUM: 잠재적 위험이 있는 패턴

## 참고사항
- OWASP SQL Injection 가이드 참조
- Python AST 공식 문서 활용
- CLAUDE.md의 "sql_injection.py" 섹션 참조
