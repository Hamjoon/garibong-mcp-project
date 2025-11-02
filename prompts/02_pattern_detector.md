# 정규표현식 기반 패턴 탐지기 구현

## 목표
`src/scanner/pattern_detector.py`에 정규표현식 기반 보안 패턴 탐지기를 구현하세요.

## 탐지해야 할 패턴

### 1. 하드코딩된 비밀정보
- **AWS 키:** AWS Access Key, Secret Key 패턴
- **API 키:** 일반적인 API 키 패턴 (예: sk-, api_key=)
- **GitHub 토큰:** ghp_, gho_ 등의 패턴
- **JWT 토큰:** eyJ로 시작하는 패턴
- **비밀번호:** password=, pwd=, passwd= 등이 포함된 하드코딩

### 2. 한국 개인정보
- **주민등록번호:** 000000-0000000 패턴
- **신용카드 번호:** 0000-0000-0000-0000 패턴
- **전화번호:** 010-0000-0000, 02-000-0000 등

### 3. 데이터베이스 연결 문자열
- 사용자명과 비밀번호가 포함된 DB 연결 문자열
- 예: postgresql://user:pass@host, mysql://user:pass@host

### 4. 개인 키 및 인증서
- -----BEGIN PRIVATE KEY----- 패턴
- -----BEGIN RSA PRIVATE KEY----- 패턴

## 구현 요구사항

### 함수 인터페이스
```
def scan(code: str) -> List[Dict]:
    """
    반환 형식:
    [
        {
            "id": "hardcoded-aws-key",
            "severity": "CRITICAL",
            "title": "하드코딩된 AWS Access Key 탐지",
            "line_number": 15,
            "code_snippet": "발견된 코드 조각",
            "pattern_type": "aws_access_key"
        },
        ...
    ]
    """
```

### 심각도 할당 기준
- CRITICAL: AWS 키, 데이터베이스 비밀번호, 개인 키
- HIGH: API 키, JWT 토큰, GitHub 토큰
- MEDIUM: 일반 비밀번호, 주민등록번호, 신용카드 번호
- LOW: 전화번호

### 거짓 양성 방지
- 주석 내의 예제 코드는 낮은 우선순위로 처리
- 변수명만 있고 실제 값이 없는 경우 제외
- 명백히 테스트/예제 값인 경우 구분

## 참고사항
- Python의 `re` 모듈 사용
- 각 패턴에 대한 설명을 포함하여 나중에 formatter에서 사용
- CLAUDE.md의 "pattern_detector.py" 섹션 참조
