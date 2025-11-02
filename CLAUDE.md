# CLAUDE.md

이 파일은 Claude Code (claude.ai/code)가 이 저장소에서 작업할 때 참고할 가이드를 제공합니다.

---

## 프로젝트 개요

**Simple Security Scanner MCP** - 코드 파일의 보안 분석을 수행하고 초보자도 이해하기 쉬운 보안 취약점 설명을 제공하는 Model Context Protocol 서버입니다.

이 프로젝트는 2025 SKT Claude Code Hackathon을 위해 개발되었습니다.

### 핵심 컨셉
"개발자의 보안 멘토" - 전문가 중심의 보안 도구와 달리, 이 MCP 서버는 모든 수준의 개발자가 이해할 수 있는 자연어 설명을 제공하여 보안 스캐닝을 학습 기회로 전환합니다.

### 주요 기능
- 보안 패턴 자동 탐지 (하드코딩된 비밀정보, SQL 인젝션 위험 등)
- 기존 보안 도구 통합 (Python용 bandit, 다중 언어 지원 semgrep)
- 심각도 수준 및 수정 방법을 포함한 자연어 설명
- 조직별 코딩 가이드라인 통합 가능한 확장성

---

## 개발 명령어

### 초기 설정
```bash
# 가상환경 생성
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate

# 의존성 설치
pip install -r requirements.txt

# 개발 의존성 설치
pip install -r requirements-dev.txt
```

### MCP 서버 실행
```bash
# MCP 서버 실행
python src/server.py

# 디버그 로깅과 함께 실행
python src/server.py --debug
```

### 테스트
```bash
# 모든 테스트 실행
pytest

# 커버리지와 함께 실행
pytest --cov=src --cov-report=html

# 특정 테스트 파일 실행
pytest tests/test_scanner.py

# 특정 테스트 함수 실행
pytest tests/test_scanner.py::test_detect_hardcoded_secrets

# 상세 출력과 함께 테스트 실행
pytest -v
```

### 코드 품질 (Code Quality)
```bash
# 코드 포매팅
black src/ tests/

# 코드 린팅
ruff check src/ tests/

# 타입 체킹
mypy src/

# 모든 품질 검사 실행
black src/ tests/ && ruff check src/ tests/ && mypy src/
```

### 보안 스캔 (자체 도구 사용)
```bash
# bandit으로 코드베이스 스캔
bandit -r src/

# semgrep으로 스캔
semgrep --config=auto src/
```

---

## 프로젝트 아키텍처

### 디렉토리 구조

```
garibong-mcp-project/
├── src/
│   ├── server.py              # MCP 서버 진입점
│   ├── scanner/               # 보안 스캐너 모듈
│   │   ├── __init__.py
│   │   ├── pattern_detector.py    # 정규표현식 기반 패턴 탐지
│   │   ├── sql_injection.py       # SQL 인젝션 탐지기
│   │   ├── bandit_wrapper.py      # Bandit 통합
│   │   └── semgrep_wrapper.py     # Semgrep 통합
│   ├── formatter.py           # 결과 포매팅 및 설명 생성
│   └── utils.py               # 공통 유틸리티
├── demo/
│   ├── vulnerable_samples/    # 의도적으로 취약한 코드 샘플
│   └── demo_script.py         # 데모 실행 스크립트
├── tests/
│   ├── test_scanner.py
│   ├── test_formatter.py
│   └── fixtures/              # 테스트 데이터
├── rules/                     # 커스텀 보안 규칙
│   └── skt_guidelines.yaml    # SKT 특화 코딩 표준 (해당되는 경우)
├── requirements.txt           # 프로덕션 의존성
├── requirements-dev.txt       # 개발 의존성
├── mcp_config.json           # MCP 서버 설정
├── README.md                 # 프로젝트 제안서
└── CLAUDE.md                 # 이 파일
```

### 핵심 컴포넌트

#### 1. MCP 서버 (`src/server.py`)
- 공식 Python SDK를 사용한 MCP 프로토콜 구현
- Claude Code에 보안 스캐닝 도구 노출
- 메인 도구: `scan_security` - 코드, 언어, 심각도 임계값 수신
- 파일 입력 처리 및 스캐닝 파이프라인 오케스트레이션

#### 2. 보안 스캐너 모듈 (`src/scanner/`)

**pattern_detector.py**
- 일반적인 보안 이슈에 대한 정규표현식 기반 탐지
- 포함 패턴:
  - 하드코딩된 비밀번호, API 키, 토큰 (AWS, GitHub, JWT 등)
  - 한국 개인정보 (주민등록번호, 신용카드 번호, 전화번호)
  - 자격증명이 포함된 데이터베이스 연결 문자열
  - 개인 키 및 인증서

**sql_injection.py**
- SQL 인젝션 취약점 탐지
- SQL 쿼리 내 문자열 연결 분석
- 데이터베이스 작업에서 사용자 입력의 안전하지 않은 사용 식별

**bandit_wrapper.py**
- Python 특화 보안 분석을 위한 bandit 통합
- bandit JSON 출력을 파싱하여 표준 형식으로 변환
- 심각도 임계값에 따른 결과 필터링

**semgrep_wrapper.py**
- 다중 언어 지원을 위한 semgrep 통합
- 커스텀 규칙 파일 지원
- 조직별 보안 정책 활성화

#### 3. 결과 포매터 (`src/formatter.py`)
- 원시 보안 발견사항을 구조화된 데이터로 변환
- 심각도 레벨 할당: CRITICAL, HIGH, MEDIUM, LOW
- 초보자 친화적 설명 생성 포함:
  - 무엇이 문제인지
  - 왜 위험한지 (실제 공격 시나리오)
  - 어떻게 수정하는지 (코드 예제 포함)
  - 추가 학습을 위한 참고 링크

### 데이터 플로우

```
Claude Code
    ↓
MCP Tool Call (scan_security)
    ↓
src/server.py (오케스트레이터)
    ↓
┌─────────────────┬──────────────────┬──────────────────┐
│ pattern_detector│ bandit_wrapper   │ semgrep_wrapper  │
└─────────────────┴──────────────────┴──────────────────┘
    ↓
결과 집계 (Aggregate results)
    ↓
src/formatter.py (설명 생성)
    ↓
Claude Code로 JSON 반환
    ↓
Claude가 사용자에게 자연어 설명 제시
```

---

## 구현 가이드라인

### 새로운 보안 패턴 추가하기

1. **정규표현식 기반 패턴의 경우**: `src/scanner/pattern_detector.py`에 추가
   ```python
   PATTERNS = {
       'pattern_name': {
           'regex': r'your_regex_here',
           'severity': 'HIGH',
           'description': '이 패턴이 탐지하는 것에 대한 설명'
       }
   }
   ```

2. **커스텀 semgrep 규칙의 경우**: `rules/` 디렉토리에 YAML 파일 추가
   ```yaml
   rules:
     - id: custom-rule-id
       pattern: |
         your pattern here
       message: 이슈에 대한 설명
       severity: WARNING
   ```

3. **항상 해당 테스트를 추가**: `tests/test_scanner.py`에 작성

### MCP Tool 스키마

Claude Code에 노출되는 메인 도구:

```json
{
  "name": "scan_security",
  "description": "코드의 보안 취약점을 스캔하고 초보자 친화적인 설명 제공",
  "inputSchema": {
    "type": "object",
    "properties": {
      "code": {
        "type": "string",
        "description": "분석할 소스 코드"
      },
      "language": {
        "type": "string",
        "description": "프로그래밍 언어 (python, javascript, java 등)",
        "default": "auto"
      },
      "severity_threshold": {
        "type": "string",
        "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        "description": "보고할 최소 심각도 수준",
        "default": "MEDIUM"
      }
    },
    "required": ["code"]
  }
}
```

### 출력 형식

표준화된 취약점 보고서:

```json
{
  "summary": {
    "total_issues": 5,
    "critical": 1,
    "high": 2,
    "medium": 2,
    "low": 0
  },
  "vulnerabilities": [
    {
      "id": "hardcoded-api-key",
      "severity": "CRITICAL",
      "title": "하드코딩된 API 키 탐지됨",
      "line_number": 42,
      "code_snippet": "api_key = 'sk-1234567890abcdef'",
      "explanation": {
        "what": "API 키가 소스 코드에 직접 하드코딩되어 있습니다",
        "why": "코드에 접근할 수 있는 누구나 이 자격증명을 훔쳐서 악용할 수 있습니다...",
        "how_to_fix": "환경 변수를 사용하세요: api_key = os.getenv('API_KEY')",
        "example": "# 좋은 방법\nimport os\napi_key = os.getenv('API_KEY')",
        "references": ["https://owasp.org/..."]
      }
    }
  ]
}
```

---

## 확장 포인트

### 조직별 보안 규칙

SKT 또는 다른 조직 가이드라인을 추가하려면:

1. `rules/` 디렉토리에 규칙 파일 생성 (예: `skt_guidelines.yaml`)
2. `mcp_config.json`을 업데이트하여 규칙 파일 포함:
   ```json
   {
     "custom_rules": [
       "rules/skt_guidelines.yaml"
     ]
   }
   ```
3. 규칙이 semgrep wrapper에 의해 자동으로 로드됨

### 언어 지원

**현재 Python만 지원**
- bandit을 통한 Python 특화 보안 분석
- semgrep을 통한 추가 패턴 탐지
- 정규표현식 기반 커스텀 패턴 (API 키, 비밀번호, 한국 개인정보 등)

**향후 확장 가능성:**
다중 언어 지원을 위한 구조는 설계되어 있으나, 해커톤에서는 Python에 집중하여 완성도를 높입니다.

---

## 데모

### 데모 실행

```bash
# 모든 취약한 샘플로 데모 실행
python demo/demo_script.py

# 특정 샘플 테스트
python demo/demo_script.py --sample sql_injection
```

### 취약한 샘플

`demo/vulnerable_samples/`에 위치 (모두 Python):
- `hardcoded_secrets.py` - 다양한 유형의 하드코딩된 자격증명
- `sql_injection.py` - SQL 인젝션 취약점
- `path_traversal.py` - 경로 탐색 취약점
- `insecure_deserialization.py` - 안전하지 않은 역직렬화

이 샘플들은 데모 목적으로 의도적으로 안전하지 않게 작성되었습니다.

---

## 테스트 전략

### 테스트 커버리지 목표
- 각 스캐너 모듈의 단위 테스트: >90%
- MCP 서버 통합 테스트: >80%
- 샘플 코드 사용 종단간 테스트: 취약점 유형의 100%

### 테스트 데이터
- 일관된 테스트 데이터를 위해 `tests/fixtures/` 사용
- 각 취약점 유형마다 최소 3개의 테스트 케이스 (긍정/부정)

---

## 의존성

### 핵심 의존성
- `mcp` - Model Context Protocol SDK
- `bandit` - Python 보안 스캐너
- `semgrep` - 다중 언어 정적 분석
- `pyyaml` - 설정을 위한 YAML 파싱

### 개발 의존성
- `pytest` - 테스팅 프레임워크
- `pytest-cov` - 커버리지 리포팅
- `black` - 코드 포매팅
- `ruff` - 린팅
- `mypy` - 타입 체킹

---

## 문제 해결

### 일반적인 문제

**MCP 서버가 응답하지 않음**
- 서버 실행 여부 확인: `ps aux | grep server.py`
- Claude Code 설정에서 MCP 구성 확인
- 로그 확인: `tail -f logs/mcp_server.log`

**Bandit/Semgrep을 찾을 수 없음**
- 가상환경이 활성화되어 있는지 확인
- 의존성 재설치: `pip install -r requirements.txt`

**스캔에서 거짓 양성(False positive)**
- 심각도 임계값 조정
- 규칙 설정에 예외 추가
- `pattern_detector.py`의 정규표현식 패턴 미세 조정

---

## 성능 고려사항

- 대용량 파일 스캔 (>1000줄): 페이지네이션 구현 고려
- Semgrep은 첫 실행 시 느릴 수 있음: 결과가 캐시됨
- 프로덕션 사용: 속도 제한 및 타임아웃 처리 추가

---

## 보안 참고사항

이 도구는 보안 이슈를 분석하지만 코드를 실행하지 않습니다. 모든 분석은 정적입니다. 취약한 데모 샘플은 절대 프로덕션에 배포해서는 안 됩니다.

---

## 기여(Contribution)

- **Team**: Garibong
- **Developer**: Donggi Hahm

---

## 라이선스

MIT License - 자세한 내용은 LICENSE 파일 참조
