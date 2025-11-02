# MCP 서버 통합 및 디버깅

## 목표
모든 컴포넌트를 통합하고 MCP 서버가 Claude Code와 정상적으로 연동되도록 설정하세요.

## 통합 체크리스트

### 1. 모듈 간 연동 확인
- [ ] server.py에서 모든 스캐너 모듈 import 성공
- [ ] 각 스캐너가 표준 인터페이스 준수
- [ ] formatter가 모든 스캐너 출력 처리 가능
- [ ] 에러 전파 및 처리 흐름 확인

### 2. MCP 서버 테스트
- [ ] 서버 시작 및 종료 정상 동작
- [ ] scan_security 도구 등록 확인
- [ ] 간단한 코드 스캔 테스트
- [ ] 에러 케이스 처리 확인

### 3. Claude Code 연동
- [ ] mcp_config.json 설정 확인
- [ ] Claude Code 설정에 MCP 서버 추가
- [ ] Claude Code에서 도구 목록에 scan_security 표시 확인
- [ ] 실제 코드 스캔 요청 테스트

### 4. 성능 확인
- [ ] 작은 파일 (<100줄) 스캔 속도 측정
- [ ] 중간 파일 (100-500줄) 스캔 속도
- [ ] 타임아웃 설정 적절성 확인
- [ ] 메모리 사용량 모니터링

### 5. 데모 준비
- [ ] 모든 vulnerable_samples 스캔 성공
- [ ] demo_script.py 정상 실행
- [ ] 결과 출력이 읽기 쉽고 유익한지 확인
- [ ] 발표용 시나리오 준비

## 디버깅 가이드

### 일반적인 문제

**MCP 서버가 시작되지 않음:**
- Python 경로 확인
- 의존성 설치 확인
- 포트 충돌 확인

**스캐너 실행 실패:**
- bandit/semgrep 설치 확인
- 임시 파일 권한 확인
- 로그 출력 확인

**결과가 이상함:**
- 각 스캐너 단독 실행 테스트
- formatter 입력 데이터 확인
- JSON 직렬화 문제 확인

### 로깅 활용
```bash
# 디버그 모드로 실행
python src/server.py --debug

# 로그 파일 확인
tail -f logs/mcp_server.log
```

## 최종 확인 사항

### 코드 품질
```bash
# 포매팅
black src/ tests/ demo/

# 린팅
ruff check src/ tests/ demo/

# 타입 체킹
mypy src/
```

### 테스트
```bash
# 모든 테스트 통과
pytest

# 커버리지 확인
pytest --cov=src --cov-report=term
```

### 문서
- [ ] README.md 최신 상태
- [ ] CLAUDE.md 업데이트
- [ ] 주요 함수에 docstring 작성

## 발표 준비

### 시연 시나리오
1. Claude Code에서 MCP 서버 연결 확인
2. hardcoded_secrets.py 스캔
3. 발견된 취약점 설명 확인
4. 수정 방법 따라 안전한 코드로 변경
5. 재스캔하여 문제 해결 확인

### 차별화 포인트 강조
- 초보자도 이해 가능한 친절한 설명
- 실시간 개발 워크플로우 통합
- 실제 공격 시나리오 제시
- 구체적인 수정 방법과 예제

## 참고사항
- MCP 공식 문서의 디버깅 섹션
- Claude Code 통합 가이드
- 발표 시간 배분 고려 (데모 5분 이내)
