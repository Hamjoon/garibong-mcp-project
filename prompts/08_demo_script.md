# 데모 실행 스크립트 작성

## 목표
`demo/demo_script.py`에 취약한 샘플 코드를 스캔하는 데모 스크립트를 작성하세요.

## 기능 요구사항

### 1. 전체 샘플 스캔
- `demo/vulnerable_samples/` 폴더의 모든 .py 파일 스캔
- 각 파일별로 결과 출력
- 전체 요약 통계 표시

### 2. 특정 샘플 스캔
커맨드라인 인자로 특정 샘플 지정:
```bash
python demo/demo_script.py --sample hardcoded_secrets
python demo/demo_script.py --sample sql_injection
```

### 3. 결과 출력 형식

**콘솔 출력:**
- 컬러풀한 출력 (termcolor 또는 colorama 사용)
- CRITICAL: 빨강
- HIGH: 주황
- MEDIUM: 노랑
- LOW: 초록

**파일 저장:**
- `demo/results/` 폴더에 JSON 파일로 저장
- 타임스탬프 포함된 파일명
- 예: `scan_results_20250115_103045.json`

### 4. 진행 상황 표시
- 어떤 스캐너가 실행 중인지 표시
- 진행률 표시 (tqdm 사용 권장)
- 각 스캐너의 소요 시간 측정

### 5. 에러 처리
- 파일을 찾을 수 없는 경우
- 스캔 실패 시에도 계속 진행
- 에러 로그 기록

## 사용 예시
```bash
# 모든 샘플 스캔
python demo/demo_script.py

# 특정 샘플만 스캔
python demo/demo_script.py --sample hardcoded_secrets

# 결과를 파일로 저장
python demo/demo_script.py --output results.json

# 상세 모드
python demo/demo_script.py --verbose
```

## 출력 예시
```
🔍 Simple Security Scanner - Demo
================================

스캔 중: hardcoded_secrets.py
  ✓ Pattern Detector... (0.5초)
  ✓ Bandit... (1.2초)
  ✓ Semgrep... (2.3초)
  ✓ SQL Injection... (0.3초)

발견된 이슈: 8개
  🔴 CRITICAL: 3
  🟠 HIGH: 2
  🟡 MEDIUM: 3
  🟢 LOW: 0

주요 발견사항:
  [CRITICAL] 하드코딩된 AWS Access Key (line 15)
  [CRITICAL] 데이터베이스 비밀번호 노출 (line 28)
  ...

전체 결과 저장: demo/results/scan_results_20250115_103045.json
```

## 참고사항
- argparse로 커맨드라인 인자 파싱
- pathlib로 파일 경로 처리
- MCP 서버를 직접 호출하지 않고 스캐너 모듈을 직접 사용
