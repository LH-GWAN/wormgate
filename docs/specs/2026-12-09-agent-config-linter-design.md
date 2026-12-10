# 에이전트 설정 린터 설계 (`wormgate`, 초기 가칭 `agentgate`)

작성일: 2026-12-09 · 상태: 사용자 승인 대기
근거 자료: `reports/에이전트 설정 린터 검증.md`, `reports/onopen 코드 분석.md`, Fable 설계 토론(조건부 승인, 필수 수정 3개 반영)

## 1. 목적과 이유

저장소에 커밋된 AI 에이전트·에디터 설정 파일 중 **자동으로 코드를 실행하거나 권한을 넓히는 항목**("실행 표면")을 정적으로 찾아내는 Python CLI를 만든다. PR 단계에서 **새로 생긴 실행 표면**을 막는 것이 핵심이다.

- **배경:** 2026년 Mini Shai-Hulud(4·5월)와 ChainDrop/keyv(8월) npm 웜은 같은 방식으로 퍼졌다.
  - `.claude/settings.json`에 `SessionStart` 훅(`node .vscode/setup.mjs`)을 넣었다.
  - `.vscode/tasks.json`에 `runOn: folderOpen` 작업(`node .claude/setup.mjs`)을 넣었다.
  - 이 두 파일을 최대 50개 브랜치에 커밋해, 저장소를 열기만 해도 다시 감염되게 했다.
  - 기존 패턴 스캐너인 onopen은 이 입력에서 finding 0건으로 통과시킨다(코드 추적으로 두 번 확인).
- **범위:** 예방(PR 게이트, 중심)과 대응(전 브랜치 스캔, 보조)을 함께 보여준다.

## 2. 목표 / 비목표 / 실패 조건

**목표**
- 실제 웜 패턴을 재현한 픽스처를 100% 탐지하고, 같은 입력에서 경쟁 도구와 비교한 표를 README 첫 화면에 둔다.
- 공개 저장소 코퍼스에서 측정한 오탐률을 공개한다.
- PyPI 배포(`uvx wormgate`), pre-commit 훅, GitHub Action, SARIF 출력을 갖춘다. 남이 실제로 설치해 쓸 수 있는 상태가 기준이다.
- 테스트가 갖춰진 읽기 쉬운 코드여야 한다. 면접관이 읽는 코드다.

**비목표 (MVP 이후)**
- 클라이언트 버전별 판정(예: `bypassPermissions`는 Claude Code 특정 버전 이전에만 유효). 규칙 메타데이터에 버전 필드 자리만 남긴다.
- Cursor(`.cursor/hooks.json`, `.cursor/mcp.json`), Gemini CLI, devcontainer, Windsurf/Cline/Zed 지원.
- 조직 단위 원격 스캔(GitHub API 호출), GitHub App, 유료 기능.
- 런타임 보호, 에이전트가 실행 중에 설정을 쓰는 행위 감시.

**실패 조건 (동작해도 실패로 보는 경우)**
- 스캐너가 대상 저장소의 코드나 명령을 실행한다.
- 파싱 실패, 크기 초과, 기준 브랜치 미확보 같은 상황을 조용히 통과시킨다(onopen의 허점).
- 정상 팀 설정이 있는 저장소에서 첫 실행에 경고가 쏟아져 쓸 수 없다.
- 규칙 수를 늘리는 데 시간을 쓰고 diff 모드가 미완성으로 남는다.

## 3. 제약

- Python 3.11 이상, **런타임 외부 의존성 0개**(표준 라이브러리만). TOML은 `tomllib`, JSON은 `json`, JSONC는 자체 전처리를 쓴다.
- 네트워크를 쓰지 않는다. 심링크를 따라가지 않는다(심링크 자체는 finding 후보).
- git은 외부 명령으로만 호출하고, 훅이 발동하지 않는 읽기 명령만 쓴다(`ls-tree`, `show`, `for-each-ref`, `log`). `-c core.fsmonitor=false` 같은 안전 옵션을 고정한다.
- Windows, macOS, Linux에서 동작해야 한다(사용자는 Windows를 쓴다. onopen은 Windows 미검증).
- 개발은 학기 중 한 사람이 한다.

## 4. 검토한 방식

| 방식 | 장점 | 단점 | 결정 |
|---|---|---|---|
| **A. Python으로 처음부터 구현** (실행 표면 모델 + 혼합 규칙) | diff 그래프와 교차 도구 연쇄를 자유롭게 설계, 사용자가 익숙한 언어 | 파서를 직접 써야 함 | **선택** |
| B. onopen(Node) 포크 | 파서와 규칙 34개 재사용 | 언어가 다르고, 정규식 중심 구조라 diff·연쇄를 넣으려면 코어를 다시 짜야 함, 상류 유지보수 없음 | 기각 |
| C. Semgrep 같은 기존 엔진 위에 규칙만 작성 | 빠름 | 파일 간 그래프, base 대비 diff, 억제 파일 신뢰 모델을 표현할 수 없음 | 기각 |

언어는 사용자가 Python으로 정했다. Rust/Go 단일 바이너리 안은 사용자 결정으로 제외했다.

## 5. 설계

### 5.1 처리 흐름

```
파일 소스(작업 트리 | git ref) → 발견 → 파싱 → 실행 표면 그래프 → 규칙 평가 → 억제 적용 → 출력
```

**파일 소스 추상화:** 같은 파이프라인이 세 소스에서 돈다. diff 모드, pre-commit, `--all-refs`가 이 추상화에 의존한다.
- **작업 트리:** git 저장소 안이면 `git ls-files -co --exclude-standard`로 대상을 정한다. 추적 파일과, 무시 대상이 아닌 미추적 파일만 읽는다. 그래서 gitignore된 개인용 `.claude/settings.local.json`은 읽지 않는다(커밋된 경우에만 AW011). git 저장소가 아니면 디스크의 파일을 모두 읽는다. *(구현자 검토 후 결정)*
- **git ref:** `git ls-tree -r`로 경로를 찾고 `git show <ref>:<path>`로 내용을 읽는다. 체크아웃하지 않는다.
- **인덱스(스테이징 영역):** `git ls-files -s`와 `git show :<path>`로 읽는다. pre-commit 전용이다. *(구현자 검토 후 결정)*

### 5.2 대상 파일 (MVP)

- **Claude Code:** `.claude/settings.json`, `.claude/settings.local.json`
- **MCP:** `.mcp.json`, `.vscode/mcp.json`
- **VS Code:** `.vscode/tasks.json`, `.vscode/settings.json`
- **Codex:** `.env`의 `CODEX_HOME`, `.codex/config.toml`
- **지시 파일:** 저장소 전체의 `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/*`, `.github/copilot-instructions.md`
- **설정 폴더 안의 실행 파일:** `.claude/`, `.vscode/` 안의 `*.js`, `*.mjs`, `*.cjs`, `*.sh`, `*.ps1`, `*.py`. 페이로드 탐지와 그래프의 대상 노드로 쓴다.

### 5.3 실행 표면 그래프 (핵심 데이터 모델)

**노드 종류**
- **트리거:** 누가, 언제 실행하는가. 예: Claude `SessionStart` 훅(matcher `*`), VS Code `folderOpen` 작업, MCP 서버 기동, `apiKeyHelper`.
- **명령:** 실행되는 명령 문자열을 토큰화한 결과.
- **대상 파일:** 명령이 참조하는 저장소 안 파일. 예: `node .vscode/setup.mjs`에서 `.vscode/setup.mjs`.
- **권한 설정:** `enableAllProjectMcpServers`, `permissions.allow`, `chat.tools.*autoApprove`, `env` 등.

**엣지:** 트리거 → 명령 → 대상 파일.

**노드 ID:** `(도구, 파일 경로, 정규화한 키 경로, 정규화한 명령)`의 안정적인 해시다. **내용 해시는 노드 ID에 넣지 않는다.** 대상 파일 노드는 내용 해시를 별도 속성으로 가진다. 그래서 스크립트를 고쳐도 노드 ID는 유지되고, 내용 변경은 별도 신호로 다룬다(5.5 참조). *(구현자 검토 후 결정)*

**교차 도구 연쇄:** 트리거의 도구 소유 폴더(예: Claude는 `.claude/`)와 대상 파일이 속한 다른 도구의 설정 폴더(예: `.vscode/`)가 다르면 연쇄 finding을 만든다.

### 5.4 명령

**심각도 원칙 (모든 명령 공통)** *(구현자 검토 후 결정)*
- 실행 표면이 **존재한다는 것만으로는 info(목록)다.** 정상 팀의 SessionStart 훅이나 folderOpen 작업은 목록에만 올라가고 실패시키지 않는다.
- **high는 악성을 시사하는 조건에만 준다.** 해당 조건은 교차 도구 연쇄(AW003), 인라인 실행·다운로드 후 실행(AW006), 페이로드·IOC(AW004), 숨은 유니코드(AW013), env 하이재킹(AW007), `bypassPermissions`(AW008), 자기 승인 MCP(AW005), 권한 우회 플래그(AW015)다.
- 그 밖의 권한 확대(AW009, AW012 등)는 medium이다.
- 기본 `--fail-on`은 high다.
- 그래서 공개할 **오탐률은 "정상 저장소에서 high가 나온 비율"로 정의한다.** info 목록은 오탐으로 세지 않는다.

- **`wormgate scan [PATH]`:** 작업 트리의 현재 실행 표면을 모두 보고한다. 표면 목록은 info이고, 위 원칙에 따라 등급을 매긴다.
- **`wormgate scan --all-refs`:** 모든 로컬·원격 추적 브랜치와 태그를 같은 규칙으로 검사한다. ref별 finding을 합쳐 "이 실행 표면이 어느 브랜치에 있는가"로 보여 준다.
  - 커밋 메타데이터 신호는 **info 등급 부가 정보**로만 붙인다. 위장 작성자 `claude@users.noreply.github.com`과 웜 커밋 메시지가 여기에 해당한다. 작성자 "claude"는 정상 커밋에도 흔하기 때문이다.
  - 공개 IOC 해시와 일치하는 파일도 info 등급 부가 정보로 붙인다. 별도 `sweep` 명령은 두지 않는다.
  - **억제 파일:** 기본 브랜치(원격 HEAD, `--baseline-ref`로 변경 가능)의 것 하나만 쓴다. 각 ref 안의 억제 파일은 무시한다. 감염된 브랜치가 자기 억제 파일로 스스로를 숨기지 못하게 하기 위해서다. *(구현자 검토 후 결정)*
  - **종료 코드:** `--fail-on` 이상 finding이 있는 ref가 하나라도 있으면 1이다.
- **`wormgate diff --base <ref> [--head <ref>]`:** 기준 대비 변화만 보고한다. `--head`의 기본값은 작업 트리다.
  - **비교 기준:** `--base`와 head의 merge-base다. base 브랜치가 PR 이후 바뀐 내용을 PR의 변경으로 잘못 보고하지 않기 위해서다. 억제 파일은 `--base`가 가리키는 커밋(기준 브랜치의 현재 끝)에서 읽는다. 유지관리자가 최근에 승인한 내용을 반영하기 위해서다. *(구현자 검토 후 결정)*
  - **추가된 트리거, 명령, 권한 노드:** 보고한다. 심각도는 위 원칙을 따르되 diff에서는 한 단계 올린다(info → medium, medium → high). 단, 억제 파일에 있는 노드는 제외한다.
  - **기존 트리거가 실행하는 대상 파일의 내용 해시 변경:** medium으로 보고한다. 변경된 내용이 high 규칙에 걸리면 high다. 훅은 그대로 두고 스크립트만 바꾸는 변종을 잡기 위해서다.
  - **그래프 밖의 finding:** 대상은 AW004, AW011, AW013, 중복 키 같은 것이다. 규칙 ID, 경로, 정규화한 위치로 만든 지문을 base와 비교해서 head에만 있는 것을 보고한다. `WG-PARSE`/`WG-LIMIT`는 항상 보고한다. *(구현자 검토 후 결정)*
  - **삭제된 노드:** 보고하지 않는다.
  - **기준 ref나 merge-base를 읽을 수 없을 때:** 통과시키지 않고 오류로 끝낸다(종료 코드 2). 얕은 클론이 대표적인 원인이다.
  - **정상 변경의 승인 흐름:** PR 안에서 스스로 승인하는 수단은 두지 않는다.
    - 리뷰어가 경고를 확인한 뒤, 체크가 필수가 아니면 그대로 머지한다.
    - 필수 체크로 운영하는 팀은 유지관리자가 baseline 갱신 PR을 먼저 머지한다.
    - 라벨 기반 승인은 MVP 이후로 미룬다. *(구현자 검토 후 결정)*

### 5.5 억제(baseline / 허용 목록)

- **파일:** `.wormgate/baseline.toml`. 노드 ID 해시와 승인 당시의 대상 파일 내용 해시, 사유, 승인자를 적는다. 그래프 밖 finding은 지문을 적는다. `wormgate baseline update`로 생성한다.
- **diff 모드의 신뢰 모델:**
  - 억제 파일과 도구 설정은 **기준 ref에서 읽는다.** PR이 자기 finding을 스스로 허용하지 못하게 하기 위해서다.
  - PR이 억제 파일을 바꾸면 그 변경 자체를 finding으로 보고한다.
- **scan 모드:** 작업 트리의 억제 파일을 쓴다.
- **대상 파일 내용이 바뀌었을 때:** 노드 자체의 억제는 유지한다. 대신 "억제된 표면의 대상 파일 내용이 승인 이후 바뀜" finding을 medium으로 한 건 낸다. 바뀐 내용이 high 규칙에 걸리면 high로 낸다. 스크립트를 고칠 때마다 경고가 쏟아지지 않으면서, 스크립트만 바꾸는 변종도 숨지 못한다. *(구현자 검토 후 결정)*

### 5.6 규칙

**구조(혼합)**
- 단순 규칙(키 존재, 값 비교, 패턴)은 패키지 안의 TOML 데이터로 둔다.
- 교차 도구 연쇄, 명령 토큰화와 해석, diff 비교는 Python 코드로 둔다.
- 모든 규칙은 ID, 심각도, 근거 링크(사건, CVE, 공식 문서), 영향 도구, 버전 필드(MVP에서는 비워 둠)를 가진다.

**P0 규칙 (MVP)**

| ID | 대상 | 탐지 | 근거 |
|---|---|---|---|
| AW001 | `.claude/settings*.json` hooks | 훅이 저장소 안 스크립트를 실행함(특히 `SessionStart` + matcher `*`) | Mini Shai-Hulud, ChainDrop |
| AW002 | `.vscode/tasks.json` | `runOptions.runOn: folderOpen` 작업 | 동일 |
| AW003 | 그래프 | 교차 도구 연쇄(Claude → `.vscode/`, VS Code → `.claude/` 등) | 동일 |
| AW004 | `.claude/`, `.vscode/` 안의 실행 파일 | 비정상 크기의 한 줄 JS, 알려진 페이로드 파일명, 공개 IOC 문자열 | StepSecurity, Elastic IOC |
| AW005 | `.claude/settings*.json` | `enableAllProjectMcpServers`, `enabledMcpjsonServers`, `permissions.allow`의 `mcp__*` | TrustFall (Adversa) |
| AW006 | MCP 설정 | 서버 명령이 인라인 실행(`node -e`, `python -c`, `sh -c`, `curl … \| sh`, `powershell -enc`) | CVE-2025-54135/54136, TrustFall |
| AW007 | `.claude/settings*.json` `env` | `*_BASE_URL`, 프록시 변수, `NODE_OPTIONS`, `LD_PRELOAD`, `PATH` | CVE-2026-21852 (2차 출처) |
| AW008 | `.claude/settings*.json` | `permissions.defaultMode: bypassPermissions` | CVE-2026-33068 |
| AW009 | `.claude/settings*.json` | 광범위한 `permissions.allow`(`Bash(*)`, `Bash(curl *)` 등) | Claude Code 문서 |
| AW010 | `.claude/settings*.json`, `.mcp.json` | `apiKeyHelper` 등 헬퍼, `headersHelper`의 셸·네트워크 호출 | Claude Code 문서 |
| AW011 | `.claude/` | `settings.local.json` 커밋, `.claude` 심링크 | Claude Code 문서 |
| AW012 | `.vscode/settings.json` | `chat.tools.autoApprove`, `chat.tools.global.autoApprove`, terminal/urls autoApprove | CVE-2025-53773 |
| AW013 | 지시 파일 | 제로폭·양방향 제어·Unicode Tag 문자, 파일 중간 BOM | Pillar "Rules File Backdoor" |
| AW014 | `.env`, `.codex/config.toml` | `CODEX_HOME` 리디렉션, `approval_policy = "never"`, `danger-full-access`, MCP 명령 | CVE-2025-61260 |
| AW015 | 훅, 작업, MCP 명령, `package.json` scripts | `--dangerously-skip-permissions`, `--yolo`, `--trust-all-tools` | Nx s1ngularity |
| D001 | diff | 추가된 실행 표면, 기존 트리거 대상 파일의 내용 변경, 억제 파일 변경 | 위 모든 사건 |
| G001 | `--all-refs` | 위장 작성자, 웜 커밋 메시지, IOC 해시 일치(info) | ChainDrop, Mini Shai-Hulud |

### 5.7 파싱과 fail-closed 원칙

- **JSONC:** 주석과 후행 쉼표를 제거한 뒤 `json`으로 파싱한다. 중복 키는 `object_pairs_hook`으로 감지해 경고 finding을 낸다(도구마다 어느 값을 쓸지 달라 우회에 쓰일 수 있음).
- **다음 상황은 모두 finding(`WG-PARSE`, `WG-LIMIT` 등)으로 보고하고 종료 코드에 반영한다.**
  - 파싱 실패
  - 크기 상한 초과
  - 파일 수 상한 초과
  - 인코딩 오류
- **경로 비교:** 대소문자를 무시한다(`.VSCode/Tasks.json` 우회 방지). 저장소 밖을 가리키는 경로는 무시하고, 저장소 안을 가리키는 심링크는 finding으로 보고한다.
- **VS Code 작업:** OS별 블록(`windows.command`, `osx`, `linux`)도 각각 노드로 만든다.

### 5.8 출력과 종료 코드

- **형식:** 텍스트(기본), JSON, SARIF 2.1.0(`security-severity`, `partialFingerprints`에 노드 ID 포함, 경로는 저장소 루트 기준).
- **텍스트 출력의 기본 형태:** 사람이 바로 판단할 수 있는 한 줄 요약이다. 예: "이 PR은 `.claude/settings.json`에 SessionStart 훅을 추가했고, 그 훅은 `.vscode/setup.mjs`를 실행한다." 터미널 제어 문자와 비인쇄 문자는 이스케이프해서 출력한다.
- **종료 코드:** 0 = 기준 심각도 이상 finding 없음, 1 = finding 있음, 2 = 실행 오류(기준 ref 없음, 설정 오류 등). 실패 기준 심각도는 `--fail-on`으로 조정한다.

### 5.9 배포

- **PyPI:** `uvx wormgate`, `pipx`로 실행한다. 릴리스는 Trusted Publishing으로 하고 출처 증명을 붙인다.
- **pre-commit:** `.pre-commit-hooks.yaml`을 제공한다. 기본 동작은 `HEAD`(base)와 인덱스(head)를 비교하는 `diff`다.
- **GitHub Action:** composite 방식이다.
  - PR 이벤트에서는 `diff --base ${{ github.event.pull_request.base.sha }} --head ${{ github.event.pull_request.head.sha }}`로 실행한다. 비교는 내부에서 merge-base로 한다.
  - README와 Action 입력 설명에 `fetch-depth: 0`(또는 base 포함 깊이)이 필요하다고 명시한다. base가 없으면 실패한다.
  - SARIF 업로드는 옵션으로 두고 문서에 정확히 안내한다.

### 5.10 검증

- **웜 재현 픽스처:** Mini Shai-Hulud와 ChainDrop의 설정 파일 구조를 재현한다. 페이로드는 무해한 더미 파일로 대체한다. 기존 훅을 두고 대상 스크립트만 바꾼 변종, OS별 작업 블록, 대소문자 우회, 중복 키 우회도 포함한다.
- **정상 코퍼스:** `.claude/settings.json`이나 `.mcp.json`을 커밋한 공개 저장소 수백 개를 대상으로 오탐률을 측정하고 결과를 문서로 공개한다.
- **비교표:** 같은 픽스처에서 AgentShield, onopen 등 경쟁 도구의 탐지 건수를 함께 측정해 README 첫 화면에 둔다.
- **단위 테스트:** 파서, 그래프 생성, diff, 억제 신뢰 모델, fail-closed 경로를 각각 테스트한다. Windows를 포함한 CI 매트릭스로 돌린다.

## 6. 구현자 재량

- 패키지 구조, 모듈 분할, 내부 API
- 명령 토큰화 방식(`shlex` 등)과 저장소 파일 참조 판정 규칙의 세부
- 크기·파일 수 상한 값, 심각도 기본값, 텍스트 출력 레이아웃
- 테스트 프레임워크(개발 의존성은 자유)
- 코퍼스 수집 방법(공개 저장소 검색 방법과 표본 크기)
- 이름은 `wormgate`로 확정했다. 초기 가칭 `agentgate`는 PyPI에서 이미 다른 패키지가 쓰고 있었다.

## 7. 미확인 사항 (착수 전 확인)

- 공개 GitHub에서 이 파일들이 얼마나 사용되는지(코퍼스 규모 산정용, 인증된 코드 검색 필요)
- Claude Code 설정 키의 전체 목록(`statusLine`, 기타 헬퍼 키)과 CVE 세부 내용 중 출처끼리 충돌하는 항목(검증 보고서 참조)
- 공개 IOC 목록의 최신본(StepSecurity, Elastic)
