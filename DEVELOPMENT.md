# 개발 훅 운영

[개발 설정 가이드](docs/development-workflow.md)에서 Python 의존성과 훅을 설치한다. 각 checkout에서 `./scripts/install-hooks`를 실행한다. 기존 hooksPath가 다르면 덮어쓰지 않는다. 검사 중 파일/index를 수정하지 않는다. 코드 작성 후 `.githooks/post-code`를 에이전트/편집기가 호출하며 자동 staging하지 않는다. Git에는 코드 작성 완료 이벤트가 없다.

기존 로컬 Codex Push Preparation(`prepare-push`/`review-gate`)과 GitHub `codex-review` gate는 [ADR 0015](docs/adr/0015-retire-taeguk-and-codex-gates.md)로 종료했다.

## 커밋 및 Push 검사

1. 코드 작성 후 `.githooks/post-code`로 변경 Python을 포맷하고 diff를 확인한다.
2. `.githooks/pre-commit`은 unstaged·untracked 파일을 차단한 뒤 `python3 ./scripts/check-config precommit`으로 Ruff 포맷·정적 분석, Python 3.10 문법, SQL 마이그레이션, 설정·문서 링크, 단위 테스트, 문서 gate 테스트를 확인한다.
3. `.githooks/pre-push`는 `python3 ./scripts/pre-push-check`를 실행한다. `refs/heads/main` 직접 push를 차단하고, 작업 브랜치 push 시 원격 `main`과의 `merge-base`부터 head까지 누적 범위에 `scripts/documentation-gate`를 실행한다.
4. `python3 scripts/documentation-gate BASE_SHA HEAD_SHA`로 문서 형식·로컬 링크를 수동 검증할 수 있다. GitHub `documentation-policy` job이 동일한 검사를 서버에서 실행한다.

## PR 및 리뷰

PR에 문제·변경 결과, 계약/책임 변경, 검사·리뷰 대상 SHA와 결과, 미실행 이유, 위험·복구 방법을 적는다. 코드·실행 설정 변경은 `tstack` 워크플로우의 독립 리뷰(`t-reviewer` 등)와 로컬 테스트를 거친다. 기본 squash merge이며 Hoplites는 현재 submodule을 사용하지 않는다.

**보장 범위:** 로컬 훅은 우회 가능하며 신뢰할 수 있는 CI·서버 정책을 대신하지 않는다. 외부 모델로 소스·요구사항·검증 자료를 보내기 전에는 데이터 전달 범위와 BOSS 승인을 확인한다.

## 문서 작업과 자동 커밋

검증된 한 의도 단위는 적절한 시점에 별도 승인 없이 commit한다. 문서 전용 작업은 [문서 작업 규칙](docs/documentation-policy.md)에 따라 검증하고 push·PR 생성·squash merge까지 진행한다.
