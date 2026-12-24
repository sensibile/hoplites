# 0015 Taeguk 번들 및 Codex 리뷰 gate 종료와 tstack 기반 전환

- 상태: Accepted
- 날짜: 2026-12-24
- 대체 대상: [0009 공통 개발 정책과 검증 훅](0009-development-workflow.md)의 sealed Codex push gate 부분, [0011 Codex 리뷰 gate와 세션의 리뷰 요청·머지](0011-codex-review-gate.md)

## 배경

Hoplites는 `sensibile/taeguk` 실험 번들(`.taeguk/`, `taeguk-*` 스킬·에이전트)과 Codex 기반 이중 리뷰 gate(로컬 `prepare-push`/`review-gate`, GitHub `codex-review` 필수 체크)를 운영해 왔다. BOSS가 Taeguk 실험을 종료하고 `tstack` 기반 개발 워크플로우로 전환함에 따라, 저장소에 남아 있던 Taeguk 잔여 자산과 Codex 강제 gate를 정리하고 도구 중립적인 검증 체계를 유지할 필요가 있다.

## 결정

- Taeguk 번들(`.taeguk/`, `.agents/`, `.claude/`, `.codex/`의 `taeguk-*` 자산 및 `pyproject.toml`의 Taeguk 전용 제외 설정)을 저장소에서 제거한다.
- 2026-12-24 BOSS 승인에 따라 GitHub ruleset `main protection`(id `25695862`)의 필수 체크에서 `codex-review`를 제거한다.
- GitHub `codex-review` gate 구현(`.github/workflows/codex-review-gate.yml`, `.github/workflows/codex-review-gate-tests.yml`, `scripts/codex_review_gate.py`, `tests/test_codex_review_gate.py`)을 제거한다.
- 로컬 Codex Push Preparation(`scripts/prepare-push`, `scripts/review-gate`, `scripts/test-push-gate`)을 제거한다.
- `.githooks/pre-push`는 `scripts/pre-push-check`를 호출하도록 단순화해 `main` 직접 push 차단과 원격 `refs/heads/main` 기준 누적 범위 `scripts/documentation-gate` 검증을 유지한다(원격 `refs/heads/main`이 없으면 fail-closed로 차단).
- 아래 보호 통제는 그대로 유지한다.
  - GitHub ruleset `main protection`: PR 필수, squash merge만 허용, 미해결 review thread 해소, `documentation-policy` 필수 체크, CodeQL(errors·high 이상 차단), 삭제·force push 금지, bypass 없음.
  - 로컬 검사(`scripts/check-config`): 변경 Python Ruff 포맷, 전체 Python Ruff 정적 검사·Python 3.10 문법, SQL 마이그레이션, 설정·문서 링크, 단위 테스트 및 `scripts/test-documentation-gate`.
- 코드·문서 독립 리뷰는 `tstack` 워크플로우(새 컨텍스트 읽기 전용 `t-reviewer` 등)와 프로젝트 CI·로컬 테스트로 수행한다.

## 대안과 영향

- 문서 전용 PR만 `codex-review`를 면제하도록 `scripts/codex_review_gate.py`를 수정하는 방안: Taeguk 실험이 종료된 상태에서 Codex 전용 gate 코드를 계속 유지보수할 이유가 없다.
- 로컬 `pre-push` 훅 전체 제거: `main` 직접 push 실수나 깨진 문서 링크·형식이 push 전에 걸러지지 않으므로, 경량 `pre-push-check`를 유지한다.
- 영향: 서버 측 강제 AI PR 리뷰(`codex-review`)가 없어지므로, 코드 변경의 리뷰 품질은 `tstack` 독립 리뷰, 로컬 검증, CodeQL, 단위·통합 테스트에 의존한다.

## 검증 근거

- GitHub ruleset `main protection`(id `25695862`)에서 `codex-review` 필수 체크를 제거하고 `documentation-policy`·CodeQL·PR/squash/thread 해소 규칙이 유지됨을 API 응답으로 확인했다(`updated_at: 2026-12-24T11:24:02.749+09:00`).
- 로컬 `python3 scripts/check-config`, `python3 scripts/test-development-hooks`, `python3 scripts/documentation-gate`, 독립 리뷰(`t-reviewer`) 및 PR의 `documentation-policy` CI 통과로 확인한다.
