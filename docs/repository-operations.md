# 리모트 저장소 운영

이 문서는 `sensibile/hoplites`의 PR·머지 절차와 GitHub 서버 보호 설정을 기록한다. 위임 범위와 서버 정책의 원본은 [AGENTS.md](../AGENTS.md)의 "리모트 저장소 위임 범위"다. 이 문서는 GitHub 권한을 부여하거나 제한하지 않는다. 실제 강제는 GitHub ruleset이 한다.

기존 Codex PR 리뷰 gate([ADR 0011](adr/0011-codex-review-gate.md))는 2026-12-24 BOSS 승인으로 종료하고 `tstack` 기반 리뷰와 프로젝트 CI 중심으로 전환했다([ADR 0015](adr/0015-retire-taeguk-and-codex-gates.md)).

## PR 플로우

1. 전용 worktree와 `<type>/<slug>` 브랜치에서 변경하고 `.githooks/post-code`, `python3 scripts/check-config` 등 [개발 설정 가이드](development-workflow.md)의 해당 검증을 실행한다.
2. 코드·실행 설정 변경은 `tstack` 독립 리뷰(`t-reviewer` 등)와 해당 테스트를 거쳐 검증 근거를 PR 본문에 기록한다. 문서 전용 변경은 [문서 작업 규칙](documentation-policy.md)의 내용·링크·`documentation-gate` 검증을 따른다.
3. `.githooks/pre-push`(`scripts/pre-push-check`)를 통과해 원격 작업 브랜치로 push하고 `main` 대상 PR을 연다.
4. GitHub 필수 체크(`documentation-policy`)와 CodeQL, 미해결 review thread 0개를 확인한 뒤 `gh pr merge <번호> --squash --match-head-commit <검증한 head SHA>`(필수 체크 진행 중이면 `--auto` 추가)로 머지한다. draft PR이나 `no-auto-merge` label이 붙은 PR에는 자동 머지를 켜지 않는다.
5. 머지 후 원격 브랜치는 자동 삭제되며, 로컬 작업 브랜치와 worktree를 정리한다.

## GitHub 설정

- ruleset `main protection`(id `25695862`, bypass 없음):
  - PR 필수, squash merge만 허용, 미해결 review thread 해소 필수, 삭제·force push 금지.
  - 필수 체크: `documentation-policy` (GitHub Actions, integration `15368`). `codex-review`는 2026-12-24 BOSS 승인으로 제거했다.
  - CodeQL: errors 및 high 이상 보안 경고 차단.
  - 최신 base 요구(strict)는 사용하지 않는다. 충돌이 나면 GitHub가 머지하지 않는다.
- label `no-auto-merge`: 세션이 auto-merge를 켜지 않을 PR 표시.
