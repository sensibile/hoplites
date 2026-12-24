# Architecture Decision Records

프로젝트의 합의된 기술·데이터 처리 결정을 누적합니다. 문서는 `NNNN-short-title.md` 형식으로 번호를 부여하고 상태, 날짜, 배경, 결정, 대안, 영향, 검증 근거를 기록합니다.

수정으로 과거 결정을 숨기지 않습니다. 결정이 바뀌면 새 ADR을 추가하고 이전 문서에 대체 문서를 연결합니다. ADR은 구현 완료 증거와 별개이며 미구현 사항을 명시합니다.

- [0001 언어와 단계별 범위](0001-language-and-scope.md)
- [0002 원본 보존과 패키지 중심 BOM](0002-package-oriented-bom.md)
- [0003 정규화 증적 묶음](0003-normalization-evidence.md)
- [0004 SQLite 마이그레이션과 데이터 보존](0004-sqlite-storage.md)
- [0005 설정·인벤토리 파일과 OS 라이선스 범위](0005-platform-metadata-scope.md)
- [0006 내부 코드 라이선스 매핑과 부모 식 보강](0006-bundled-license-expressions.md)

- [0007 배포판 패치 판정과 VEX](0007-distro-vex.md)
- [0008 이미지 입력 파이프라인과 확장](0008-image-pipeline.md)
- [0009 공통 개발 정책과 검증 훅](0009-development-workflow.md)

- [0010 새 이미지 처리의 작업 계약](0010-image-processing-contract.md)
- [0011 Codex 리뷰 gate와 세션의 리뷰 요청·머지](0011-codex-review-gate.md)
- [0012 비배포판 CVE의 코드 포함 판정 VEX](0012-code-presence-vex.md)
- [0013 SAST 엔진 다중화와 에이전트 보완 루프의 측정 방식](0013-sast-engine-agent-loop.md)
- [0014 구현 언어 기준: Rust 1순위, Go 보완, Python 데이터 처리 한정](0014-implementation-languages.md)
- [0015 Taeguk 번들 및 Codex 리뷰 gate 종료와 tstack 기반 전환](0015-retire-taeguk-and-codex-gates.md)
