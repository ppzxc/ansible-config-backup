# AGENTS.md

Cisco·FortiGate 설정 백업 Ansible playbook 프로젝트. 먼저 `CONTEXT.md`와 `docs/adr/`를 읽는다.

## 규칙

- **저장소는 RustFS(S3)다**: 백업 롤은 `amazon.aws.s3_object`·`s3_object_info`로 직접 쓴다. 로컬 디렉터리는 영구 저장소가 아니다.
- **설정 해석 순서**: `ENV > OPENBAO > INVENTORY > 기본값`. 비밀 키는 인벤토리에 두지 않는다.
- **순수 Python 핵심**: 판정·키 규칙·비교·알림 본문은 `plugins/module_utils/`에 표준 라이브러리로 둔다.
- **3-Way Spec**: 태스크 이름 `[ABC-NNN] ...` ↔ 스펙 표 ↔ 검증(`@pytest.mark.spec("ABC-NNN")`)을 1:1로 맞춘다.
- **테스트 먼저**: 원본 infra-automation 테스트를 가명화해 먼저 옮기고(red), 구현한다(green). 시각은 주입한다.
- **공개 저장소**: 가명만 쓴다(RFC 5737 IP, `example.com`, `fw-demo-1`). 실제 주소·버킷·관리번호·키를 쓰지 않는다.
- **품질 게이트**: `lefthook install` 후 커밋한다. `--no-verify` 금지.

## 명령

```sh
uv sync --all-groups
uv run ansible-galaxy collection install -r collections/requirements.yml -p collections
uv run pytest -m "not slow" --cov
uv run pytest --cov
uv run ruff check .
uv run ansible-lint --nocolor
(cd collections/ansible_collections/ppzxc/configuration_backup && ../../../../.venv/bin/ansible-test sanity --venv)
```
