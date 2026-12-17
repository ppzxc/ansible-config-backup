# ansible-config-backup

Cisco IOS 스위치와 FortiGate 방화벽 설정을 매일 백업하는 Ansible playbook 프로젝트다. `ppzxc/infra-automation`
커밋 `68f1421`에서 설정 백업만 분리했다([ADR-0001](docs/adr/0001-split-configuration-backup-from-infra-automation.md)).

- 백업 저장소는 RustFS(S3)다([ADR-0002](docs/adr/0002-rustfs-storage-and-settings-order.md)).
- 설정은 `ENV > OPENBAO > INVENTORY > 기본값` 순서로 읽는다.
- 공개 저장소다. 실제 주소·버킷·관리번호·장비 상세·키는 코드·문서·fixture·이슈에 쓰지 않는다.

## 빠른 시작

```sh
uv sync --all-groups
uv run ansible-galaxy collection install -r collections/requirements.yml -p collections
uv run ansible-playbook -i inventory/hosts.yml.example playbooks/backup_fortigate.yml --syntax-check
uv run ansible-playbook -i inventory/hosts.yml.example playbooks/backup_cisco.yml --syntax-check
```

운영 설정과 전환 절차는 [docs/fortigate_backup.md](docs/fortigate_backup.md), [docs/cisco_backup.md](docs/cisco_backup.md),
[docs/semaphore-setup.md](docs/semaphore-setup.md)에 있다. 공통 저장소·설정 규칙은
[docs/spec/storage.md](docs/spec/storage.md)다.

## 구조

```
playbooks/backup_cisco.yml              Cisco 백업 플레이북
playbooks/backup_fortigate.yml          FortiGate 백업 플레이북
collections/ansible_collections/ppzxc/configuration_backup/
  plugins/module_utils/                 순수 Python: 설정 해석·키 규칙·비교·알림
  plugins/lookup/                       OpenBao 읽기와 설정 해석 lookup
  roles/cisco_backup/                   Cisco 백업 롤
  roles/fortigate_backup/               FortiGate 백업 롤
docs/spec/storage.md                    공통 저장소·설정 스펙
docs/adr/                               결정 기록
inventory/hosts.yml.example             가명 예시 인벤토리
tests/                                  단위·E2E 테스트와 가짜 서버 하네스
scripts/                                품질 게이트 스크립트
```

## 품질 게이트

- 커밋 전(`lefthook install`): 시크릿 검사, 인프라 상세 검사, 3-Way Spec 검증, ruff, mypy, ansible-lint
  production, 빠른 pytest(`plugins/module_utils` 커버리지 80% 기준선 포함).
- PR(GitHub Actions): 정적 검사 전체, `ansible-test sanity`, 전체 pytest(실제 `ansible-playbook` E2E 포함)와
  커버리지 게이트.

## 라이선스

GPL-3.0-or-later ([LICENSE](LICENSE))
