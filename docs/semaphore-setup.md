# Semaphore 설정·병행 대조·예약 전환 체크리스트

이 문서는 운영자가 이 저장소만 보고 OpenBao·RustFS 설정, Semaphore 템플릿, 기존 백업 이관, 병행 대조,
예약 전환과 원본 삭제 순서를 진행하도록 안내한다. 공개 저장소이므로 실제 주소·버킷 이름·관리번호·계정·키·경로를
문서·이슈·커밋에 쓰지 않는다. 운영 값은 OpenBao와 Semaphore/로컬의 비공개 환경에만 둔다.

## 1. 사전 준비 (사람)

### OpenBao 문서와 정책

설정은 `ENV > OPENBAO > INVENTORY > 기본값` 순서로 읽는다([docs/spec/storage.md](spec/storage.md),
[ADR-0002](adr/0002-rustfs-storage-and-settings-order.md)). 비밀 키는 `ENV > OPENBAO`만 허용하고 인벤토리에
두면 실패한다. 해석 로그에는 값이 아니라 출처(`env`·`openbao`·`inventory`·`default`)만 남는다.

| 경로 | 필드 | 용도 |
|---|---|---|
| `inventory/services/rustfs` | `url`(필수), `region`, 선택 `ca_file` | RustFS 주소·리전·CA |
| `inventory/config/config_backup` | `bucket`(필수), 선택 `cisco_prefix`(기본 `cisco/`), 선택 `retention_days`(기본 90) | 백업 버킷·Cisco 접두사·보관 일수 덮어쓰기 |
| `secrets/services/rustfs/config_backup` | `access_key`, `secret_key` | RustFS 전용 쓰기·읽기·목록·삭제 키 |
| `inventory/assets/<관리번호>/endpoints` | FortiGate `https`, Cisco `ssh`/`telnet`/경유지 | 장비 접속 주소·포트·경로 |
| `secrets/assets/<관리번호>/credentials/<이름>` | `api_token` 또는 `password` | 장비 인증·enable·경유 자격 |
| `secrets/services/alert/notify` | `url`(필수), 선택 `token`·`auth_header`(기본 `X-NANOIT-ACCESS`) | FortiGate 변경 알림 webhook |

- 새 RustFS 전용 키는 운영 백업 버킷의 두 키 배치에만 `Put`·`Get`·`List`·`Delete`를 허용한다. 기존
  `vulnerability_fortigate_config` 읽기 키는 읽기 전용이므로 재사용하지 않는다.
- 기존 `network_backup` AppRole에 두 새 문서(`inventory/config/config_backup`,
  `secrets/services/rustfs/config_backup`) 읽기 정책을 추가한다. **새 AppRole은 만들지 않는다.**
  스키마·정책 원본은 `infra-automation`의 OpenBao 스키마·정책이고, `network_backup` 계열 정책을 갱신한 뒤 적용한다.
- `vulnerability#88`이 읽는 FortiGate 설정 백업 버킷이 `inventory/config/config_backup.bucket`과 같은지 확인한다.
  다르면 reader 쪽 문서의 버킷을 이 백업 버킷에 맞춘다. `vulnerability`는 이 저장소의 키 배치를 바꾸지 않는다.
- RustFS 버킷과 Cisco 접두사(기본 `cisco/`)를 준비하고 TLS 인증서 검증을 켠다. 사설 CA면
  `inventory/services/rustfs.ca_file`에 경로를 둔다. `validate_certs: false`는 마지막 수단이다.

### 환경 변수와 Semaphore Environment

Semaphore 템플릿의 Environment는 기존 `network_backup` 계열을 그대로 쓴다. AppRole 인증 값은 환경 변수로만
전달한다.

| 환경 변수 | 뜻 |
|---|---|
| `VAULT_ADDR` | OpenBao 주소(코드에 기본값 없음) |
| `VAULT_ROLE_ID`, `VAULT_SECRET_ID` | 기존 `network_backup` AppRole 자격 |
| `VAULT_CACERT`, `VAULT_SKIP_VERIFY` | 선택 OpenBao CA·검증 조정 |
| `CONFIG_BACKUP_RUSTFS_URL` | RustFS 주소 덮어쓰기 |
| `CONFIG_BACKUP_RUSTFS_REGION`, `CONFIG_BACKUP_RUSTFS_CA_FILE` | 선택 리전·CA 덮어쓰기 |
| `CONFIG_BACKUP_BUCKET` | 백업 버킷 덮어쓰기 |
| `CONFIG_BACKUP_CISCO_PREFIX` | Cisco 접두사 덮어쓰기 |
| `CONFIG_BACKUP_RETENTION_DAYS` | 보관 일수 덮어쓰기 |
| `CONFIG_BACKUP_RUSTFS_ACCESS_KEY`, `CONFIG_BACKUP_RUSTFS_SECRET_KEY` | RustFS 전용 키 덮어쓰기(비밀; 평문 설정 파일 금지) |

### 실행 환경 의존성

컨트롤러에는 `requirements.txt`의 `ansible-core==2.21.4`, `boto3`·`botocore >= 1.38.23`이 있고
`collections/requirements.yml`의 `amazon.aws==12.2.0`이 `collections/`에 설치돼 있어야 한다.

```sh
uv sync --all-groups
uv run ansible-galaxy collection install -r collections/requirements.yml -p collections
```

## 2. Semaphore 템플릿과 인벤토리

정적(static) 인벤토리를 만든다. 예시는 [inventory/hosts.yml.example](../inventory/hosts.yml.example)이며
`cisco_switches`·`fortigate_firewalls` 그룹에 가명 관리번호만 둔다. 주소·포트·계정·버킷·키는 인벤토리에 쓰지 않는다.

| 항목 | Cisco 템플릿 | FortiGate 템플릿 |
|---|---|---|
| 이름 예 | `[백업] Cisco 설정 백업` | `[백업] FortiGate 설정 백업` |
| Playbook | `playbooks/backup_cisco.yml` | `playbooks/backup_fortigate.yml` |
| Inventory | static, `cisco_switches` 그룹 | static, `fortigate_firewalls` 그룹 |
| Environment | 기존 `network_backup` 계열 | 기존 `network_backup` 계열 |
| 실행 방식 | 매일 03:00 스케줄 | 매일 03:30 스케줄 |
| Limit | 비움(장비 하나만 다시 돌릴 때만 지정) | 비움(대상 하나만 다시 돌릴 때만 지정) |

- 두 템플릿 모두 Repository·Playbook 경로만 저장소를 가리키게 하고, 실제 주소·키는 Environment/OpenBao에 둔다.
- 장비 하나만 재시도하려면 Semaphore Limit에 관리번호를 넣거나 CLI에서 `--limit <관리번호>`를 쓴다.
- `molecule` 컨테이너 검증은 두지 않는다. 두 롤은 컨트롤러에서 REST API/CLI만 호출하고 대상 컨테이너에 상태를
  만들지 않으므로, 로컬 가짜 서버를 쓰는 `pytest`가 실제 `ansible-playbook` 실행을 검증한다.

## 3. 기존 백업 파일 RustFS 이관

원본 파일은 바꾸지 않는다. 이관은 일회성 `playbooks/migrate_backup_files.yml`이 맡는다.

1. 기존 파일 위치를 확인한다. Semaphore 호스트/컨테이너의 로컬 백업 디렉터리와 호스트 에이전트 restic 스냅샷을
   모두 확인한다. 네트워크 백업은 이제 호스트 에이전트 restic `backup_extra_paths`에 의존하지 않는다.
2. restic 스냅샷에만 있는 파일은 스냅샷을 임시 디렉터리(0700)로 복원한다. restic 저장소를 파일시스템 복사로
   RustFS에 옮기지 않는다.
3. dry-run으로 원본 수·대상 키 목록·건너뛸 키·충돌 키를 확인한다. 실제 경로는 공개 이슈·커밋에 쓰지 않는다.

```sh
ansible-playbook -i <인벤토리> playbooks/migrate_backup_files.yml \
  -e 'migration_source_dirs=["<절대경로1>","<절대경로2>"]' \
  -e migration_dry_run=true \
  -e migration_report_path=/tmp/migration-report.json
```

4. 보고서의 `conflict_keys`가 있으면 운영자가 원본/기존 객체를 확인해 해결한다. 같은 키에 다른 내용이면
   플레이북은 덮어쓰지 않고 `CONFIG-BACKUP-MIGRATION`으로 실패한다. 같은 키에 같은 내용은 건너뛴다.
5. 이관을 실행한다(`migration_dry_run=false`). 업로드 뒤 개수와 파일별 SHA-256을 대조하며, 불일치·누락이 있으면
   실패한다. 출력에는 설정 본문·자격 증명·주소를 남기지 않는다.
6. 같은 입력으로 dry-run을 다시 돌려 모든 대상 키가 `skipped_keys`에 있고 `upload_keys`가 비었는지 확인한다.
   값 없이 건수·일치 여부만 이슈에 댓글로 남긴다.

## 4. 병행 대조

예약을 바꾸기 전에 새 템플릿을 운영 쓰기와 섞이지 않는 **임시 버킷** 또는 **임시 접두사**로 수동 실행한다.
같은 버킷·같은 키를 운영 예약과 동시에 쓰면 서로의 객체를 직전 백업으로 보고 보관 정리가 겹친다.

- 분리 방법 예: 임시 버킷을 만들고 `config_backup_bucket`(또는 `CONFIG_BACKUP_BUCKET`)을 그 버킷으로 지정해
  실행하거나, Cisco는 `config_backup_cisco_prefix`를 임시 접두사로 지정한다.
- 대조는 장비별로 **헤더·시각을 뺀 설정 본문**을 비교한다. FortiGate는 `#` 헤더와 내보낼 때 바뀌는 암호문
  값(ACME `store-passphrase`, HA `password`)만 다른 경우를 변경으로 보지 않는다. Cisco는 배너·프롬프트·수집 시각
  차이를 제외하고 비교한다.
- 비교 결과는 비공개 작업 공간에만 둔다(설정에는 VPN 사전 공유 키·관리자 해시가 있다). 알림·이슈·채팅에 붙이지 않는다.
- 차이는 [ADR-0001](adr/0001-split-configuration-backup-from-infra-automation.md)의 의도된 이탈 다섯 가지
  (RustFS 직접 저장·이관, `--audit`/`show version` 제거, 런북 링크, 로컬 접속 모드 없음, OpenBao 읽기 복사)만
  인정한다. 그 밖의 차이는 이 저장소에 결함 이슈로 연다.
- FortiGate 첫 병행 실행은 새 버킷에 직전 객체가 없으므로 알림이 나오지 않는 것이 정상이다. 전환 첫 실행은
  이관된 직전 객체를 읽어야 하므로 이관 결과에 같은 관리번호의 이전 시각 객체가 있는지 먼저 확인한다.

## 5. 예약 전환

- [ ] 기존 `infra-automation`의 Cisco·FortiGate 백업 예약을 끈다.
- [ ] 같은 날 이 저장소의 새 템플릿 예약을 켠다: Cisco 03:00, FortiGate 03:30.
- [ ] 전환 전에 장비 하나(`--limit`)로 새 템플릿을 수동 실행해 RustFS 키 배치·권한·보관 정리를 확인한다.
- [ ] 전환 첫 실행 뒤 다음을 확인한다.
  - 새 객체가 최종 키 배치로 쌓이고 로컬 백업 디렉터리에 영구 파일이 남지 않는다.
  - FortiGate가 이관된 직전 객체를 직전 백업으로 알아보고 변경 알림이 빠지거나 거짓으로 나가지 않는다.
  - 보관 정리가 성공한 대상에만 적용된다.
  - `vulnerability#88` S3 읽기가 같은 버킷을 쓰는 경우 정상 동작한다.

## 6. 원본 삭제 순서 (infra-automation)

- **FortiGate**: 전환·병행 대조·첫 실행 확인 뒤 `playbooks/backup_fortigate.yml`과 `fortigate_backup` 롤을
  삭제할 수 있다. `fortigate-config-change` 런북 링크는 이 저장소 `docs/runbooks/alerts.md` 절을 가리키게 한다.
- **Cisco**: Host Audit 스위치 점검(`roles/host_audit/tasks/switch.yml`)이 아직 `cisco_backup` 롤과 수집기를
  쓴다. 그 점검이 `vulnerability`로 옮겨 사라진 뒤에야 `cisco_backup`·`backup_cisco.yml`을 삭제한다. 그 전에는
  `infra-automation`에서 Cisco 백업 태스크·예약만 동결하고 Host Audit 점검은 건드리지 않는다.
- 수집기 사본은 infra-automation(백업+점검), vulnerability(점검), 이 저장소(백업)에 있다. 보안·접속 수정은
  삭제 전까지 세 곳에 모두 반영한다.
- **호스트 에이전트 restic**: 네트워크 백업은 더 이상 호스트 에이전트 restic `backup_extra_paths`에 의존하지
  않는다. 기존 스냅샷에만 있는 파일을 복원·이관하고 새 예약이 정상 동작한 뒤 삭제 순서 체크리스트에 따라
  백업 경로를 정리한다.
- `vulnerability#88`이 읽는 버킷과 FortiGate 쓰기 버킷이 일치하는지 전환 직전에 다시 확인한다.
