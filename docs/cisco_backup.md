# Cisco IOS 스위치 설정 백업 스펙

`cisco_backup` 롤은 OpenBao의 Endpoint·Credential로 Cisco IOS 스위치에 접속해 `show running-config`를 수집하고
검증한 뒤 RustFS(S3)에 저장하며, 성공한 장비의 오래된 객체를 정리한다.

## 설계 결정

- **접속**: OpenBao `inventory/assets/<관리번호>/endpoints`의 Endpoint 선호 순서(기본 `[ssh, telnet]`)에서 등록된 첫
  번째 하나만 쓰고 실패해도 다른 Endpoint로 넘어가지 않는다. 로그인은 비밀번호 Credential만 쓰고, enable 승격은
  Endpoint의 `become: enable`이 가리키는 Credential의 비밀번호를 쓰며 없으면 로그인 비밀번호를 쓴다.
- **경유**: 비밀번호 로그인 SSH 한 단만 지원한다. 키 로그인 경유지, 여러 단, ssh가 아닌 경유지는 수집 전에
  `CISCO-VIA`로 실패한다. 경유 수집은 내부 장비에 실제로 로그인했을 때만 설정을 받는다.
- **수집기**: 롤 `files/cisco_cli_collector.py`는 독립 실행 스크립트다. 직접 SSH, Telnet, 비밀번호 경유지 한 단 SSH를
  지원하고 장비로 보내는 명령은 `show running-config`와 고정 세션 준비 명령뿐이다. 허용 목록 정확 일치, 설정 모드
  진입 거부, 레거시 IOS OpenSSH 한 번 넘김 규칙을 유지한다. Host Audit `--audit` 모드와 `show version` 경로는 옮기지
  않는다(ADR-0001 의도된 이탈).
- **레거시 SSH 조정값**: KEX·호스트 키 알고리즘·암호 목록과 타임아웃은 롤 기본값으로 두고 장비별 변수로 덮어쓴다.
  비밀번호는 인자가 아니라 stdin JSON으로만 수집기에 전달한다.
- **출력 검증**: 출력이 비어 있거나 CLI 오류 패턴이 있거나 설정처럼 보이지 않으면 저장하지 않고 그 장비만
  `CISCO-RESPONSE`로 실패한다.
- **저장소**: RustFS(S3)가 주 저장소다(ADR-0002). `amazon.aws.s3_object`·`s3_object_info`를 고정 버전으로 쓰고
  경로 방식·SigV4로 호출한다. 객체 키는
  `<cisco_prefix>/<관리번호>/<YYYYMMDD>/<관리번호>_YYYYMMDDTHHMMSS.txt`(기본 접두사 `cisco/`)이며 날짜 폴더는
  파일명 시각의 날짜다. 로컬 백업 디렉터리를 만들지 않는다.
- **설정 해석**: 비접속 설정은 `ENV > OPENBAO > INVENTORY > 기본값` 순서다([docs/spec/storage.md](spec/storage.md)).
  기본값에는 버킷·주소·키가 없다.
- **덮어쓰기·보관**: 저장 전에 대상 접두사 객체 목록에서 같은 키가 있는지 확인하고 모듈에도 `overwrite: never`를
  준다. 보관 일수 기본 90일은 파일명 시각 기준이며 저장에 성공한 장비만 정리한다.
- **비밀 취급**: 설정·접속 해석, 수집기 호출, RustFS 목록·저장·삭제 태스크는 `no_log`다. 수집 로그 숨김
  (`cisco_backup_no_log`)은 기본 켜짐이고 진단이 필요한 장비만 장비별 변수로 끈다. 실패 메시지에는 관리번호와 고정
  문구만 있다.
- **실패 격리**: 한 장비의 설정·접속·수집·저장 실패는 그 장비만 실패시키고 다른 장비는 계속한다. 하나라도 실패한
  장비가 있으면 실행은 실패로 끝난다. `--limit`으로 한 장비만 다시 돌린다.
- **로컬 접속 모드 없음**: 모든 대상은 OpenBao에 등록된 운영 장비다(ADR-0001 의도된 이탈).

## 태스크 매트릭스 (3-Way Spec)

| Spec ID | 태스크 명칭 (Task Name) | Ansible 모듈 | 멱등성 보장 방식 |
|---|---|---|---|
| `CISCO-001` | `List the backup objects of this target from RustFS` | `amazon.aws.s3_object_info` | 읽기 전용, `no_log`, 대상 접두사 목록, 버킷·권한 확인 |
| `CISCO-002` | `Collect running configuration from Cisco IOS switch` | `ansible.builtin.command` | 직접 SSH 수집, `changed_when: false`, `no_log` 변수 |
| `CISCO-003` | `Save running configuration to RustFS without overwriting` | `amazon.aws.s3_object` | `mode: put`, `overwrite: never`, 기존 키는 건너뜀, `no_log` |
| `CISCO-004` | `Verify configuration output validity` | `ansible.builtin.assert` | 읽기 전용, CLI 오류 패턴·설정 여부 검사, 실패 시 `CISCO-RESPONSE` |
| `CISCO-005` | `Delete the expired backup objects of this target` | `amazon.aws.s3_object` | `mode: delobj`, 파일명 시각 기준 보관 정리, `no_log` |
| `CISCO-006` | `Collect running configuration via Telnet` | `ansible.builtin.command` | Telnet 수집, `changed_when: false`, `no_log` 변수 |
| `CISCO-007` | `Collect running configuration via Bastion jump session` | `ansible.builtin.command` | 비밀번호 경유지 한 단 수집, `changed_when: false`, `no_log` 변수 |
| `CISCO-008` | `Resolve the Endpoint, login Credential, enable and bastion hop from OpenBao` | `ansible.builtin.set_fact` | 순수 조회, `no_log`, `openbao_connection` lookup |
| `CISCO-009` | `Assert the resolved connection is supported by the collector` | `ansible.builtin.assert` | 읽기 전용, 위반 시 수집 전에 `CISCO-VIA` |

## 설정과 운영

- **설정 해석**: 비접속 설정은 `ENV > OPENBAO > INVENTORY > 기본값` 순서다. 환경 변수는 `CONFIG_BACKUP_*`이고
  OpenBao 문서는 `inventory/services/rustfs`, `inventory/config/config_backup`(bucket·cisco_prefix·retention_days),
  `secrets/services/rustfs/config_backup`(access_key·secret_key)다. 비밀 키는 환경 변수 또는 OpenBao에만 두고
  인벤토리에 두면 실패한다.
- **접속 문서**: `inventory/assets/<관리번호>/endpoints`와
  `secrets/assets/<관리번호>/credentials/<이름>`만 읽는다. 플레이당 OpenBao AppRole 로그인은 한 번이다.
- **역할 변수**: `cisco_backup_timeout`(기본 60), `cisco_backup_no_log`(기본 true),
  `cisco_backup_endpoint_preference`(기본 `[ssh, telnet]`), `cisco_backup_collector`(테스트 주입),
  `cisco_backup_s3_validate_certs`(기본 true), `cisco_backup_ssh_kex_algorithms`,
  `cisco_backup_ssh_host_key_algorithms`, `cisco_backup_ssh_ciphers`. 시각은 테스트가
  `cisco_backup_timestamp`로 주입할 수 있다.
- **Semaphore**: [docs/semaphore-setup.md](semaphore-setup.md)의 Cisco 템플릿(매일 03:00)을 쓴다. 한 장비만 다시
  돌릴 때는 `--limit <관리번호>`를 쓴다.

## 테스트

- `tests/test_cisco_backup.py`의 `pytest`가 정적 구조와 실제 `ansible-playbook` 실행을 검증한다. 가짜 OpenBao·가짜 RustFS와
  수집기 경로 변수로 주입한 가짜 수집기를 쓰고 실제 장비·RustFS·OpenBao에는 닿지 않는다.
- 수집기 세션 절차는 `tests/test_cisco_collector_allowlist.py`, `tests/test_cisco_jump_login_check.py`,
  `tests/test_jump_ssh_collector.py`가 가짜 송수신으로 검증한다.
- 컨트롤러에서만 CLI를 호출하고 대상 컨테이너에 상태를 만들지 않으므로 `molecule` 검증을 두지 않는다.
