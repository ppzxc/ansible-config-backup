# FortiGate 설정 백업 스펙

`fortigate_backup` 롤은 OpenBao의 `https` Endpoint와 `api` Credential로 FortiGate에 접속해 응답 멤버를 식별하고
전체 설정을 받아 RustFS(S3)에 저장하며, 직전 백업과의 변경을 감지해 알리고 성공한 대상의 오래된 객체를 정리한다.

## 설계 결정

- **접속**: OpenBao `inventory/assets/<관리번호>/endpoints`의 `[https]` Endpoint와
  `secrets/assets/<관리번호>/credentials/api`의 `api_token`만 쓴다. Endpoint에 `via`가 있으면 장비를 호출하기 전에
  `FORTIGATE-VIA`로 실패한다. API 토큰은 `Authorization: Bearer` 헤더로만 보내고 URL·로그·실패 메시지에 남기지 않는다.
- **응답 검증**: 상태 응답이 200이고 응답 멤버 이름을 만들 수 있어야 하며, 설정 응답이 200이고 비어 있지 않고
  `#config-version=`로 시작해야 저장한다. 아니면 그 대상만 `FORTIGATE-STATUS`·`FORTIGATE-RESPONSE`로 실패하고
  아무 객체도 저장하지 않는다.
- **저장소**: RustFS(S3)가 주 저장소다(ADR-0002). `amazon.aws.s3_object`·`s3_object_info`를 고정 버전으로 쓰고
  경로 방식·SigV4로 호출한다. 객체 키는
  `<관리번호>/<YYYYMMDD>/<관리번호>_<멤버>_YYYYMMDDTHHMMSS.conf`이며 날짜 폴더는 파일명 시각의 날짜다.
  로컬 백업 디렉터리를 만들지 않는다.
- **설정 해석**: 비접속 설정은 `ENV > OPENBAO > INVENTORY > 기본값` 순서다([docs/spec/storage.md](spec/storage.md)).
  기본값에는 버킷·주소·토큰·키가 없다.
- **멤버 이름**: 응답 hostname(또는 serial)에서 `[A-Za-z0-9-]` 외 문자를 `-`로 바꾸고 끝의 `-`를 지운다.
  결과가 비면 저장하지 않는다.
- **덮어쓰기 금지**: 저장 전에 대상 접두사 객체 목록에서 같은 키가 있는지 확인하고, 모듈에도 `overwrite: never`를
  준다. 같은 키의 기존 객체는 바꾸지 않는다.
- **보관 정리**: 기본 90일이며 설정으로 덮어쓸 수 있다. 저장에 성공한 대상만 같은 관리번호의 FortiGate 객체 중
  파일명 시각이 보관 기간을 넘긴 것을 지운다. S3 `LastModified`는 쓰지 않는다.
- **실패 격리**: 한 대상의 설정·접속·저장 실패는 그 대상만 실패시키고 다른 대상은 계속한다. 하나라도 실패한
  대상이 있으면 실행은 실패로 끝난다. `--limit`으로 한 대상만 다시 돌린다.
- **변경 감지**: 같은 관리번호의 직전 백업 객체를 마지막 `_` 뒤 시각 기준으로 고르고(멤버 무관) RustFS에서 읽어 현재
  설정과 비교한다. 결과에는 섹션·항목·키 이름만 담는다. `#` 헤더 줄, ACME `store-passphrase`·HA `password` 값 변화는
  무시하고 키 생성·삭제는 변경으로 본다. 응답 멤버가 바뀐 비교에서는 `hostname`·HA `priority`를 제외하고 멤버 전환을
  알림에 적는다. 첫 백업은 비교·알림 없이 정상 종료한다.
- **알림**: 변경이 있을 때만 저장 전에 OpenBao `secrets/services/alert/notify`를 읽는다. webhook이 없거나 읽기·전송이
  실패하면 그 대상을 `FORTIGATE-ALERT`로 실패시킨다. 읽기 실패는 저장하지 않아 다음 실행이 같은 변경을 다시 알리고,
  저장 뒤 전송 실패는 3회 시도 뒤 실패하되 보관 정리는 계속한다. 본문은 P2 text/plain이며 값 없이 이름만 담고 항목이
  기본 20개를 넘으면 건수로 줄인다. 런북 링크는 이 저장소 `docs/runbooks/alerts.md#fortigate-config-change`다.
- **비밀 취급**: 설정 해석, 접속 해석, 상태·설정 조회, RustFS 목록·저장·삭제 태스크는 `no_log`다. 실패 메시지에는
  관리번호와 고정 문구만 있다.

## 태스크 매트릭스 (3-Way Spec)

| Spec ID | 태스크 명칭 (Task Name) | Ansible 모듈 | 멱등성 보장 방식 |
|---|---|---|---|
| `FGBK-001` | `Assert the backup target identity` | `ansible.builtin.assert` | 읽기 전용 (관리번호 형식·멤버 출처·TLS 설정 검사) |
| `FGBK-002` | `Load backup storage settings from ENV, OpenBao, inventory and defaults` | `ansible.builtin.set_fact` | 순수 조회, `no_log`, `config_settings` lookup |
| `FGBK-003` | `Assert the backup storage settings` | `ansible.builtin.assert` | 읽기 전용 (주소·버킷·전용 키·보관 일수 필수값 검사, 값은 로그에 없음) |
| `FGBK-004` | `Show backup setting sources without values` | `ansible.builtin.debug` | 읽기 전용 (출처 라벨만 출력) |
| `FGBK-005` | `List the backup objects of this target from RustFS` | `amazon.aws.s3_object_info` | 읽기 전용, `no_log`, 대상 접두사 목록, 버킷·권한 확인 |
| `FGBK-006` | `Resolve the https Endpoint and the api Credential from OpenBao` | `ansible.builtin.set_fact` | 순수 조회, `no_log`, `openbao_connection` lookup |
| `FGBK-007` | `Assert the read-only API token and the connection target` | `ansible.builtin.assert` | 읽기 전용, 위반 시 장비 호출 전에 `FORTIGATE-VIA` |
| `FGBK-008` | `Query the system status through the same connection to identify the responding member` | `ansible.builtin.uri` | GET, `changed_when: false`, `no_log`, 인증서 기본 검증 |
| `FGBK-009` | `Verify the status response names the responding member` | `ansible.builtin.assert` | 읽기 전용 (200·응답 멤버 존재, 위반 시 `FORTIGATE-STATUS`) |
| `FGBK-010` | `Derive the responding member and the backup object key` | `ansible.builtin.set_fact` | 순수 함수 (멤버 정규화, 키 계산, 시각 주입 가능) |
| `FGBK-011` | `Download the full configuration from the target's management address` | `ansible.builtin.uri` | GET, `changed_when: false`, `no_log`, 인증서 기본 검증 |
| `FGBK-012` | `Verify the response is a non-empty FortiOS configuration` | `ansible.builtin.assert` | 읽기 전용 (200·비어 있지 않음·`#config-version=` 시작, 위반 시 `FORTIGATE-RESPONSE`) |
| `FGBK-013` | `Save the configuration to RustFS without overwriting` | `amazon.aws.s3_object` | `mode: put`, `overwrite: never`, 기존 키는 건너뜀, `no_log` |
| `FGBK-014` | `Delete the expired backup objects of this target` | `amazon.aws.s3_object` | `mode: delobj`, 파일명 시각 기준 보관 정리, `no_log` |
| `FGBK-015` | `Pick the previous backup object of the same target (member may differ)` | `ansible.builtin.set_fact` | 순수 함수 (파일명 시각 기준 직전 객체, 멤버 무관, 없으면 빈 값) |
| `FGBK-016` | `Read the previous backup object from RustFS for comparison` | `amazon.aws.s3_object` | `mode: getstr`, 직전 객체가 있을 때만, `no_log` |
| `FGBK-017` | `Compare with the previous backup and keep only section and item names` | `ansible.builtin.set_fact` | 순수 함수, `no_log`, 값은 결과에 넣지 않음 |
| `FGBK-018` | `Report the changed sections (names only, no values)` | `ansible.builtin.debug` | 읽기 전용, 변경이 있을 때만 이름만 출력 |
| `FGBK-019` | `Read the alert webhook from OpenBao when a change is detected` | `ansible.builtin.set_fact` | 순수 조회, `no_log`, 저장 전에 읽기 |
| `FGBK-020` | `Assert the alert webhook is configured when a change is detected` | `ansible.builtin.assert` | 읽기 전용, 없으면 저장 전에 `FORTIGATE-ALERT` |
| `FGBK-021` | `Send the configuration change alert once` | `ansible.builtin.uri` | text/plain POST, 3회 시도, `no_log`, 변경이 있을 때만 |
| `FGBK-022` | `Assert the alert was delivered` | `ansible.builtin.assert` | 읽기 전용, 전송 실패 시 `FORTIGATE-ALERT` |


## 설정과 운영

- **설정 해석**: 비접속 설정은 `ENV > OPENBAO > INVENTORY > 기본값` 순서다. 환경 변수는 `CONFIG_BACKUP_*`이고
  OpenBao 문서는 `inventory/services/rustfs`(url·region·ca_file), `inventory/config/config_backup`(bucket·선택
  cisco_prefix·retention_days), `secrets/services/rustfs/config_backup`(access_key·secret_key)다. 비밀 키는
  환경 변수 또는 OpenBao에만 두고 인벤토리에 두면 실패한다.
- **접속 문서**: `inventory/assets/<관리번호>/endpoints`와
  `secrets/assets/<관리번호>/credentials/api`만 읽는다. 플레이당 OpenBao AppRole 로그인은 한 번이다.
- **역할 변수**: `fortigate_device`, `fortigate_backup_member_source`(hostname/serial),
  `fortigate_backup_endpoint_preference`, `fortigate_backup_validate_certs`(기본 true),
  `fortigate_backup_s3_validate_certs`(기본 true), `fortigate_backup_scope`, `fortigate_backup_timeout`,
  `fortigate_backup_alert_max_items`(기본 20), `fortigate_backup_alert_runbook`. 시각은 테스트가
  `fortigate_backup_timestamp`로 주입할 수 있다.
- **Semaphore**: [docs/semaphore-setup.md](semaphore-setup.md)의 FortiGate 템플릿(매일 03:30)을 쓴다. 한 대상만
  다시 돌릴 때는 `--limit <관리번호>`를 쓴다.
- **변경 알림 런북**: [docs/runbooks/alerts.md#fortigate-config-change](runbooks/alerts.md#fortigate-config-change).

## 테스트

- `tests/test_fortigate_backup.py`가 순수 함수(키·멤버·직전 선택·보관)와 정적 구조를 검사하고,
  가짜 OpenBao·가짜 RustFS·가짜 FortiGate HTTP 서버를 띄워 실제 `ansible-playbook`을 실행한다.
- 가짜 장비는 RFC 5737 주소와 가명만 쓰며 실제 장비·RustFS·OpenBao에는 닿지 않는다.
- 컨트롤러에서 REST API만 호출하고 대상 컨테이너에 상태를 만들지 않으므로 `molecule` 검증을 두지 않고 `pytest`가 실제 플레이북을 실행한다.
