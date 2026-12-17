# ADR-0002: 주 백업 저장소는 RustFS(S3)이고 설정은 ENV > OPENBAO > INVENTORY > 기본값 순서로 읽는다

- 상태: 채택
- 날짜: 2026-12-17
- 관련: ADR-0001, `docs/spec/storage.md`

## 배경

로컬 디렉터리 백업은 러너 컨테이너의 파일시스템에 묶여 있어 다른 실행 환경에서 같은 백업을 이어 쓰기 어렵다.
원격 소산을 호스트 에이전트 restic에 맡기면 백업 스케줄과 소산 스케줄이 따로 놀고, 취약점 점검(`vulnerability#88`)이
RustFS에서 방화벽 설정을 읽는 경로와 백업 경로가 이어지지 않는다. 운영 설정의 주 원천은 OpenBao이며 환경 변수로
일부 덮어쓰기를 허용해야 운영과 테스트가 단순해진다.

## 결정

1. **주 백업 저장소는 RustFS(S3)다.** 두 백업 롤은 `amazon.aws` 컬렉션의 `s3_object`·`s3_object_info`로 RustFS에
   직접 쓴다. 로컬 디렉터리는 `amazon.aws`가 파일 입력을 요구할 때만 쓰는 `0700`/`0600` 임시 업로드 공간이며 영구
   저장소가 아니다. S3 객체에는 POSIX `0600` 권한이 없으므로 전용 키의 최소 권한·버킷 정책·TLS로 보호한다.
   평문 객체 저장은 `vulnerability`의 S3 판정과 같은 전제다. 별도 앱 암호화가 필요하면 후속 결정으로 남긴다.
2. **설정 해석 순서는 `ENV > OPENBAO > INVENTORY > 기본값`이다.** 비밀 키는 `ENV > OPENBAO`만 허용하고
   인벤토리에 있으면 값을 밝히지 않고 실패한다. 해석 결과 로그에는 값이 아니라 출처만 남긴다.
   장비 접속 해석은 기존 `openbao_connection` 정책(Endpoint 선호 순서·Credential·경유 규칙)을 유지하며 이 순서의
   덮어쓰기 대상이 아니다.
3. **OpenBao 문서 경로**: 기존 `inventory/services/rustfs`(`url`, `region`, 선택 `ca_file`),
   `inventory/assets/<관리번호>/endpoints`, `secrets/assets/<관리번호>/credentials/<이름>`,
   `secrets/services/alert/notify`. 추가 제안 `inventory/config/config_backup`(`bucket`, 선택 `cisco_prefix`,
   선택 `retention_days`)과 `secrets/services/rustfs/config_backup`(`access_key`, `secret_key`).
   새 AppRole을 만들지 않고 기존 `network_backup` AppRole에 두 문서 읽기 정책을 추가한다.
4. **키 배치**: FortiGate는 `<관리번호>/<YYYYMMDD>/<관리번호>_<멤버>_YYYYMMDDTHHMMSS.conf`, Cisco는
   `<cisco_prefix>/<관리번호>/<YYYYMMDD>/<관리번호>_YYYYMMDDTHHMMSS.txt`다. 날짜 폴더·직전 백업 선택·보관 정리
   모두 객체 파일명의 시각을 기준으로 하며 S3 `LastModified`를 쓰지 않는다.
5. **기존 파일 이관**: 기존 백업 파일은 일회성 이관 플레이북으로 전부 RustFS에 올린다. 원본은 바꾸지 않는다.
   restic 저장소를 파일시스템 복사로 옮기지 않고, restic 스냅샷에만 있는 파일은 임시 복원 디렉터리를 거쳐 S3
   API로 올린다. 같은 키에 같은 내용이면 건너뛰고 다른 내용이면 덮어쓰지 않고 실패한다.

## 결과

- 백업은 실행 환경과 분리되어 RustFS에 쌓이고, 운영 값(주소·버킷·키)은 공개 저장소에 들어가지 않는다.
- 운영자는 OpenBao 문서와 RustFS 버킷·전용 키를 준비해야 한다.
- S3 목록·보관 정리는 객체 이름 시각에 의존하므로 파일명 규칙이 계약이 된다.
