# 저장소·설정 공통 스펙

RustFS(S3) 저장소, S3 키 규칙, 시간 기준, 설정 해석 순서에 대한 공통 요구사항이다. 태스크 이름이 없는 규칙 행은
`tests/**/*.py`의 `@pytest.mark.spec(...)`으로 검증한다.

| Spec ID | 요구사항 | 검증 |
|---|---|---|
| `STO-001` | FortiGate 객체는 `<관리번호>/<YYYYMMDD>/<관리번호>_<멤버>_YYYYMMDDTHHMMSS.conf`, Cisco 객체는 `<cisco_prefix>/<관리번호>/<YYYYMMDD>/<관리번호>_YYYYMMDDTHHMMSS.txt` 키에 둔다. 날짜 폴더는 파일명 시각의 날짜다. | `tests/test_storage.py` |
| `STO-002` | 직전 백업 선택과 보관 정리는 S3 `LastModified`가 아니라 객체 파일명의 시각을 기준으로 한다. 보관 정리는 같은 관리번호의 같은 장비 종류 객체만 대상으로 한다. | `tests/test_storage.py` |
| `STO-003` | 모든 비접속 백업 설정은 `ENV > OPENBAO > INVENTORY > 기본값` 순서로 해석한다. 비밀 키는 `ENV > OPENBAO`만 허용하고 인벤토리에 있으면 값을 밝히지 않고 실패한다. 해석 로그에는 값이 아니라 출처만 남긴다. | `tests/test_settings.py` |
| `STO-004` | 백업 롤은 RustFS에 `amazon.aws.s3_object`·`s3_object_info`로 직접 쓰고 같은 키를 덮어쓰지 않는다(`overwrite: never`). 키·비밀·본문을 다루는 태스크는 `no_log`다. | `tests/test_storage.py`·롤 테스트 |
| `STO-005` | 기존 백업 파일 이관은 원본 파일명의 시각을 최종 키 배치로 매핑하고, 같은 키에 같은 내용이면 건너뛰며 다른 내용이면 덮어쓰지 않고 실패한다. 이관 전 dry-run으로 원본 수·대상 키·건너뛸 키·충돌 키를 보여 주고 업로드 뒤 개수와 SHA-256을 대조한다. 원본 파일은 바꾸지 않으며 출력·로그에 설정 본문·자격 증명·주소를 남기지 않는다. | `tests/test_migrate_backup_files.py` |
