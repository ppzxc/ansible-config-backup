# ansible-config-backup

이 저장소가 쓰는 말.

## Language

**백업 대상(Target)**:
인벤토리의 호스트 하나. 관리번호를 인벤토리 호스트명으로 쓴다. FortiGate HA 쌍은 클러스터 주소 하나가 한 대상이다.
_Avoid_: 장비, 노드

**백업 객체(Object)**:
RustFS(S3) 버킷에 저장된 설정 백업 파일 하나. 키는 장비 종류별 규칙으로 정한다.
_Avoid_: 파일(로컬 경로와 구분할 때)

**백업 버킷(Bucket)**:
RustFS의 S3 버킷. 운영 값은 공개 저장소에 쓰지 않는다.
_Avoid_: 저장소, 스토리지

**설정 해석 순서**:
`ENV > OPENBAO > INVENTORY > 기본값`. 비밀 키는 `ENV > OPENBAO`만 허용하고 인벤토리에 있으면 실패한다.
_Avoid_: 우선순위(모호함)

**응답 멤버(Responding member)**:
FortiGate 상태 API가 알려 준 실제 응답 멤버. 파일 이름의 `<멤버>` 자리에 들어간다.
_Avoid_: 노드, 호스트

**이관(Migration)**:
기존 로컬 백업 파일을 RustFS의 최종 키 배치로 옮기는 일회성 작업.
_Avoid_: 동기화
