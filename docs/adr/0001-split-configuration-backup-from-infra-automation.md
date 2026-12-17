# ADR-0001: Cisco·FortiGate 설정 백업을 infra-automation에서 분리한다

- 상태: 채택
- 날짜: 2026-12-17
- 원본: infra-automation `68f1421` (`fortigate_backup`·`cisco_backup` 롤과 두 플레이북)

## 배경

infra-automation에는 Cisco IOS 스위치 러닝 컨피그 백업과 FortiGate 전체 설정 백업이 프로비저닝·에이전트·감사 롤과
함께 들어 있다. 설정 백업은 장비에서 읽어 보관하고 변경을 알리는 작은 기능인데, 백업 하나를 고쳐도 저장소 전체
검증을 돌려야 한다. `cisco_backup` 수집기는 Host Audit 스위치 점검과 공유되어 백업 변경이 점검에 미치는 영향을
따져야 한다.

## 결정

1. **분리**: 설정 백업만 `ppzxc/ansible-config-backup`(공개)로 옮긴다. `ansible-creator init playbook` 양식이며
   롤·플러그인은 인접 컬렉션 `ppzxc.configuration_backup`에 두고 FQCN으로 부른다. 이력은 새로 시작하고 첫 커밋
   메시지에 원본 `68f1421`을 남긴다.
2. **범위**: Cisco 백업(접속 해석, 직접 SSH·Telnet·비밀번호 경유지 한 단, 검증, RustFS 저장, 보관 정리)과
   FortiGate 백업(접속 해석, 상태·설정 조회, 검증, RustFS 저장, 변경 감지·알림, 보관 정리)을 옮긴다.
   공통 저장소·설정 규칙은 [ADR-0002](0002-rustfs-storage-and-settings-order.md)를 따른다.
3. **읽기 전용**: 장비로 보내는 명령은 `show running-config`와 고정 세션 준비 명령뿐이고, FortiGate는 상태·설정
   조회 API만 호출한다. 장비 설정은 바꾸지 않는다.
4. **순수 Python 핵심**: 설정 해석, 키 규칙, FortiGate 비교·직전 선택·알림 본문은 컬렉션
   `plugins/module_utils/`의 표준 라이브러리 순수 Python에 둔다. Ansible 태스크는 해석·호출·저장·정리만 한다.
5. **테스트 경계**: 순수 함수 단위 테스트와 실제 `ansible-playbook`을 돌리는 E2E를 둔다. E2E는 로컬 가짜
   OpenBao·가짜 S3·가짜 장비 HTTP 서버·가짜 알림 수신기만 쓰고 실제 장비·RustFS·OpenBao에는 닿지 않는다.
   네트워크 백업 롤은 컨트롤러에서만 API·CLI를 호출하고 대상 컨테이너에 상태를 만들지 않으므로 molecule을 두지
   않는다.
6. **의도된 이탈**: 아래 다섯 가지 차이만 병행 대조에서 인정한다. 그 밖의 차이는 결함이다.
   1. 백업 저장소를 로컬 디렉터리에서 RustFS(S3) 직접 저장으로 바꿈. 기존 로컬 절대 경로 필수 규칙은 S3
      버킷·키 필수 설정으로 대체하고, 기존 백업 파일은 전부 RustFS로 이관한다.
   2. 수집기 `--audit` 모드와 `show version` 경로 제거(Host Audit 스위치 점검은 vulnerability가 따로 가진다).
   3. `fortigate-config-change` 런북 링크가 이 저장소 런북 절을 가리킴.
   4. 로컬(인벤토리) 접속 모드 없음. 모든 대상은 OpenBao에 등록된 운영 장비다.
   5. OpenBao 읽기를 공통 컬렉션으로 뽑지 않고 vulnerability 컬렉션의 검증된 구현을 복사함(ADR-0018 6항 이탈).

## 결과

- 이 저장소만으로 네트워크 설정 백업의 코드·문서·테스트·품질 게이트를 관리한다.
- OpenBao 새 문서·정책·스키마와 RustFS 버킷·전용 키 준비는 운영 선행 작업이며 공개 저장소에 실제 값을 쓰지 않는다.
- infra-automation 삭제 순서: FortiGate 백업은 전환 뒤 지울 수 있다. `cisco_backup`은 Host Audit 스위치 점검이
  vulnerability로 옮겨 사라진 뒤에야 지운다. 그 전까지 원본에서는 백업 태스크만 동결한다.
