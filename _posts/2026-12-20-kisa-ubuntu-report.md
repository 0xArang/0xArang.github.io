---
title: Unix 서버 취약점 진단 보고서 — web-01 (Ubuntu 26.04.1 LTS)
date: 2026-12-20 15:00:00 +0900
categories: [공격 시나리오, SSH root 접속]
tags: [kisa, 취약점진단, 인프라진단, ubuntu, ssh, pam, suid]
pin: fales
---

공고에 적힌 "서버 취약점 진단"이 실제로 무엇을 보고 어떻게 판단하는 일인지 직접 해 보고 싶었다.

그래서 맥북에 우분투 서버를 만들고, 고객사 서버라고 생각하고 KISA 가이드 기준으로 5개 항목을 점검했다. 처음엔 칼리로 했는데 칼리는 공격용 배포판이라 실제 서버와 거리가 멀어서 서버용 우분투를 새로 설치해 다시 했다.

## 1. 개요

개인 PC에 실습용 Ubuntu 서버를 직접 구성하고, KISA 가이드의 Unix 서버 항목 중 5개를 점검했다. 점검은 확인 명령 위주로 진행했고 설정은 변경하지 않았다.

| 구분 | 내용 |
| --- | --- |
| 대상 | web-01 (Ubuntu 26.04.1 LTS, arm64) |
| 구성 | 맥북에 UTM 가상화로 설치. 기본 설치 + OpenSSH 서버만 추가 |
| 점검 방식 | 맥 터미널에서 SSH로 원격 접속 (`ssh yido@192.168.64.7`) |
| 기준 | KISA 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (2026) |
| 점검 일자 | 2026-12-19 |

- 확인 명령만 쓰고 설정은 바꾸지 않았다. (U-18에서 `chown`을 한 번 쳤지만 소유자가 이미 root라 바뀐 건 없음)
- 가이드 예시는 Redhat 기준이라, 우분투(데비안 계열)에 맞는 파일 경로로 바꿔 점검했다.

## 2. 결과 요약

5개 항목 중 양호 1개, 취약 4개다. 가장 먼저 조치할 항목은 U-01과 U-03이며, 두 항목이 겹치면 SSH 비밀번호 무차별 대입이 가능해진다.

| 항목 | 항목명 | 판정 | 한 줄 요약 |
| --- | --- | --- | --- |
| U-01 | root 계정 원격 접속 제한 | 취약 | 키로는 root 접속 가능 (`prohibit-password`) |
| U-03 | 계정 잠금 임계값 설정 | 취약 | 잠금 모듈이 없어 비밀번호 무한 시도 가능 |
| U-14 | root 홈, 패스 디렉터리 권한 및 패스 설정 | 양호 | PATH에 `.` 없음 |
| U-18 | /etc/shadow 파일 소유자 및 권한 설정 | 취약 | 권한 640 (기준 400 이하) |
| U-23 | SUID, SGID 설정 파일 점검 | 취약 | 필요 없는 `ntfs-3g`, 안 쓰는 `sudo.ws`에 root SUID |

## 3. U-01 root 계정 원격 접속 제한 (상) — 취약

**판단 기준**
- 양호: 원격 터미널 서비스를 사용하지 않거나, 사용 시 root 직접 접속을 차단한 경우
- 취약: 원격 터미널 서비스 사용 시 root 직접 접속을 허용한 경우

**점검 방법**
```bash
grep -i permitrootlogin /etc/ssh/sshd_config
ls -l /etc/ssh/sshd_config.d
sudo cat /etc/ssh/sshd_config.d/50-cloud-init.conf
sudo sshd -T | grep -i permitrootlogin
sudo passwd -S root
sudo ls -alh /root/.ssh
```

![U-01 점검 결과](/assets/kisa-ubuntu-U-01.png)

**현황**
- `PermitRootLogin`은 주석이라 기본값 `prohibit-password`가 적용됨 (`sshd -T`로 실제 값 확인)
- `50-cloud-init.conf`에 `PasswordAuthentication yes` → 일반 계정은 비밀번호로 SSH 접속 가능
- root 비밀번호는 잠김(`L`), root에 등록된 키(`authorized_keys`)는 비어 있음

**판정: 취약**

`prohibit-password`는 비밀번호로는 root 접속을 막지만 키로는 허용한다. root 직접 접속을 막은 게 아니다.

**점검자 의견**

지금은 root에 등록된 키가 없어서 바로 들어올 방법은 없다. 하지만 키 한 줄만 추가되면 바로 root로 접속할 수 있다.

**조치 방안 (권고)**

`sshd_config`에 `PermitRootLogin no`를 적고 SSH를 재시작한다.

## 4. U-03 계정 잠금 임계값 설정 (상) — 취약

**판단 기준**
- 양호: 계정 잠금 임계값이 10회 이하의 값으로 설정된 경우
- 취약: 계정 잠금 임계값이 설정되어 있지 않거나, 10회 이하의 값으로 설정되지 않은 경우

**점검 방법**
```bash
grep faillock /etc/pam.d/common-auth
grep tally /etc/pam.d/common-auth
grep deny /etc/security/faillock.conf
ls /usr/lib/aarch64-linux-gnu/security/pam_faillock.so
```

![U-03 점검 결과](/assets/kisa-ubuntu-U-03.png)

![common-auth 내용](/assets/kisa-ubuntu-U-03-common-auth.png)

**현황**
- `common-auth`에 잠금 모듈(`faillock`, `tally`)이 없음
- `faillock.conf`의 `deny`는 주석(`# deny = 3`)
- 잠금 모듈 파일 `pam_faillock.so`는 설치되어 있음

**판정: 취약**

로그인할 때 거치는 `common-auth`에 실패 횟수를 세는 단계가 없다. `faillock.conf`는 숫자만 적는 설정표라, `common-auth`에서 불러주지 않으면 적용되지 않는다.

**점검자 의견**

가이드의 데비안 예시는 `pam_tally2`인데 오래된 모듈이다. 이 서버에는 `pam_faillock`이 설치되어 있어서 이걸로 조치하면 된다.

**조치 방안 (권고)**

`common-auth`에 `pam_faillock` 줄을 추가하고, `faillock.conf`에서 `deny`를 10 이하로 설정한다. 잘못 넣으면 로그인이 막힐 수 있어서 백업 후 적용한다.

## 5. U-14 root 홈, 패스 디렉터리 권한 및 패스 설정 (상) — 양호

**판단 기준**
- 양호: PATH 환경변수에 "."이 맨 앞이나 중간에 포함되지 않은 경우
- 취약: PATH 환경변수에 "."이 맨 앞이나 중간에 포함된 경우

**점검 방법**

일반 계정과 root 계정의 PATH를 각각 확인했다. root는 `sudo -i`로 전환한 뒤 `id`, `whoami`로 root 상태임을 확인하고 점검했다.

```bash
echo $PATH
sudo -i
id; whoami
echo $PATH
exit
```

**현황**
- 일반 계정 yido: `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin`
- root: `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin`

![U-14 점검 결과](/assets/kisa-ubuntu-U-14.png)

**판정: 양호**

root와 일반 계정 yido의 PATH 모두 "."이 포함되어 있지 않다.

**점검자 의견**

PATH 앞에 `.`이 있으면 root가 명령을 칠 때 현재 폴더에 있는 같은 이름의 가짜 파일이 먼저 실행될 수 있다. 지금은 그런 위험이 없다.

## 6. U-18 /etc/shadow 파일 소유자 및 권한 설정 (상) — 취약

**판단 기준**
- 양호: /etc/shadow 파일의 소유자가 root이고, 권한이 400 이하인 경우
- 취약: 소유자가 root가 아니거나, 권한이 400 이하가 아닌 경우

**점검 방법**
```bash
id; whoami
ls -alh /etc/shadow
```

**현황**
- `/etc/shadow`: `-rw-r----- 1 root shadow` (소유자 root, 그룹 shadow, 권한 640)
- 점검 계정 yido의 그룹: adm, cdrom, sudo, dip, plugdev, users, lxd (shadow 없음)

![U-18 점검 결과](/assets/kisa-ubuntu-U-18.png)

**판정: 취약**

소유자는 root이지만 권한이 640으로 기준(400 이하)을 넘는다.

**점검자 의견**

640은 데비안 계열 기본값이다. 그룹(shadow) 읽기 권한은 비밀번호 확인 프로그램(`unix_chkpwd`)이 쓰고, yido는 shadow 그룹이 아니라 이 파일을 읽을 수 없다. 기준상 취약이지만 실제 위험은 낮다.

**조치 방안 (권고)**

`chmod 400 /etc/shadow`로 권한을 낮춘다.

## 7. U-23 SUID, SGID 설정 파일 점검 (상) — 취약

**판단 기준**
- 양호: 주요 실행 파일의 권한에 SUID와 SGID에 대한 설정이 부여되어 있지 않은 경우
- 취약: 주요 실행 파일의 권한에 SUID와 SGID에 대한 설정이 부여된 경우

**점검 방법**

가이드 원문 명령으로 root 소유 파일 중 SUID 또는 SGID가 설정된 파일을 찾았다. `-xdev` 위치 때문에 경고가 나오지만 결과에는 영향이 없다.

```bash
find / -user root -type f \( -perm -04000 -o -perm -02000 \) -xdev -exec ls -al {} \;
```

추가 확인 (실제로 사용 중인 sudo):

```bash
ls -l /usr/bin/sudo
ls -l /etc/alternatives/sudo
```

**현황**

총 21개가 검출되었다.

| 분류 | 파일 | 판단 |
| --- | --- | --- |
| 기본 필요 | passwd, su, sudo, mount, chsh, crontab 등 | 비밀번호 변경, 권한 전환 등에 필요 |
| 그룹만 실행 가능 | dbus-daemon-launch-helper | 일반 사용자는 실행 못 함 |
| **불필요** | **/usr/bin/ntfs-3g** | 윈도우 디스크(NTFS) 연결 도구. 서버에서 쓰지 않는데 root SUID에 모든 사용자가 실행 가능 |
| **불필요** | **/usr/bin/sudo.ws** | 기존 sudo. 실제로는 Rust로 만든 sudo(`/usr/lib/cargo/bin/sudo`)가 쓰이고 있어 사용되지 않음 |

`/usr/bin/sudo`는 심볼릭 링크로 `/etc/alternatives/sudo` → `/usr/lib/cargo/bin/sudo`를 가리킨다.

![U-23 점검 결과](/assets/kisa-ubuntu-U-23.png)

![sudo 링크 확인](/assets/kisa-ubuntu-U-23-sudo.png)
_`/usr/bin/sudo`가 가리키는 곳 확인_

![실제 사용 중인 sudo](/assets/kisa-ubuntu-U-23-alternatives.png)
_`/etc/alternatives/sudo`가 가리키는 실제 sudo_

**판정: 취약**

서버에서 사용하지 않는 `ntfs-3g`와, 사용되지 않는 `sudo.ws`에 root 소유 SUID가 설정되어 있고 모든 사용자가 실행할 수 있다.

**점검자 의견**

SUID 파일이 있는 것 자체가 문제는 아니다. 쓰지 않는 파일에 root SUID가 남아 있으면, 그 프로그램의 취약점이 일반 사용자가 root 권한을 얻는 경로(권한 상승)가 될 수 있다.

`ntfs-3g`는 과거 권한 상승 취약점이 여러 차례 보고된 도구다.

**조치 방안 (권고)**

사용하지 않으면 패키지를 삭제하고, 바로 삭제가 어려우면 `chmod -s`로 SUID만 제거한다.

## 8. 종합 의견

가장 큰 위험은 U-01, U-03과 SSH 비밀번호 인증 허용이 겹쳐서 생기는 공격 경로다. 항목별로는 각각의 문제지만, 이어 보면 외부에서 root까지 가는 길이 된다.

**연결된 공격 경로**
1. SSH가 켜져 있고 비밀번호 로그인이 허용된다 (`PasswordAuthentication yes`).
2. 계정 잠금이 없어 비밀번호를 횟수 제한 없이 시도할 수 있다 (U-03).
3. 일반 계정 비밀번호가 뚫리면, 그 계정이 sudo 그룹이므로 곧바로 root 권한을 얻는다.
4. 또한 root는 키 인증 접속이 허용되어 있어, root의 `authorized_keys`에 키가 추가되면 바로 root로 접속할 수 있다 (U-01).

**우선 조치 순서**

| 순서 | 항목 | 이유 |
| --- | --- | --- |
| 1 | U-03 + U-01 | 외부에서 시작하는 무차별 대입과 root 직접 접속을 막는다. 가능하면 일반 계정도 비밀번호 대신 키 인증으로 바꾼다 |
| 2 | U-23 | 쓰지 않는 root SUID 파일은 내부 권한 상승 경로가 될 수 있다. 삭제나 SUID 제거로 쉽게 없앨 수 있다 |
| 3 | U-18 | 기준 위반이지만 실제로 읽을 수 있는 사람 계정이 없어 위험이 낮다. 영향 테스트 후 조치한다 |

## 9. 진행하며 배운 점

- 가이드에는 점검 방법이 따로 없는 항목이 많았다. 조치 사례("이 파일에 이 설정을 넣어라")를 거꾸로 읽어서 점검 기준("그 설정이 이미 들어가 있나")을 만들었다.
- 가이드 예시는 Redhat 기준이라 우분투에는 없는 파일이 많았다. 같은 역할을 하는 데비안 계열 경로를 직접 찾아서 점검했다.
- U-18 점검 중 조치 명령(`chown`)을 쳤다가 멈췄다. 고객사 서버였다면 허락 없이 시스템 파일을 건드린 것이다. 진단 중에는 확인만 하는 게 원칙이라는 걸 몸으로 배웠다.
- 설정 파일에 값이 주석으로만 있으면 기본값이 적용된다. 그래서 파일만 보지 않고 실제로 적용되는 값까지 확인해야 했다.
- 항목을 하나씩 보면 각각의 문제지만, 이어서 보면 바깥에서 root까지 가는 공격 경로가 된다. 체크리스트를 채우는 것보다 결과를 공격자 입장에서 이어 보는 게 더 중요하다고 느꼈다.

**다음에 할 것**
- U-01, U-03을 실제로 조치하고 다시 점검해서 전후 비교
- 칼리에서 이 서버로 SSH 무차별 대입을 해 보고 `auth.log`에 남는 흔적 분석
- Rocky Linux(Redhat 계열)로 같은 항목을 점검해서 경로 차이 비교

## 참고

- KISA, 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」(2026)
- `man sshd`, `man pam_faillock`
- 모르는 부분은 매뉴얼과 AI의 도움을 받으며 공부했고, 명령 실행과 판정은 직접 했다
