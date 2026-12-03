# 계정 선택기(Account Chooser) 설계

## 의도
Google처럼 한 브라우저에서 로그인했던 계정들을 포털 로그인 화면에 목록으로 보여 주고, 세션이 살아 있는
계정은 비밀번호 없이 바로 전환한다. 만료·로그아웃된 계정은 아이디를 채운 로그인 폼으로 보낸다.

## 목표 / 비목표 / 반목표
- 목표: 여러 계정 세션 동시 유지, 원클릭 전환, 계정 추가, 이 계정만/모두 로그아웃, 목록에서 제거.
- 비목표: OIDC `prompt=select_account` 연동, 운영자 on/off 설정(후속).
- 반목표: 전환이 인증 강도를 낮추면 실패다. 이미 인증된 서버 세션만 재사용하고, 2FA 요구·비활성
  타임아웃·사용자 갱신(비활성/삭제 사용자 차단)은 기존 규칙 그대로 적용한다. 목록에 아이디가 평문으로
  남으면 안 된다.

## 접근 (선택: 1)
1. **세션 여러 개 유지 (선택)** — 계정마다 서버 세션을 살려 두고 활성 세션 쿠키만 바꾼다.
2. 아이디만 기억 — 항상 비밀번호 재입력. "바로 로그인"이 아니라 제외.

## 설계
- 활성 세션은 기존 `authelia_session` 쿠키 하나 그대로(forward-auth 무변경).
- 계정 목록 쿠키 `__Host-authelia_accounts`(HTTP 개발 환경은 `authelia_accounts`): 포털 호스트 전용
  (Domain 없음 → 보호 대상 앱에 전송되지 않음), HttpOnly, SameSite=Lax, 180일. 값은
  `[(username, display_name, session_id)]`(최근 사용 순, 최대 10개)을 AES-GCM으로 암호화
  (키: `STORAGE_ENCRYPTION_KEY`에서 용도 분리 파생). 복호화 실패 = 빈 목록.
- `write_session_cookie`가 단일 갱신 지점: 인증된 세션을 쿠키로 내줄 때마다(1FA·2FA·패스키, 세션 ID
  재발급 포함) 목록의 해당 계정 항목을 새 ID로 갱신하고 맨 앞으로 옮긴다.
- 다른 사용자로 로그인해도 기존 세션은 Redis에 남는다(`mark_first_factor`가 이미 새 세션을 만듦).
- `GET /`: 익명이고 목록이 있으면 선택기, `?other=1`이면 (로그인 상태여도) 로그인 폼(`u`로 아이디 채움).
  `GET /accounts`: 로그인 상태에서도 선택기(현재 계정 표시).
- `POST /accounts/switch`(CSRF): 항목의 세션을 `load`(도메인·비활성 검사) → 사용자명 일치 확인 →
  사용자 갱신·touch → 세션 쿠키 교체 → 기존 index와 같은 리다이렉트(2FA 필요 시 `/2fa`).
  세션이 죽었으면 항목을 로그아웃 상태로 표시하고 `/?other=1&u=…`로.
- `POST /accounts/remove`(CSRF): 그 계정 세션 파기 + 목록에서 제거(활성이면 세션 쿠키도 삭제).
- `POST /logout`: 기본은 현재 계정만(목록엔 로그아웃 상태로 남음), `all=1`이면 목록의 모든 세션 파기.
- 도메인: `session/schemas/account.py`, `session/services/account_chooser.py`(코덱 + 선택지 계산 + 전환).

## 빌더 재량
템플릿 마크업·CSS, 번역 문구.
