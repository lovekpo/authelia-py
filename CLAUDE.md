# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

authelia-py는 [Authelia](https://github.com/authelia/authelia)(Go)의 기능을 Python 3.15로 다시 구현한
SSO 인증 포털이다. 코드 복사가 아니라 **기능 이식**이며, 메시지·데이터·DB 구조는 Python 방식으로 새로 설계했다.

- 리버스 프록시(Traefik/Caddy/NGINX/Envoy)용 **forward-auth** 인가 서버
- 1차 인증(파일 YAML / LDAP), 2차 인증(TOTP · WebAuthn/패스키 · Duo Push)
- 접근 제어 규칙(domain/regex/resources/methods/networks/subject), 세션(Redis), 브루트포스 규제(user/ip 모드),
  엔드포인트별 요청 수 제한(Redis 고정 창, 429)
- 이메일 링크 비밀번호 재설정, 이메일 OTC 세션 상승(elevation), 비밀번호 변경
- OpenID Connect 1.0 / OAuth 2.0 프로바이더(인가 코드+PKCE, refresh, client_credentials,
  introspection, revocation, userinfo, discovery/JWKS, consent, PAR, response_mode query/fragment/form_post,
  `private_key_jwt`, 커스텀 스코프·클레임 정책)
- Jinja2 서버 렌더링 포털(`app/templates/web`) + 이메일 템플릿(`app/templates/email`)

## Commands

```bash
uv sync --extra dev                  # 의존성 설치 (Python 3.15 — .python-version)
uv run authelia-py serve --reload    # 로컬 실행 (:9091, /api/docs Swagger)
uv run pytest                        # 전체 테스트 (in-memory sqlite + fakeredis)
uv run pytest tests/test_authz.py::test_basic_auth   # 단일 테스트
docker compose -f docker-compose.test.yml up -d --wait   # MySQL 통합 테스트 (KST 시간대)
MYSQL_TEST_URL=mysql+aiomysql://authelia:authelia@127.0.0.1:3307/authelia_test uv run pytest
e2e/run.sh                           # Traefik·NGINX 뒤 실제 스택 통합 검증 (KEEP=1이면 유지)
uv export --frozen --all-extras --no-emit-project -o /tmp/req.txt && uvx pip-audit -r /tmp/req.txt --disable-pip   # 의존성 취약점 검사
uv run ruff check .                  # 린트 (반드시 통과)
uv run ruff format .                 # 포맷 (폭 88; E501만 100까지 허용)

uv run authelia-py validate-config   # CONFIG_FILE + env 검증 (OIDC 키별 서명/공개 역할 표시)
uv run authelia-py storage migrate   # alembic upgrade head (MYSQL_URL)
uv run authelia-py storage cleanup   # 만료 토큰/코드·오래된 인증 로그 정리 (cron 워커)
uv run authelia-py storage encryption check|change-key   # 저장 암호화 키 검증 / 교체
uv run authelia-py access-control check-policy --url https://x.example.com/ --username john --groups admins
uv run authelia-py storage bans list|add|revoke      # 자동·수동 차단 조회/추가/해제
uv run authelia-py storage user totp|webauthn list|delete|export   # 2FA 장치 관리
uv run authelia-py crypto hash       # 사용자 비밀번호 / OIDC client secret 해시
uv run authelia-py crypto rsa --output oidc.pem      # OIDC 서명키
uv run alembic revision --autogenerate -m "..."      # MySQL 없으면 MYSQL_URL=sqlite+aiosqlite:///./_x.db
docker build -t authelia-py .
```

## Architecture

`python-backend-architecture` 청사진(3-layer, async-first)과 wanted-iam 구성을 따른다.

```
entrypoints(controller) →  domain.services  →  domain.repositories  →  infrastructure(ORM)
   *RequestSchema (in)         domain *Schema        domain *Schema            ORM 모델
   *ResponseSchema (out)     ← domain *Schema      ← domain *Schema         (ORM은 여기서만)
```

- `app/infrastructure/` — `config`(pydantic-settings: env > SSM > YAML > .env), `database`(async
  SQLAlchemy, MySQL 기본), `redis`(단일/TLS/Sentinel 풀, `memory://` = fakeredis), `log`(text/json·파일),
  `exceptions`(도메인 예외 + HTTP 매핑),
  `orm_registry`(모델 자동 탐색), `crypto`(AES-GCM + HKDF·AAD, 토큰 digest), `templating`(Jinja2), `clock`
- `app/domain/<feature>/{schemas,repositories(/models),services}` — 피처:
  `user`(백엔드·해싱·정책), `regulation`, `session`, `authorization`(규칙 엔진 + forward-auth 판정),
  `authentication`(1FA 오케스트레이션), `preference`, `identity`(재설정 링크·elevation 코드),
  `notification`(SMTP/파일 + Jinja 메일), `totp`, `webauthn`, `duo`, `oidc`, `ratelimit`,
  `encryption`(저장 암호화 키 검증값·키 교체 — 암호화 컬럼 레지스트리 `ENCRYPTED_COLUMNS`)
- `app/entrypoints/api/` — `dependencies.py`(조립 루트), `session_cookie.py`(쿠키·리다이렉트),
  `rate_limit.py`(경로 → `server.endpoints.rate_limits` 매핑 ASGI 미들웨어),
  `health.py`, `v1/{router,endpoints,schemas}`(JSON API, `/api/v1`), `oidc/`(OIDC 엔드포인트)
- `app/entrypoints/web/` — Jinja2 포털 페이지(`router.py`), CSRF(`rendering.py`)
- `app/entrypoints/cli/` — typer CLI(`main.py`, 조립 루트), 정리 워커(`cleanup.py`)
- `app/entrypoints/gunicorn_conf.py` — 컨테이너 실행 설정. uvicorn의 proxy_headers를 끈 워커 사용

### 핵심 흐름

- **forward-auth** (`v1/endpoints/authz.py`): 대상 URL(X-Forwarded-* / X-Original-URL / Envoy 경로) →
  `server.endpoints.authz.<구현>.authn_strategies` 순서대로 인증(헤더 Basic / Bearer(OIDC 액세스 토큰,
  `authelia.bearer.authz` 스코프 + audience) / 세션 쿠키) → `AuthzService.decide`(규칙 정책 × 인증 레벨) →
  200(+Remote-* 헤더) / 302·303·401(포털로) / 헤더 전략이면 401·407 챌린지 / 403.
- **규칙 엔진** (`authorization/services/authorizer.py`): 첫 매칭 규칙 승. 익명 사용자에게 subject
  기반 규칙(또는 `{user}`/`{group}` 플레이스홀더)이 걸리면 `one_factor`를 반환해 로그인을 먼저 요구.
- **세션** (`session/services/session_service.py`): Redis에 세션 ID의 SHA-256 digest 키로 저장.
  권한 변경(1FA/2FA)마다 ID 재발급(fixation 방지), 비활성 타임아웃, remember-me, 사용자 정보 주기 갱신.
- **규제** (`regulation/services/regulation_service.py`): `modes`(user/ip)별로 최근 `max_retries`번이 모두
  실패이고 `find_time` 내면 `ban_time` 동안 차단. 실패 응답은 사유와 무관하게 동일(401) + 최소 지연 패딩.
  관리자 수동 차단(`regulation_bans`)은 설정과 무관하게 항상 적용되고, 해제(`regulation_resets`)는
  그 시각까지의 실패를 자동 차단 계산에서 뺀다.
- **요청 수 제한** (`ratelimit/`, `entrypoints/api/rate_limit.py`): 클라이언트 IP별 Redis 고정 창. 거절된 요청과
  면제 응답(예: OIDC 토큰 200)은 카운트를 돌려준다. Redis 장애 시 허용(fail-open). 테스트는 conftest가 매번 초기화.
- **계정 선택기** (`session/services/account_chooser.py`): 계정마다 서버 세션을 따로 두고, 목록은 포털 호스트 전용
  암호화 쿠키(`__Host-authelia_accounts`)에 `(username, display_name, session_id)`로 담는다. 갱신 지점은
  `write_session_cookie` 하나(세션 ID 재발급마다 목록도 새 ID로) — 세션 쿠키를 내주는 새 코드도 반드시 이걸 쓴다.
  전환은 살아 있는 세션의 재활성화일 뿐이라 `load`(도메인·비활성)·사용자명 일치·사용자 갱신·2FA 판정을 그대로 거친다.
- **elevation** (`identity/services/elevation_service.py`): 2FA 장치 등록/삭제·비밀번호 변경 전
  이메일 OTC로 세션 상승. 엔드포인트는 `ElevatedSession` 의존성으로 강제.
- **OIDC 인가** (`oidc/services/authorize_service.py`): PAR 요청은 `oauth2_tokens`(kind `par`)에 저장하고
  로그인·동의 재개 시 `client_id`+`request_uri`만 이어 받아 코드 발급 때 소모한다. 재인증 시각 `auth_after`는
  HMAC 서명값이라 위조해도 `prompt=login`/`max_age`를 건너뛸 수 없다. 응답 전달(query/fragment/form_post)은
  `entrypoints/api/oidc/responses.py`. 클라이언트 인증은 `client_auth.py`(basic/post/none/`private_key_jwt`,
  assertion `jti`는 kind `assertion` 토큰으로 1회만 허용), 클레임은 `claims.py`(커스텀 스코프·`claims_policy`).

### 규약 / 주의점

- 어노테이션은 PEP 649 지연 평가(3.14+ 기본)라 `from __future__ import annotations`를 쓰지 않는다. CLI처럼 시작 비용이
  중요한 모듈은 함수 안 임포트 대신 모듈 상단 `lazy import`/`lazy from … import`(PEP 810)를 쓴다. 단 테스트가
  교체하는 모듈 속성(`database.engine`·`AsyncSessionFactory`)은 이름이 첫 사용 때 고정되므로
  `lazy import app.infrastructure.database as database`로 받아 속성으로 접근한다.
- ORM 모델은 `domain/{feature}/repositories/models/` — `orm_registry`가 자동 import. 새 모델은 Alembic 리비전 필수.
- 레포지토리가 트랜잭션을 소유(commit/rollback)하고 DB 오류는 `StorageError`로 변환. 서비스·엔드포인트는
  `AsyncSession`/`SQLAlchemyError`를 모른다. 계층 규칙은 `tests/test_architecture.py`가 강제.
- 엔드포인트는 파싱 → 서비스 호출 → `*ResponseSchema` 반환. 에러는 `infrastructure/exceptions.py`
  예외로 raise. forward-auth/OIDC/HTML 페이지는 자체 응답 규격이라 로컬에서 변환한다.
- 인증 실패 사유(미존재/불일치/차단/비활성)는 응답으로 구분하지 않는다 — 로그에만.
- X-Forwarded-* 헤더는 `server.trusted_proxies` 피어에서 온 경우에만 신뢰(`dependencies.client_ip`).
  uvicorn/gunicorn의 proxy headers·`--forwarded-allow-ips`는 켜지 않는다(IP 위조 경로).
- 새 암호화 컬럼은 `encryption_repository.ENCRYPTED_COLUMNS`에 `(모델, 컬럼, 행 키 속성)`으로 등록하고
  (테스트가 LargeBinary 컬럼과 대조), 읽고 쓸 때 `crypto.column_aad("테이블.컬럼", 행 키)`를 AAD로 넘긴다.
  기동 시 `STORAGE_ENCRYPTION_KEY`가 DB 검증값과 다르면 시작을 거부하고, 예전 형식 값은 그때 v1로 다시 암호화한다.
  `allow_legacy=True`는 키 확인·교체·업그레이드 경로에서만 쓴다(서비스 경로가 읽으면 AAD 결합이 무의미해짐).
- HTML 폼 POST는 double-submit CSRF(`web/rendering.py`). HTTPS에서는 쿠키 이름이 `__Host-authelia_csrf`라
  보호 대상 앱(형제 서브도메인)이 상위 도메인 쿠키로 토큰을 심을 수 없다. JSON API(`/api/v1`, authz 제외)의
  POST/PUT/PATCH/DELETE는 본문이 없어도 `Content-Type: application/json`이어야 한다(`json_only.py`, 415).
  CORS preflight가 CSRF 방어선이므로 `/api/v1`에 CORS를 열지 않는다.
- 리다이렉트 대상은 `CookieResolver.is_safe_redirection`만 쓴다. 호스트는 LDH 문자만 허용하고 `\`·공백·제어문자는
  거부한다(브라우저와 `urlsplit`의 해석 차이로 open redirect가 생김).
- OIDC issuer는 쿠키 도메인 설정에서만 나온다. 설정에 없는 Host는 400(Host 헤더로 issuer/assertion `aud`를
  고르지 못하게).
- 이메일 링크(재설정 폐기, OTC 폐기)는 GET에서 상태를 바꾸지 않는다. GET은 확인 페이지, 실제 동작은 CSRF 보호
  POST(메일 보안 스캐너가 링크를 미리 열어도 폐기되지 않게).
- 접근 로그(`uvicorn.access`)는 `log.RedactQueryFilter`가 `token`·`id`·`code` 등 쿼리 값을 가린다. 새 엔드포인트가
  자격 증명을 쿼리로 받으면 `_SENSITIVE_QUERY`에 파라미터 이름을 추가한다.
- 계정 존재 여부가 응답 시간으로 드러나는 흐름(비밀번호 재설정 시작)은 메일을 백그라운드로 보내고 최소 시간을 맞춘다.
  테스트는 conftest가 인라인 발송·패딩 0으로 바꾼다.
- 사용자에게 보이는 문자열은 모두 번역 대상이다(`infrastructure/i18n.py`, 카탈로그 `app/locales/ko/…/messages.po`).
  템플릿은 `{{ _("…") }}`, 예외 메시지·상수는 `N_("…")`로 표시하고 응답 시 `exc.localized()`/`gettext`로 번역,
  `portal.js`는 `t("…")`. 문자열을 바꾸면 README "다국어"의 `pybabel extract/update`를 돌리고 ko 번역을 채운다
  (`tests/test_i18n.py`가 누락·placeholder 불일치를 잡는다). 로그와 OAuth `error_description`은 영어 그대로 둔다.
  언어는 `LocaleMiddleware`가 쿠키 `authelia_lang`(하단 선택, `POST /language`) → `Accept-Language` 순으로 정한다.
  `POST /language`의 복귀 경로는 같은 호스트의 경로만 허용한다(`router._local_path`).
- OIDC 서명 키는 `jwks`의 `signing: true` RS256 키 중 첫 번째. 교체는 공개(`signing: false`) → 전환 → 퇴역 순서
  (`oidc/services/keys.py` docstring). 키 매니저는 설정 객체별로 캐시된다(`oidc/dependencies.get_key_manager`).
- MySQL DATETIME은 초 단위로 반올림해 저장한다. "이 시각 이후" 비교는 같은 초를 배제하는 `>`로 쓰고,
  테스트에서 만료 시각을 `now` 근처로 잡지 않는다.
- MySQL 전용 SQL이 필요하면 SQLite 번역은 `tests/sqlite_compat.py`에만 추가(앱 코드 dialect 분기 금지).
- DB 시각은 앱이 naive UTC(`clock.utcnow`)로 넣는다. `server_default=func.now()`만 쓰면 MySQL 서버
  시간대(KST 등)를 따라가므로 `default=utcnow`(갱신은 `onupdate=utcnow`)를 함께 둔다(`tests/test_models.py`).
- 프록시 헤더·리다이렉트·쿠키·forward-auth 변경은 `e2e/run.sh`로도 확인한다. ASGI 테스트는 실제 프록시가
  덧붙이거나 지우는 헤더(포트가 붙은 Host, 위조 X-Forwarded-For 제거 등)를 재현하지 못한다.
- DB/드라이버 관련 변경은 MySQL 통합 테스트(`MYSQL_TEST_URL`)로도 확인한다. SQLite로는 드라이버
  버그·시간대·collation·DDL 차이가 안 보인다.

## 작업 규칙

- 새 기능/수정 후 `uv run pytest`와 `uv run ruff check .`를 통과시키고 `uv run ruff format .`으로 포맷한다.
- 설정 필드를 바꾸면 `config.example.yml`, `.env.example`, `README.md`를 함께 갱신한다.
- 커밋·푸시는 사용자가 요청할 때만 한다.
