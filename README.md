# authelia-py

[Authelia](https://github.com/authelia/authelia)(Go)의 기능을 **Python 3.14**로 다시 구현한 SSO 인증 포털.
코드 복사가 아닌 기능 이식이며, 메시지·데이터·DB 구조는 Python 방식(FastAPI · SQLAlchemy · Jinja2)으로 새로 설계했다.

## 기능

| 영역 | 내용 |
|---|---|
| Forward-auth | Traefik/Caddy(`forward-auth`), NGINX(`auth-request`), Envoy(`ext-authz`) · `Proxy-Authorization: Basic` |
| 1차 인증 | 파일(YAML, argon2/bcrypt/pbkdf2/scrypt) · LDAP(ldap3) · 패스키 로그인 |
| 2차 인증 | TOTP(pyotp) · WebAuthn(webauthn) · Duo Push(duo_client) |
| 접근 제어 | domain / domain_regex / `{user}`·`{group}` 플레이스홀더 / resources / methods / networks / subject, 첫 매칭 규칙 승 |
| 세션 | Redis, 권한 변경 시 ID 재발급, 비활성 타임아웃, remember-me, 다중 쿠키 도메인 |
| 보안 | 브루트포스 규제(ban), 실패 응답 균일화 + 지연 패딩, CSRF(double-submit), 신뢰 프록시 기반 X-Forwarded-* |
| 계정 | 이메일 링크 비밀번호 재설정/취소, 비밀번호 변경, 이메일 OTC 세션 상승(elevation), 비밀번호 정책(standard/zxcvbn) |
| 알림 | SMTP(aiosmtplib) / 파일, Jinja2 HTML+텍스트 메일 |
| OIDC | 인가 코드 + PKCE, refresh_token, client_credentials, introspection, revocation, userinfo, discovery, JWKS, consent(explicit/implicit/pre-configured) |
| 포털 | Jinja2 서버 렌더링 (로그인, 2FA, 설정, 재설정, consent) + 바닐라 JS |

## 빠른 시작

```bash
uv sync --extra dev
cp config.example.yml config.yml
cp users_database.example.yml users_database.yml   # john / password
cp .env.example .env

# 로컬: SQLite + 인메모리 Redis
export MYSQL_URL=sqlite+aiosqlite:///./authelia.db REDIS_URL=memory://
uv run authelia-py storage migrate
uv run authelia-py serve --reload            # http://localhost:9091, Swagger: /api/docs
```

> `memory://`는 단일 프로세스 개발 전용이다. 운영은 반드시 Redis와 MySQL을 쓴다.

## 설정

우선순위: **env > SSM Parameter Store > YAML(`CONFIG_FILE`) > .env > 기본값**.

- 인프라 값(`MYSQL_URL`, `REDIS_URL`, `STORAGE_ENCRYPTION_KEY`, `OIDC_HMAC_SECRET`, `SENTRY_DSN`)은 env/SSM — `.env.example` 참고
- 기능 설정은 YAML — `config.example.yml` 참고 (Authelia `configuration.yml`과 유사하지만 바이트 호환은 아님)
- 중첩 키는 `__`로 env 오버라이드: `SESSION__INACTIVITY=10m`, `NOTIFIER__SMTP__PASSWORD=...`
- 기간 값: `90`, `5m`, `1h30m`, `2d`, `1w`, `1M`(월), `1y`
- `APP_ENV=production`이면 `STORAGE_ENCRYPTION_KEY`, `session.cookies`, (OIDC 사용 시) `OIDC_HMAC_SECRET`·`jwks`가 없을 때 부팅을 거부한다

```bash
uv run authelia-py validate-config
```

## 리버스 프록시 연동

| 프록시 | 엔드포인트 | 미인증 시 |
|---|---|---|
| Traefik / Caddy | `GET /api/v1/authz/forward-auth` (X-Forwarded-Host/Uri/Proto/Method) | 302/303 → 포털, XHR은 401 |
| NGINX `auth_request` | `GET /api/v1/authz/auth-request` (X-Original-URL/Method) | 401 + `Location` |
| Envoy ext_authz | `/api/v1/authz/ext-authz/{path}` | 302/303 → 포털 |

허용 시 `Remote-User`, `Remote-Groups`, `Remote-Name`, `Remote-Email` 헤더를 반환한다.
X-Forwarded-*는 `server.trusted_proxies` 대역 피어에서 온 경우에만 신뢰한다.

Traefik 예:

```yaml
http:
  middlewares:
    authelia:
      forwardAuth:
        address: http://authelia-py:9091/api/v1/authz/forward-auth
        trustForwardHeader: true
        authResponseHeaders: [Remote-User, Remote-Groups, Remote-Name, Remote-Email]
```

## 엔드포인트

**포털(HTML)**: `/`, `/login`, `/2fa`, `/authenticated`, `/logout`, `/settings`,
`/reset-password/{start,finish,revoke}`, `/revoke/one-time-code`, `/consent`

**JSON API (`/api/v1`)**

| 경로 | 설명 |
|---|---|
| `GET /state`, `GET /configuration`, `GET /configuration/password-policy` | 세션 상태 · 포털 설정 |
| `POST /checks/safe-redirection` | 리다이렉트 대상 검증 |
| `POST /firstfactor`, `POST /logout` | 1차 인증 · 로그아웃 |
| `GET/POST /firstfactor/passkey` | 패스키 로그인 (챌린지 발급 · 검증) |
| `/secondfactor/totp`, `/secondfactor/webauthn/*`, `/secondfactor/duo*` | 2FA 등록 · 인증 · 삭제 |
| `GET /user/info`, `POST /user/info/2fa_method` | 사용자 정보 · 선호 2FA |
| `GET/POST/PUT/DELETE /user/session/elevation` | 세션 상승(이메일 OTC) |
| `POST /reset-password/identity/start`, `POST/DELETE /reset-password` | 비밀번호 재설정 |
| `POST /change-password` | 비밀번호 변경 (elevation 필요) |
| `/authz/*` | forward-auth (위 표) |

**OIDC**: `/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server`, `/jwks.json`,
`/api/oidc/{authorization,token,userinfo,introspection,revocation}`

**헬스체크**: `/health`, `/api/health` (DB · Redis · 인증 백엔드, 하나라도 실패하면 503)

## CLI

```bash
uv run authelia-py serve [--host --port --reload]
uv run authelia-py validate-config
uv run authelia-py crypto hash               # 사용자 비밀번호 / OIDC client secret 해시
uv run authelia-py crypto rand --length 64   # 시크릿 생성
uv run authelia-py crypto rsa --output oidc.pem
uv run authelia-py storage migrate           # alembic upgrade head
uv run authelia-py storage cleanup           # 만료 토큰·코드, 오래된 인증 로그 정리 (cron)
```

## 구조

```
app/
├── main.py                  # create_app() + lifespan
├── infrastructure/          # config, database, redis, exceptions, crypto, templating
├── domain/<feature>/        # schemas / repositories(/models) / services
│   user · regulation · session · authorization · authentication · preference
│   identity · notification · totp · webauthn · duo · oidc
├── entrypoints/
│   ├── api/                 # dependencies(조립 루트), health, v1/, oidc/
│   ├── web/                 # Jinja2 포털 라우터 + CSRF
│   └── cli/                 # typer CLI, 정리 워커
├── templates/{web,email}/   # Jinja2
└── static/                  # portal.css, portal.js
migrations/                  # Alembic (async)
tests/                       # in-memory SQLite + fakeredis
```

자세한 흐름과 테이블 목록은 [`docs/architecture.md`](docs/architecture.md), 개발 규약은 [`CLAUDE.md`](CLAUDE.md).

## 개발

```bash
uv run pytest
uv run ruff check .
uv run ruff format .
MYSQL_URL=sqlite+aiosqlite:///./_x.db uv run alembic revision --autogenerate -m "..."
```

## 배포

```bash
docker build -t authelia-py .
docker run -p 9091:9091 -e CONFIG_FILE=/config/config.yml -v $PWD/config:/config \
  -e MYSQL_URL=... -e REDIS_URL=... -e STORAGE_ENCRYPTION_KEY=... authelia-py
```

컨테이너는 gunicorn + uvicorn worker로 9091 포트에서 실행되며 `/api/health`로 헬스체크한다.
마이그레이션(`storage migrate`)과 정리 워커(`storage cleanup`)는 별도 잡으로 실행한다.

## 원본과의 차이 / 제약

- 설정 파일·DB 스키마·API 메시지는 Authelia와 호환되지 않는다 (기능 동등성 목표)
- 미구현: 다국어(i18n), Prometheus 메트릭, sha512crypt 해시, OIDC 동적 클라이언트 등록·PAR·device flow
- 개발 환경에서 OIDC `jwks` 미설정 시 기동마다 임시 키를 생성한다 (재시작하면 토큰 무효)
- Duo API 타임아웃은 30초 고정
