# authelia-py

[Authelia](https://github.com/authelia/authelia)(Go)의 기능을 학습하기 위하여 **Python 3.15**로 다시 구현한 SSO 인증 포털.
코드 복사가 아닌 기능 이식이며, 메시지·데이터·DB 구조는 Python 방식(FastAPI · SQLAlchemy · Jinja2)으로 새로 설계했다.

📖 **학습 가이드**: <https://authelia-py.jinman.dev>

## 기능

| 영역 | 내용 |
|---|---|
| Forward-auth | Traefik/Caddy(`forward-auth`), NGINX(`auth-request`), Envoy(`ext-authz`) · 엔드포인트별 인증 전략(헤더 Basic / Bearer(OIDC 액세스 토큰) / 세션 쿠키) |
| 1차 인증 | 파일(YAML, argon2/bcrypt/pbkdf2/scrypt/sha2crypt) · LDAP(ldap3) · 패스키 로그인 |
| 2차 인증 | TOTP(pyotp) · WebAuthn(webauthn) · Duo Push(duo_client) |
| 접근 제어 | domain / domain_regex / `{user}`·`{group}` 플레이스홀더 / resources / methods / networks / subject, 첫 매칭 규칙 승 |
| 세션 | Redis, 권한 변경 시 ID 재발급, 비활성 타임아웃, remember-me, 다중 쿠키 도메인, 계정 선택기(한 브라우저 여러 계정 · 비밀번호 없이 전환) |
| 보안 | 브루트포스 규제(사용자/IP 단위 ban), 엔드포인트별 요청 수 제한(429), 실패 응답 균일화 + 지연 패딩, CSRF(`__Host-` double-submit, JSON API는 `application/json` 강제), open redirect 방지, 신뢰 프록시 기반 X-Forwarded-* |
| 계정 | 이메일 링크 비밀번호 재설정/취소, 비밀번호 변경, 이메일 OTC 세션 상승(elevation), 비밀번호 정책(standard/zxcvbn) |
| 알림 | SMTP(aiosmtplib) / 파일, Jinja2 HTML+텍스트 메일 |
| OIDC | 인가 코드 + PKCE, refresh_token, client_credentials, introspection, revocation, userinfo, discovery, JWKS(무중단 서명 키 교체), consent(explicit/implicit/pre-configured), PAR, `response_mode`(query/fragment/form_post), `private_key_jwt`, 커스텀 스코프·클레임 |
| 포털 | Jinja2 서버 렌더링 (로그인, 2FA, 설정, 재설정, consent) + 바닐라 JS, 한국어·영어(하단 언어 선택 / `Accept-Language`, 메일 포함) |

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
> 포털은 `session.cookies`의 도메인에 속한 호스트에서만 열린다. 예제 설정의 `localhost` 항목이
> `http://localhost:9091`을 위한 것이며(점 없는 도메인·IP는 Domain 속성 없는 호스트 전용 쿠키로 발급),
> 운영 설정에서는 지운다(`APP_ENV=production`은 `http://` 포털 주소를 거부한다).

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

### 인증 전략 (`server.endpoints.authz`)

구현(`forward-auth` / `auth-request` / `ext-authz`)마다 요청을 인증할 방법을 순서대로 지정한다.
기본값은 `HeaderAuthorization`(Basic) → `CookieSession`.

| 전략 | 요청 헤더 | 실패 응답 |
|---|---|---|
| `HeaderAuthorization` | `Authorization` | 401 + `WWW-Authenticate` |
| `HeaderProxyAuthorization` | `Proxy-Authorization` | 407 + `Proxy-Authenticate` |
| `HeaderAuthRequestProxyAuthorization` | `Proxy-Authorization` | 401 + `WWW-Authenticate` (auth-request 전용) |
| `CookieSession` | 포털 세션 쿠키 | 포털로 리다이렉트 |

- `schemes: [basic]` — 사용자명/비밀번호(1차 인증, 규제 적용)
- `schemes: [bearer]` — OIDC 액세스 토큰. 토큰에 `authelia.bearer.authz` 스코프가 있고, 대상 URL이
  토큰의 audience와 클라이언트에 등록된 audience 아래(같은 scheme·host, 경로 접두사)여야 한다.
  사용자 토큰은 그 사용자로(로그인에 2FA가 포함됐으면 two_factor), `client_credentials` 토큰은
  `oauth2:client:<id>` subject로 접근 규칙을 평가한다. 다른 서비스용 Bearer 토큰은 건드리지 않고 다음 전략으로 넘긴다.
- 헤더로 인증됐지만 정책을 충족하지 못하면 포털 리다이렉트 대신 그 전략의 챌린지(401/407)로 응답한다.

```yaml
server:
  endpoints:
    authz:
      forward-auth:
        authn_strategies:
          - name: HeaderAuthorization
            schemes: [basic, bearer]
          - name: CookieSession
```

### 요청 수 제한 (`server.endpoints.rate_limits`)

비밀번호 재설정, TOTP·Duo, 세션 상승, OIDC 토큰·userinfo·introspection·revocation·PAR, 헬스체크에
클라이언트 IP별 제한을 건다(초과 시 429 + `Retry-After`). 모든 엔드포인트에 기본값이 있으며
`buckets`로 바꾸거나 `enable: false`로 끈다. IPv6는 `ipv6_mask`(기본 /64) 단위로 묶는다.
카운터는 Redis에 있어 워커 여러 개가 같은 한도를 공유한다.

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
`/accounts`, `/accounts/{switch,remove}`,
`/reset-password/{start,finish,revoke}`, `/revoke/one-time-code`, `/consent`

**계정 선택기**: Google처럼 한 브라우저에서 로그인한 계정마다 세션을 따로 유지한다. 로그인하지 않은 상태로
`/`에 오면(또는 `/accounts`) 목록이 나오고, 세션이 살아 있는 계정은 비밀번호 없이 전환된다(활성 세션
쿠키만 바뀌므로 forward-auth는 그대로). 비활성 타임아웃·사용자 갱신·2FA 요구는 전환에도 똑같이 적용되고,
만료되었거나 로그아웃한 계정은 아이디가 채워진 로그인 폼으로 간다. `/logout`은 현재 계정만, `all=true`면 모든
계정을 로그아웃하며 목록에는 "로그아웃됨"으로 남는다(목록의 ×는 로그아웃 + 목록에서 삭제). 목록은 포털 호스트
전용 쿠키 `__Host-authelia_accounts`(최근 10개, 180일)에 `STORAGE_ENCRYPTION_KEY`에서 파생한 키로
암호화되어 담기므로, 키를 바꾸면 목록이 비워진다(세션은 유지).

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
`/api/oidc/{authorization,token,userinfo,introspection,revocation}`,
`POST /api/oidc/pushed-authorization-request` (PAR, 201)

### OIDC 호환성 옵션

- **응답 모드** — 클라이언트별 `response_modes`(기본 `[form_post, query]`, `fragment` 추가 가능).
  `form_post`는 자동 제출 HTML 폼으로 코드/에러를 POST한다. 허용되지 않은 모드는 `invalid_request`.
- **PAR (RFC 9126)** — 클라이언트 인증 후 인가 파라미터를 미리 보내고 받은 `request_uri`로 인가
  엔드포인트를 호출한다. 로그인·동의를 거쳐도 `client_id`+`request_uri`만 이어지며, 코드 발급 시 소모된다
  (재사용 → `invalid_request_uri`). `pushed_authorizations.enforce`(전체) 또는 클라이언트
  `require_pushed_authorization_requests`로 강제한다. `authelia.bearer.authz` 코드 흐름 클라이언트는 필수.
- **`private_key_jwt` (RFC 7523)** — `public_keys`(PEM, RS256/PS256/ES256)에 등록된 키로 서명한
  `client_assertion`으로 token·introspection·revocation·PAR에서 인증한다. `iss`=`sub`=client_id,
  `aud`는 issuer 또는 호출한 엔드포인트 URL, `exp` 필수(최대 1시간), `jti`는 한 번만 사용 가능.
- **커스텀 스코프·클레임** — 사용자 속성(파일 `extra_attributes` / LDAP `attributes.extra`)을
  `scopes.<이름>.claims`로 노출한다. 클레임은 userinfo에 들어가고, ID 토큰에는 클라이언트
  `claims_policy`의 `id_token`에 나열한 것만 들어간다. `custom_claims`로 클레임 이름 ↔ 속성 이름을 바꾼다.

### OIDC 서명 키 교체 (`identity_providers.oidc.jwks`)

`jwks`의 키는 모두 `/jwks.json`에 공개되고, `signing: true`(기본)인 RS256 키 중 **첫 번째**가 ID 토큰에
서명한다. `signing: false`인 키는 공개만 된다. 이미 발급된 토큰을 깨지 않으려면 세 단계로 바꾼다
(단계마다 설정 변경 후 재시작).

```yaml
jwks:
  - key_id: k2026      # ① 새 키를 공개만 한다 → ② signing을 서로 바꾼다 → ③ 이전 키를 지운다
    key: ...
    signing: false
  - key_id: k2025
    key: ...
```

1. **공개** — 새 키를 `signing: false`로 추가한다. 인스턴스가 여러 개여도 모두 새 키를 공개한 뒤에야
   그 키로 서명하므로, 롤링 재시작 중에 RP가 모르는 `kid`를 받는 일이 없다. RP의 JWKS 캐시가 갱신될 때까지 기다린다.
2. **전환** — 새 키를 `signing: true`, 이전 키를 `signing: false`로 바꾼다. 새 ID 토큰은 새 `kid`로 서명되고,
   이전 키로 서명된 토큰도 계속 검증된다.
3. **퇴역** — `lifespans.id_token`(기본 1시간)이 지난 뒤 이전 키를 지운다.

`uv run authelia-py validate-config`가 키마다 역할(`signs ID tokens` / `published only`)을 보여 준다.
`key_id`를 비우면 키의 RFC 7638 thumbprint가 쓰인다. `key_id` 중복과 같은 키의 중복 등록은 거부한다.
액세스·리프레시 토큰은 JWT가 아니라 DB에 저장된 불투명 토큰이라 키 교체의 영향을 받지 않는다.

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
uv run authelia-py storage encryption check  # 저장 데이터 암호화 키 검증
uv run authelia-py storage encryption change-key  # 암호화 키 교체(재암호화)

# 관리자 도구
uv run authelia-py access-control check-policy --url https://app.example.com/ \
    [--method GET --username john --groups admins,dev --client-id X --ip 10.0.0.1 --verbose]
uv run authelia-py storage bans list [--kind user|ip]
uv run authelia-py storage bans add user|ip <대상> [--duration 12h] [--reason "..."]
uv run authelia-py storage bans revoke user|ip <대상>
uv run authelia-py storage user totp list | delete <user> | export --output totp.yml
uv run authelia-py storage user webauthn list [--username U] | export --output webauthn.yml
uv run authelia-py storage user webauthn delete <user> --id N | --description NAME | --all
```

### 관리자 도구

- **`access-control check-policy`** — 요청(URL·메서드·IP)과 주체(사용자·그룹 또는 OAuth2 클라이언트)를
  넣으면 규칙마다 기준별 일치 여부와 최종 정책을 보여 준다. forward-auth와 같은 판정이다.
  사용자 조건이 걸린 규칙에 익명으로 걸리면 "로그인 후 재평가"(`one_factor`)로 표시한다.
  그룹은 사용자 백엔드에서 읽지 않으니 `--groups`로 직접 준다.
- **`storage bans`** — 차단 목록 조회·추가·해제. 서버 재시작 없이 바로 반영된다.
  - `list`는 자동 차단(`regulation`)과 수동 차단(`manual`)을 함께 보여 준다.
  - `add`는 사용자 또는 IP를 수동으로 막는다. `--duration`이 없으면 해제할 때까지 유지된다.
    수동 차단은 `regulation.max_retries: 0`이나 `modes` 설정과 상관없이 항상 적용된다.
  - `revoke`는 수동 차단을 끝내고, 그때까지의 실패 기록이 자동 차단에 더는 세지지 않게 한다.
- **`storage user totp` / `webauthn`** — 2FA 장치 목록·삭제·내보내기(장치를 잃어버린 사용자 처리).
  - 삭제는 확인을 묻는다(`-y`로 생략). 사용자에게 알림 메일은 보내지 않는다.
  - `totp export`는 **시크릿을 평문으로** 담는다(otpauth URI 포함). 파일은 0600으로 새로 만들고
    기존 파일은 덮어쓰지 않는다. 현재 키로 복호화되지 않는 항목이 있으면 내보내지 않는다.
  - `webauthn export`는 공개키만 담는다(비밀 없음).
- 관리 작업은 `log` 설정에 따라 WARNING 로그로 남는다(감사 기록).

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
│   ├── cli/                 # typer CLI, 정리 워커
│   └── gunicorn_conf.py     # gunicorn 설정 + 워커 클래스
├── templates/{web,email}/   # Jinja2
└── static/                  # portal.css, portal.js
migrations/                  # Alembic (async)
tests/                       # in-memory SQLite + fakeredis (MYSQL_TEST_URL이면 실제 MySQL)
e2e/                         # 실제 리버스 프록시(Traefik·NGINX) 통합 검증 (e2e/run.sh)
```

자세한 흐름과 테이블 목록은 [`docs/architecture.md`](docs/architecture.md), 개발 규약은 [`CLAUDE.md`](CLAUDE.md).

## 개발

```bash
uv run pytest
uv run ruff check .
uv run ruff format .
MYSQL_URL=sqlite+aiosqlite:///./_x.db uv run alembic revision --autogenerate -m "..."
```

### MySQL 통합 테스트

기본 테스트는 in-memory SQLite로 돈다. `MYSQL_TEST_URL`을 주면 **같은 테스트 전체**가 실제 MySQL에서
돌고, 스키마는 `create_all`이 아니라 Alembic 마이그레이션으로 만든다. MySQL에서만 의미 있는 검사
(`tests/test_mysql.py`)도 함께 실행된다.

- 마이그레이션 결과와 ORM 모델이 일치하는지 확인한다(`alembic check`와 같은 검사).
- 리비전마다 업그레이드 → 다운그레이드 → 업그레이드를 반복해 본다.
- DB 서버 시간대가 UTC가 아니어도 시각이 UTC로 저장되는지 확인한다. 테스트용 MySQL은 일부러 `+09:00`으로 띄운다.
- 바이너리 값과 utf8mb4(이모지)가 저장 후 그대로 읽히는지 확인한다.

```bash
docker compose -f docker-compose.test.yml up -d --wait     # MySQL 8.4 → 127.0.0.1:3307
MYSQL_TEST_URL=mysql+aiomysql://authelia:authelia@127.0.0.1:3307/authelia_test uv run pytest
docker compose -f docker-compose.test.yml down
```

### 리버스 프록시 통합 검증 (`e2e/`)

실제 Traefik(forward-auth)과 NGINX(auth_request) 뒤에 whoami를 두고, authelia-py를 운영 모드
(`APP_ENV=production`, MySQL + Redis, gunicorn 워커 2개)로 띄워 브라우저처럼 HTTPS로 요청한다.
`*.example.test`는 테스트 프로세스 안에서만 127.0.0.1로 풀고, 인증서는 `run.sh`가 자체 서명으로 만든다.

- 미인증 리다이렉트와 `rd` 대상 URL(비표준 포트 포함), XHR 401, Basic 헤더 인증
- 세션 쿠키 범위(`Domain=example.test`, Secure, HttpOnly). Traefik 포털에서 로그인한 세션이 NGINX에서도 통하는지
- 위조 방지: 클라이언트가 보낸 `Remote-User`/`Remote-Groups`는 프록시가 덮어쓴다. `X-Forwarded-For`/`X-Real-IP`로 네트워크 규칙을 우회할 수 없다
- 클라이언트 IP: 두 프록시 뒤에서 인증 로그에 프록시 IP나 위조 값이 아닌 실제 IP가 남는지
- 그룹 규칙(403), 로그아웃, 워커 간 세션 공유, 이메일 OTC 세션 상승 → TOTP 등록 → 2FA 도메인 접근
- OIDC: 프록시 뒤에서 issuer와 엔드포인트 URL, form_post 코드 흐름, 모든 워커의 ID 토큰을 JWKS로 검증, userinfo

```bash
e2e/run.sh            # 빌드 → 기동 → 테스트 → 정리 (Traefik :8443, NGINX :9443)
KEEP=1 e2e/run.sh     # 끝나도 스택 유지 (E2E=1 uv run pytest e2e 로 재실행)
docker compose -f e2e/docker-compose.yml down -v
```

`uv run pytest`는 `tests/`만 돌고, `e2e/`는 `E2E=1` 없이는 건너뛴다. 설정 예시로도 쓸 수 있도록
`e2e/traefik/dynamic.yml`, `e2e/nginx/nginx.conf`에 권장 프록시 설정을 두었다.

CI(`.github/workflows/ci.yml`)는 lint, SQLite 테스트, MySQL 테스트, 리버스 프록시 통합 검증, Docker 빌드를 모두 실행한다.
의존성 취약점 검사(`pip-audit`)도 함께 돌며, 새 권고가 나오면 잡을 수 있게 매주 월요일에도 실행한다.
로컬에서는 다음으로 같은 검사를 한다. 의존성 업데이트 PR은 Dependabot(`.github/dependabot.yml`)이 매주 연다.

```bash
uv export --frozen --all-extras --no-emit-project -o /tmp/req.txt && uvx pip-audit -r /tmp/req.txt --disable-pip
```

## 배포

```bash
docker build -t authelia-py .
docker run -p 9091:9091 -e CONFIG_FILE=/config/config.yml -v $PWD/config:/config \
  -e MYSQL_URL=... -e REDIS_URL=... -e STORAGE_ENCRYPTION_KEY=... authelia-py
```

컨테이너는 gunicorn + uvicorn worker(`app/entrypoints/gunicorn_conf.py`, `GUNICORN_WORKERS`)로
9091 포트에서 실행되며 `/api/health`로 헬스체크한다.
마이그레이션(`storage migrate`)과 정리 워커(`storage cleanup`)는 별도 잡으로 실행한다.

> 클라이언트 IP는 앱이 `server.trusted_proxies` 기준으로 직접 판단한다. gunicorn/uvicorn의
> `--forwarded-allow-ips`·`--proxy-headers`를 켜지 말 것 — 켜면 클라이언트가 보낸
> `X-Forwarded-For`로 IP를 위조해 규제·요청 수 제한·네트워크 규칙을 우회할 수 있다.

## 운영

### 다국어 (포털 · 메일)

포털 페이지, JSON API 오류 메시지(`detail`), 메일은 한국어 또는 영어로 나간다. 언어는 사용자가 포털 하단에서
고른 언어(쿠키 `authelia_lang`, 1년, 호스트 전용)가 우선이고, 없으면 `Accept-Language`(지원하지 않는 언어는 영어)를
따른다. 비밀번호 재설정·본인 확인 메일은 **요청한 브라우저의 언어**로 보낸다.
OAuth 프로토콜 오류(`error_description`)와 로그는 영어 그대로다.

번역은 `app/locales/<언어>/LC_MESSAGES/messages.po`(gettext)이며 기동 시 그대로 읽는다(`.mo` 컴파일 불필요).
문자열을 추가하거나 바꾼 뒤에는 카탈로그를 갱신하고 번역을 채운다. 빠진 번역은 `tests/test_i18n.py`가 잡는다.

```bash
uv run pybabel extract -F babel.cfg -k N_ -k t --no-location --sort-output --project authelia-py -o app/locales/messages.pot app
uv run pybabel update -i app/locales/messages.pot -d app/locales --no-wrap
uv run pybabel init -i app/locales/messages.pot -d app/locales -l ja --no-wrap   # 새 언어 추가
```

- 템플릿: `{{ _("Hi %(name)s,", name=x) }}` (`x`는 자동 이스케이프), 복수형은 `ngettext`
- Python: 표시 시점에 번역할 문자열은 `N_("…")`로 표시하고 `i18n.gettext`로 번역한다. 예외 메시지는
  `AutheliaError.localized()`
- `portal.js`: `t("…")` — 서버가 페이지에 번역 사전을 넣어 준다

### Redis (세션 · 요청 수 제한)

| 구성 | 설정 |
|---|---|
| 단일 서버 | `REDIS_URL=redis://:password@redis:6379/0` |
| TLS | `REDIS_URL=rediss://…` + `REDIS_TLS_CA_FILE`, (mTLS) `REDIS_TLS_CERT_FILE`·`REDIS_TLS_KEY_FILE`, `REDIS_TLS_MIN_VERSION` |
| Sentinel(HA) | `REDIS_SENTINEL_NODES=s1:26379,s2:26379,s3:26379`, `REDIS_SENTINEL_MASTER=mymaster`, (선택) `REDIS_SENTINEL_USERNAME`·`REDIS_SENTINEL_PASSWORD` |

- Sentinel 모드에서 `REDIS_URL`은 스킴(TLS 여부)·마스터 인증 정보·DB 번호만 쓰이고, 호스트는 Sentinel이
  알려 주는 마스터로 대체된다. 페일오버 시 연결이 새 마스터로 따라가고, 30초 이상 놀던 연결은 재사용 전 PING으로 확인한다.
- TLS는 Sentinel 노드 연결에도 같은 설정으로 적용된다.
- `REDIS_MAX_CONNECTIONS`(기본 100), `REDIS_CONNECT_TIMEOUT`(2초), `REDIS_SOCKET_TIMEOUT`(3초).
- `memory://`는 `APP_ENV=production`에서 부팅을 거부한다.

### 로그 (`log`)

- `format: json` — 한 줄에 JSON 객체 하나(`level`, `logger`, `message`, `timestamp`). uvicorn·gunicorn 로그도
  같은 형식으로 나온다.
- `file_path` — 파일로 기록(`keep_stdout: true`면 stdout도 유지). `%d`, `{datetime}`, `{datetime:%Y-%m-%d}`는
  프로세스 시작 시각(UTC)으로 치환된다. logrotate가 파일을 옮기면 자동으로 다시 연다(copytruncate 불필요).
  워커가 여러 개면 날짜만 쓰는 형식을 권장한다(워커마다 시작 시각이 달라 파일이 나뉠 수 있다).

### 저장 데이터 암호화 키 (`STORAGE_ENCRYPTION_KEY`)

TOTP 시크릿은 AES-256-GCM으로 암호화되어 저장된다. 키는 `STORAGE_ENCRYPTION_KEY`에서 HKDF-SHA256으로
파생하고, 암호문은 AAD(`테이블.컬럼` + 사용자명)로 자기 행에 묶여 다른 행에 복사하면 복호화되지 않는다.
키는 무작위 값을 쓴다(`uv run authelia-py crypto rand`). DB에는 키 검증값이 함께 저장되어,
**다른 키로 기동하면 워커가 시작을 거부한다**(모든 TOTP 로그인이 조용히 깨지는 것을 방지).

예전 형식(SHA-256 키, AAD 없음)으로 저장된 값은 다음 기동 때 한 트랜잭션으로 새 형식으로 다시 암호화된다.
업그레이드 전 값은 TOTP 검증에서 읽지 않으므로, 기동 시 DB에 닿지 못했다면 DB가 준비된 뒤 다시 기동한다.
업그레이드로 계정 선택기 목록 쿠키도 한 번 비워진다. `storage encryption check`가 예전 형식으로 남은 행 수를 보여 준다.

```bash
uv run authelia-py storage encryption check --verbose   # 현재 키로 모든 암호문 복호화 확인
uv run authelia-py storage encryption change-key        # 새 키 입력(프롬프트) → 한 트랜잭션으로 재암호화
```

키 교체 절차: ① 모든 인스턴스 중지 → ② `change-key` 실행(현재 키는 환경 변수에서) →
③ `STORAGE_ENCRYPTION_KEY`를 새 키로 바꿔 기동. 현재 키로 복호화되지 않는 데이터가 있으면 교체를 거부한다.
키를 바꾸면 브라우저의 계정 선택기 목록은 읽히지 않아 비워진다(다시 로그인하면 채워짐).
아직 쓰지 않은 세션 상승 코드(이메일 OTC)도 이 키로 HMAC해 저장하므로 무효가 된다(다시 요청하면 됨).

## 원본과의 차이 / 제약

- 설정 파일·DB 스키마·API 메시지는 Authelia와 호환되지 않는다 (기능 동등성 목표)
- 미구현: Prometheus 메트릭, OIDC JAR(`request` 객체)·device flow·implicit grant·`client_secret_jwt`
- `private_key_jwt` 공개키는 설정에 직접 등록한다 (클라이언트 `jwks_uri` 조회는 미지원)
- `authelia.bearer.authz` 코드 흐름 클라이언트는 원본처럼 PKCE(S256) + explicit consent + PAR(`require_pushed_authorization_requests: true`)를 모두 요구한다
- JSON API(`/api/v1`, forward-auth 제외)의 POST/PUT/PATCH/DELETE는 본문이 없어도 `Content-Type: application/json`이어야 한다(아니면 415)
- OIDC 엔드포인트는 `session.cookies` 도메인에 속한 호스트에서만 응답한다(그 외 Host는 400)
- OIDC `redirect_uris`에는 fragment와 `javascript:`·`data:` 등 브라우저 실행 스킴을 쓸 수 없다
- 메일의 폐기 링크(재설정 링크·일회용 코드)는 열면 확인 페이지가 나오고, 버튼을 눌러야 폐기된다(메일 스캐너 대비)
- 접근 로그에서 `token`·`code`·`id` 등 자격 증명이 담긴 쿼리 값은 `[REDACTED]`로 가린다
- 비밀번호 재설정 메일은 응답 후 백그라운드로 발송된다(발송 실패는 로그에만 남는다)
- 요청 수 제한은 고정 창 방식이라 창 경계에서 순간적으로 최대 2배까지 허용될 수 있다 (원본은 토큰 버킷)
- 인증 전략 `HeaderLegacy`와 `scheme_basic_cache_lifespan`은 지원하지 않는다
- Redis: Sentinel 복제본 읽기 분산(`route_by_latency`/`route_randomly`)과 최소 유휴 연결 수는 지원하지 않는다(항상 마스터 사용)
- 로그 파일 재오픈은 SIGHUP 대신 파일 이동 감지(`WatchedFileHandler`)로 동작한다
- 개발 환경에서 OIDC `jwks` 미설정 시 기동마다 임시 키를 생성한다 (재시작하면 토큰 무효)
- 포털 언어는 한국어·영어만 제공한다. 고른 언어는 브라우저 쿠키에만 저장되고 계정에는 저장되지 않는다(다른 기기에서는 다시 고른다)
- OIDC 서명 키 교체는 설정 변경 + 재시작으로 한다(실행 중 키 다시 읽기·자동 교체는 없음)
- Duo API 타임아웃은 30초 고정
