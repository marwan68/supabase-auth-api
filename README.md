# Supabase Auth API

A FastAPI service for email and password authentication. Supabase stores accounts, validates passwords and issues tokens. The API verifies the caller with Supabase before returning a profile, opening a dashboard or ending a session.

## Quick start

Use **Python 3.11 or newer** and a Supabase project with the email provider enabled. The project was tested on Python 3.12. Run these commands from the repository root after cloning or extracting the project.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
```

In Windows PowerShell, activate with `.\.venv\Scripts\Activate.ps1` and copy the template with `Copy-Item .env.example .env`.

### Connect Supabase

- **Hosted project** — Create a free project in the [Supabase dashboard](https://supabase.com/dashboard). Open **Connect** for the Project URL and **Settings → API Keys** for the publishable key or legacy `anon` key. Leave email confirmation enabled and use a mailbox you can access. Confirm the signup email before logging in.
- **Local project** — With Docker and the [Supabase CLI](https://supabase.com/docs/guides/local-development) installed, run `supabase init` once in a separate development folder, then `supabase start`. Use the API URL and publishable or anon key printed by `supabase status`. For the default local stack the URL is `http://127.0.0.1:54321`.

Edit the three values in `.env`. Use the base URL without `/auth/v1`.

```dotenv
SUPABASE_URL=https://your-project-ref.supabase.co
SUPABASE_KEY=your_anon_or_publishable_key
PORT=8000
```

Keep `.env` private. Only `.env.example` belongs in Git. Never use a `service_role` or `sb_secret_` key. Environment variables already set in the shell take precedence over `.env`.

### Start the server

```bash
python main.py
```

The server checks the Supabase Auth settings endpoint at startup. Open [Swagger UI](http://localhost:8000/docs) or the [OpenAPI schema](http://localhost:8000/openapi.json). If you changed `PORT`, use that number in the URLs.

## API reference

Send JSON with `Content-Type: application/json` for signup and login. For locked routes send `Authorization: Bearer <access_token>`.

| Method | Path | Bearer token | Success | Result |
| --- | --- | --- | --- | --- |
| POST | `/auth/signup` | No | 201 | New user's `id`, `email` and `created_at` |
| POST | `/auth/login` | No | 200 | `access_token` and `refresh_token` |
| POST | `/auth/logout` | Yes | 204 | Ends the calling session, empty response |
| GET | `/protected/profile` | Yes | 200 | Verified user's ID, email and creation date |
| GET | `/protected/dashboard` | Yes | 200 | Welcome message and verified user ID |
| GET | `/public/info` | No | 200 | Public welcome message |

All expected errors use a JSON `error` field. Missing or blank credentials return `400`. Login failures return `401` with `Invalid login credentials`. A missing or malformed bearer header returns `401` with `Access token required`. A rejected token returns `401` with `Invalid or expired token`. Supabase rate limits return `429` and a provider outage returns `503`.

## Try the flow in Swagger

1. Expand **POST /auth/signup**, select **Try it out**, enter your email and a unique test password, then select **Execute**. Expect `201`. Complete email confirmation if enabled.
2. Run **POST /auth/login** with the same JSON. Copy just the `access_token` value without the quotes.
3. Before authorizing, execute **GET /protected/profile** and check for `401`.
4. Select **Authorize**, paste the token and click **Authorize → Close**. Swagger supplies the `Bearer` prefix. Execute the profile and dashboard requests again. Both should return `200` for your user.
5. Execute **POST /auth/logout**. Expect `204`. Then clear the token in Swagger using **Authorize → Logout**. This button only clears Swagger's copy.

![Swagger UI showing all six routes and a padlock on logout, profile and dashboard](docs/swagger.png)

### Check from a terminal

With the server running, try the public route and the missing-token case.

```bash
curl -i http://localhost:8000/public/info
curl -i http://localhost:8000/protected/profile
```

In Bash, paste a fresh access token at the hidden prompt. Keep tokens out of screenshots, source files and shared terminal logs.

```bash
read -rs -p "Access token: " TOKEN && echo
curl -i http://localhost:8000/protected/profile -H "Authorization: Bearer $TOKEN"
curl -i -X POST http://localhost:8000/auth/logout -H "Authorization: Bearer $TOKEN"
unset TOKEN
```

## Verification and logout

`require_session` in [api.py](api.py) rejects missing, repeated or malformed authorization headers. It calls `client.auth.get_user(token)` on each protected request. FastAPI only calls the route after verification. The profile response model filters out unrelated account metadata.

[provider.py](provider.py) creates a separate SDK client for each request with session persistence and automatic refresh disabled. Logout uses the SDK's `auth.admin.sign_out(token, scope="local")` to pass the verified caller's JWT explicitly. Despite its name, this call uses the user's token and a public project key. It signs out just that session.

In a local Supabase Auth v2.180.0 test, the profile returned `401` after logout, the old refresh token was rejected, and a second session still returned `200`. A different service that only checks the JWT signature and expiry may accept the same access token until it expires. Clients should discard both tokens after logout.

## Run the tests

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

The automated suite replaces the SDK with a test double and runs without an account or `.env`. It covers request validation, status codes, token extraction, provider failures, logout scope and OpenAPI security. Use the Swagger steps above to check a real Supabase connection.
