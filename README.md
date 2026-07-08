# Laravel JWT Authentication with Access & Refresh Tokens

This project is a stateless authentication system built on Laravel using the `tymon/jwt-auth` package, extended to support secure, stateful refresh tokens with token rotation, family-based reuse detection, and global revocation.

---

## Technical Choices & Architecture

### 1. Sanctum vs. JWT (Tymon JWT)
*   **Decision:** JWT (`tymon/jwt-auth`) was selected for this project.
*   **Reasoning:** 
    *   **Stateless Scaling:** JWTs store authentication state (user claims, metadata) directly in the token payload. This avoids database lookups for standard API requests, allowing the system to scale horizontally across multiple servers without session synchronization.
    *   **Laravel Sanctum Limits:** By default, Laravel Sanctum uses stateful database-backed personal access tokens, requiring a query to the `personal_access_tokens` table on every single request. While it is lightweight, it is not truly stateless and does not fit the OAuth2-like architecture required for this assessment.
    *   **Standard Compliance:** JWT provides a robust framework for claims (e.g., custom scopes, expiration timestamps, and issuer details) that aligns perfectly with standard SPA and mobile backend architectures.

### 2. Refresh Token Rotation & Reuse Detection
*   **Decision:** Refresh tokens are **rotated** on every refresh request, and they are protected by **Token Family Reuse Detection**.
*   **Reasoning:**
    *   **Security of Rotation:** When a client exchanges a refresh token for a new access token, a brand-new refresh token is generated, and the old one is marked as used. This limits the lifespan of any single refresh token and prevents a stolen refresh token from being used indefinitely.
    *   **Token Families:** At initial login, a unique `token_family_id` (UUID) is assigned to the refresh token chain. Subsequent rotations carry over the same `token_family_id`.
    *   **Replay Attack Prevention:** If the server detects a request using an *already used* refresh token (indicated by `is_used = true` in the DB), it assumes a replay attack or a token breach. In response, the server automatically **revokes the entire token family** (setting `is_revoked = true` on all tokens sharing that `token_family_id`). This immediately locks out both the legitimate client and the attacker, forcing a new login.
    *   **Stateless Invalidation:** The access token carries the `family` ID claim. The custom middleware checks the database to verify if the token family is active. If the family is revoked (via logout or reuse detection), the access token is rejected instantly (returning `401 token_invalid`), bypassing the usual stateless nature of JWT to enforce instant session termination.

---

## Local Setup Instructions

### Prerequisites
*   PHP >= 8.3
*   Composer >= 2.x
*   MySQL server running (recommended) or SQLite enabled in PHP

### Setup Steps
1.  **Clone / Unzip the project** into your directory.
2.  **Install dependencies:**
    ```bash
    composer install
    ```
3.  **Configure environment file:**
    Duplicate `.env.example` as `.env` and configure your database settings.
    For MySQL:
    ```ini
    DB_CONNECTION=mysql
    DB_HOST=127.0.0.1
    DB_PORT=3306
    DB_DATABASE=authentication
    DB_USERNAME=root
    DB_PASSWORD=your_mysql_password
    ```
    For SQLite (Alternative):
    ```ini
    DB_CONNECTION=sqlite
    # Delete or comment out other DB_* configuration lines
    ```
4.  **Generate application key:**
    ```bash
    php artisan key:generate
    ```
5.  **Generate JWT Secret Key:**
    ```bash
    php artisan jwt:secret
    ```
6.  **Run Migrations:**
    Ensure your database is created/running, then run:
    ```bash
    php artisan migrate
    ```
7.  **Run Tests (Optional):**
    Ensure everything is configured and functioning correctly:
    ```bash
    php artisan test
    ```

---

## Running the API & Verification

### Method 1: Automatic Verification Script (Recommended)
We have included a complete, cross-platform PHP CLI script to verify the entire flow automatically.

1.  Start the Laravel local development server:
    ```bash
    php artisan serve
    ```
2.  In a separate terminal, execute the verification script:
    ```bash
    php test_auth.php
    ```
3.  The script will output logs showing the step-by-step verification of:
    *   `/api/register`
    *   `/api/login` (returns access and refresh tokens)
    *   `/api/me` (success with valid access token)
    *   `/api/refresh` (rotates refresh token and returns new pair)
    *   `/api/me` (success with new access token)
    *   `/api/logout` (revokes both current access token and refresh token family)
    *   Verify old and new access tokens are now rejected (status 401)
    *   Verify refresh token reuse detection (attempting to use an old refresh token twice triggers family invalidation)

### Method 2: Manual Verification using curl
If you prefer running manual commands, start `php artisan serve` and execute the following cURL commands sequentially:

#### 1. Register User
```bash
curl -X POST http://127.0.0.1:8000/api/register \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -d '{"name": "Jane Doe", "email": "jane@example.com", "password": "password123"}'
```

#### 2. Login
```bash
curl -X POST http://127.0.0.1:8000/api/login \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -d '{"email": "jane@example.com", "password": "password123"}'
```
*Note down the returned `access_token` and `refresh_token` from this response.*

#### 3. Access User Profile (me)
```bash
curl -X GET http://127.0.0.1:8000/api/me \
  -H "Accept: application/json" \
  -H "Authorization: Bearer <your_access_token>"
```

#### 4. Refresh Token
```bash
curl -X POST http://127.0.0.1:8000/api/refresh \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -d '{"refresh_token": "<your_refresh_token>"}'
```
*This returns a new `access_token` and `refresh_token` pair.*

#### 5. Logout
```bash
curl -X POST http://127.0.0.1:8000/api/logout \
  -H "Accept: application/json" \
  -H "Authorization: Bearer <your_new_access_token>"
```

#### 6. Confirm Access is Revoked
```bash
curl -X GET http://127.0.0.1:8000/api/me \
  -H "Accept: application/json" \
  -H "Authorization: Bearer <your_new_access_token>"
```
*(Should return `{"success": false, "message": "token_invalid", "data": null}` with status code 401)*
