# rn-auth-kit

React Native authentication kit supporting JWT, biometric login, and OAuth2 providers.

## Features
- JWT authentication with refresh token rotation
- Biometric authentication (Face ID / Touch ID / Fingerprint)
- OAuth2 social login (Google, Facebook, Apple)
- Secure token storage with Keychain/Keystore
- Auto-logout on token expiry

## Tech Stack
- React Native 0.74+
- TypeScript
- @react-native-async-storage/async-storage
- react-native-keychain
- react-native-biometrics
- Zustand (auth state)

## Database Schema

```sql
-- Users table
CREATE TABLE users (
  id            BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  uuid          CHAR(36) NOT NULL UNIQUE,
  email         VARCHAR(255) NOT NULL UNIQUE,
  password_hash VARCHAR(255),
  provider      ENUM('local','google','facebook','apple') DEFAULT 'local',
  provider_id   VARCHAR(255),
  is_verified   TINYINT(1) DEFAULT 0,
  created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);

-- Refresh tokens
CREATE TABLE refresh_tokens (
  id         BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id    BIGINT UNSIGNED NOT NULL,
  token      VARCHAR(512) NOT NULL UNIQUE,
  expires_at TIMESTAMP NOT NULL,
  revoked    TINYINT(1) DEFAULT 0,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- Biometric registrations
CREATE TABLE biometric_keys (
  id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  user_id     BIGINT UNSIGNED NOT NULL,
  device_id   VARCHAR(255) NOT NULL,
  public_key  TEXT NOT NULL,
  platform    ENUM('ios','android') NOT NULL,
  created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
```

## API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | /api/v1/auth/register | Register new user |
| POST | /api/v1/auth/login | Login with email/password |
| POST | /api/v1/auth/refresh | Refresh access token |
| POST | /api/v1/auth/logout | Revoke refresh token |
| POST | /api/v1/auth/biometric/register | Register biometric key |
| POST | /api/v1/auth/biometric/verify | Verify biometric challenge |
| POST | /api/v1/auth/oauth/google | OAuth2 Google login |
| POST | /api/v1/auth/oauth/apple | OAuth2 Apple Sign-In |
| GET  | /api/v1/auth/me | Get current user profile |
| PUT  | /api/v1/auth/me | Update profile |

## Quick Start
```bash
./init.sh
cd rn-auth-kit
npm install
npx react-native run-ios
# or
npx react-native run-android
```
