# ios-keychain-vault

Secure, type-safe Swift wrapper around iOS Keychain Services with biometric authentication (Face ID / Touch ID) support.

## Features
- Generic type-safe keychain read/write/delete
- Biometric authentication (Face ID / Touch ID / Optic ID)
- Keychain sharing between apps (App Groups)
- iCloud Keychain sync support
- Secure enclave key generation
- Auto-lock on app background

## Tech Stack
- Swift 5.10+
- iOS 16+
- Security.framework (Keychain Services)
- LocalAuthentication.framework (Biometrics)

## Database Schema

```sql
-- Keychain metadata tracking (SQLite via CoreData or GRDB)
CREATE TABLE keychain_entries (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  key_alias  TEXT NOT NULL UNIQUE,
  service    TEXT NOT NULL,
  account    TEXT NOT NULL,
  has_biometric INTEGER DEFAULT 0,
  created_at INTEGER DEFAULT (unixepoch()),
  updated_at INTEGER DEFAULT (unixepoch())
);

CREATE TABLE access_logs (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  key_alias  TEXT NOT NULL,
  action     TEXT NOT NULL, -- read, write, delete
  success    INTEGER DEFAULT 1,
  accessed_at INTEGER DEFAULT (unixepoch())
);
```

## API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | /api/v1/vault/store | Store encrypted value |
| GET  | /api/v1/vault/:key | Retrieve value (biometric gated) |
| DELETE | /api/v1/vault/:key | Delete stored value |
| GET  | /api/v1/vault/keys | List stored key aliases |

## Quick Start
```bash
./init.sh
open Package.swift
```
