## gRPC auth service

A Go-based gRPC microservice for authorization and authentication. JWT (Ed255519-signed access and refresh tokens) is used. Redis is used to implement blacklist refresh tokens. PostgreSQL stores user information.

The API is defined in [`proto/auth.proto`](proto/auth.proto). The server listens on the port set by `SERVER_PORT`.

### Endpoints

- Register: user registration, token issuance
- Login: authentication using a login and password, token issuance
- Logout: user logout via refresh token (the refresh token will be added to the blacklist)
- RefreshTokens: updating a token pair (the refresh token will be added to the blacklist)
- RequestPasswordReset: password reset request; a temporary token will be printed to stdout (the refresh token will be added to the blacklist)
- ResetPassword: checking the temporary token and setting a new password; the password version is updated so that old refresh tokens with the previous version are rejected
- GetProfile: retrieve user information; retrieve the access token from metadata
- UpdateProfile: update user information; retrieve the access token from metadata

### Stack and technologies

- Go
- PostgreSQL
- Redis
- Docker
- gRPC
- JWT
- Clean Architecture
- Graceful shutdown

### Configuration

Create and populate a local environment file:

```sh
cp .env.example .env.local
```

Creating signing keys:

```sh
make generate-keys
```

### Run with docker compose

```sh
make compose-up
```
