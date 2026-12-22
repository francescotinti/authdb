# authdb

Authentication building blocks for programs written in [Blaise](https://github.com/graemeg/blaise):
password hashes, random tokens, time-based codes for a second factor (TOTP), reading JWTs, an
OpenID Connect client ("log in with Google, Microsoft, Keycloak…"), and three stores in a database
(personal API tokens, single-use values, the second factor of each user) on top of
[basedb](https://github.com/francescotinti/basedb): SQLite, PostgreSQL, MySQL and MariaDB.
It is not an official Blaise library.

It grew out of [Pascal Server Pages](https://github.com/francescotinti/pascal-server-pages), moved out of the
page engine, which now sits on top of it. MIT licence. Linux x86-64 only.

It does not decide who your users are, where they are stored or what a session is: it gives the
pieces, and the program puts them together.

## What is in it

| Unit | Contents |
|---|---|
| `authdb.password` | `PasswordHash`, `PasswordCheck` (PBKDF2-HMAC-SHA1, 600000 rounds); `AuthRandomToken`, `AuthTokenHash`; `AuthHmacSha1`, `AuthPbkdf2Sha1`, hexadecimal |
| `authdb.totp` | `TotpNewSecret`, `TotpUri`, `TotpCode`, `TotpMatch`, `TotpBackupCode` (RFC 6238 and 4226); Base32 |
| `authdb.jwt` | `JwtRead`, `TJwt`, `JwtSignedRs256`; URL-safe Base64. Reading only: nothing here issues a JWT |
| `authdb.oidc` | `TOidcClient`: the authorization-code flow with PKCE, and the check of the ID token |
| `authdb.tokens` | `TTokenStore`: personal tokens for an API, with scopes, expiry and revocation |
| `authdb.once` | `TOnceStore`: single-use values with an expiry (a "reset your password" link) |
| `authdb.secondfactor` | `TSecondFactorStore`: the secret of each user's time-based codes, and the backup codes |
| `authdb.store` | `EAuthStore`, the error of the three stores |

## Passwords and tokens

```pascal
uses
  authdb.password;

Stored := PasswordHash('correct horse battery staple');   { pbkdf2-sha1$600000$salt$hash }
if PasswordCheck(Typed, Stored) then …

Token := AuthRandomToken();            { 64 hexadecimal digits: goes into the link, or to the user }
Kept := AuthTokenHash(Token);          { SHA-256: this goes into the database }
```

- A check costs about two tenths of a second: that is the point, and it is why a program should
  limit attempts and run the check also for a user that does not exist.
- `PasswordCheck` is false for a malformed stored value, and compares in constant time.
- A token is stored as its hash, never as it is: who reads the database cannot use it.

## Second factor

```pascal
uses
  authdb.totp;

Secret := TotpNewSecret();                                  { Base32: keep it for the user }
Address := TotpUri('My site', 'ada@example.org', Secret);   { otpauth://…: show it as a QR code }

if AuthBase32Decode(Secret, Bytes) and TotpMatch(Bytes, TotpCleanCode(Typed), UnixSeconds, Step) then …
```

- Six digits, thirty seconds, SHA-1: what every app understands.
- `TotpMatch` accepts the code of the moment, of the step before and of the one after, and says
  which step it was: store it and refuse a step already used, or a code works twice.
- `TotpBackupCode` gives a code for when the phone is lost (`abcde-fgh23`); store its hash.
- Drawing the QR code is not here.

## Log in with an external provider

```pascal
uses
  authdb.password, authdb.oidc;

{ once, for the whole program }
Provider := TOidcClient.Create('https://accounts.google.com', ClientId, ClientSecret,
  'https://shop.example/login/back');

{ 1. send the browser to the provider; keep the three values in the session }
State := AuthRandomToken();
Nonce := AuthRandomToken();
Verifier := AuthRandomToken();
Redirect(Provider.AuthorizationUrl(State, Nonce, Verifier));

{ 2. the provider sends the browser back with "code" and "state": check that state is yours, then }
try
  Claims := Provider.Redeem(Code, Verifier, Nonce);
  { Claims.Subject, Claims.Email, Claims.EmailVerified, Claims.Name }
except
  on Problem: EOidc do
    Log(Problem.Message);   { for the log, not for whoever is logging in }
end;
```

- **What is checked**: the RS256 signature with the keys the provider publishes, issuer, audience
  (`aud`, `azp`), expiry and date (one minute of difference between clocks: `Leeway`), nonce,
  subject. `none` and signatures with the shared secret are never accepted.
- **Who the user is, you decide**: usually the one bound to the pair `Issuer` and `Subject`. An
  e-mail address counts only if `EmailVerified`.
- **State** is yours to compare (in constant time) and to use once; the library does not see the
  session.
- Requests go over HTTPS with the certificate checked, through the system's OpenSSL 3
  (`libssl.so.3`), loaded at the first request. `AllowHttp` admits `http://` for tests only;
  `TrustCaFile` adds a certification authority for an internal provider.
- One object serves every request of the program: it keeps the document of the provider for an
  hour, and reads the keys again when a token arrives signed with a new one (at most once a minute).
- **Limits**: RS256 only (no ES256); no logout at the provider; no use of the access token or of
  the refresh token; the issuer must be written exactly as in the tokens (for Microsoft the one
  with your tenant, not `common`).

## The stores

A store keeps no connection and no clock: every call receives the basedb connection to work on
and, where time matters, the present moment in seconds since 1970. So a call runs inside whatever
transaction the caller has open, one store serves every thread once its fields are set, and a
test can move time. The tables are the same on the four databases; the name of each is given
when the store is created (letters, digits and underscores), and `CreateTable` creates it if it
is not there (`TableSql` gives the text, for a migration).

```pascal
uses
  basedb.connection, authdb.tokens, authdb.once, authdb.secondfactor;

Tokens := TTokenStore.Create('api_tokens', 'tk_');
Tokens.CreateTable(Connection);

{ the only time the secret is seen: tk_<16 digits that name it>_<48 digits of secret> }
Text := Tokens.Issue(Connection, UserId, UserVersion, 'backup script', 'orders:read', 90, Now, Token);

{ at every request }
if Tokens.WellFormed(Given) and Tokens.Find(Connection, Given, Now, UserId, UserVersion, Token) then
begin
  { … is the user still there, with the same UserVersion? Then: }
  Tokens.Touch(Connection, Token, Now);
  if Token.HasScope('orders:read') then …
end;

Tokens.List(Connection, UserId);          { not the secrets: only the SHA-256 is stored }
Tokens.Revoke(Connection, Token.Id, UserId);
Tokens.Purge(Connection, 30, Now);        { the revoked, and those expired for 30 days }
```

`UserVersion` is a number of yours that grows when the user's password changes: `Find` gives
back the one the token was born under, and you refuse a token of an older version. The secret is
compared in constant time, also for a token that does not exist.

```pascal
Once := TOnceStore.Create('once_values');
Value := Once.Issue(Connection, 'reset', UserId, 30, Now);        { 64 digits, good for 30 minutes }
if Once.Peek(Connection, 'reset', Value, Now, UserId) then …      { show the form }
if Once.Consume(Connection, 'reset', Value, Now, UserId) then …   { change the password: it is spent }
Once.Drop(Connection, 'reset', UserId);                            { the older links of this user }

Factor := TSecondFactorStore.Create('second_factor', 'second_factor_codes');
Secret := Factor.Start(Connection, UserId, Now);                   { Base32, for TotpUri and the QR code }
if Factor.Confirm(Connection, UserId, Typed, Now, BackupCodes) then …   { active; ten backup codes, seen once }
if Factor.IsActive(Connection, UserId) and Factor.Verify(Connection, UserId, Typed, Now) then …
Factor.Disable(Connection, UserId);
```

A time-based code is good once (the table remembers the last time step used), a backup code is
good once (its row is deleted); between two requests at once, one passes. The secret is stored
readable, in Base32: it is what the codes are computed from. Encrypting it with a key of the
program is not done here.

A wrong argument is an `EAuthStore` with `Fault` and `Detail`; a database error leaves as
basedb raised it (`EDbError`).

## Errors

- `EPassword` has `Fault` (`pfEmpty`, `pfTooLong`, `pfRounds`, `pfNoRandom`).
- `JwtRead` gives a `TJwtProblem`; `JwtProblemText` says it in English.
- `EOidc` has `Fault`, `Request`, `Name`, `Detail`, `Status`, `JwtProblem`. `Message` is in
  English; a program that speaks another language overrides `TOidcClient.ErrorText`.

## Building

[PasBuild](https://github.com/graemeg/PasBuild) and Blaise v0.17.0-SNAPSHOT or later;
[basedb](https://github.com/francescotinti/basedb) in the local PasBuild repository
(`pasbuild install` in its folder).

    ./build.sh            # builds and runs the tests: expected "OK (20 tests)"
    ./build.sh install    # into the local PasBuild repository

`PASBUILD` and `BLAISE` say where the two programs are. With `AUTHDB_TEST_PG`, `AUTHDB_TEST_MYSQL`
(MariaDB) and `AUTHDB_TEST_MYSQL8` (MySQL) set to addresses like
`postgres://user:password@host:port/database`, the stores are tested against those servers too
(the database is dirtied with tables named `authdb_test_…`); without them, on SQLite only.

## What is tested, and what is not

The tests use the vectors of the RFCs (6070, 2202, 4226, 6238, 4648, 7636) and ID tokens signed by
openssl, with a provider that never leaves the program. The whole flow over the network against a
fake provider, the documents and keys of a real one over HTTPS, and the refusal of invalid
certificates are tested in Pascal Server Pages, which uses this library.

The stores run the same scenario on SQLite and, when the variables are set, on PostgreSQL,
MariaDB and MySQL (done with PostgreSQL 18, MariaDB 11.8 and MySQL 8.4).

Not tested: a real login with a real provider and a real user; a machine without `libssl.so.3`;
two programs racing on the same code or single-use value (the statements are written so that
one passes; it is not measured).

## Not here

Users, sessions, roles and the rules that say which address wants whom: they belong to the
program. Rate limits on wrong passwords, codes and tokens too: the stores answer true or false,
and the program counts.
