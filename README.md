# authdb

Authentication building blocks for programs written in [Blaise](https://github.com/graemeg/blaise):
password hashes, random tokens, time-based codes for a second factor (TOTP), reading JWTs, and an
OpenID Connect client ("log in with Google, Microsoft, Keycloak…").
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

## Errors

- `EPassword` has `Fault` (`pfEmpty`, `pfTooLong`, `pfRounds`, `pfNoRandom`).
- `JwtRead` gives a `TJwtProblem`; `JwtProblemText` says it in English.
- `EOidc` has `Fault`, `Request`, `Name`, `Detail`, `Status`, `JwtProblem`. `Message` is in
  English; a program that speaks another language overrides `TOidcClient.ErrorText`.

## Building

[PasBuild](https://github.com/graemeg/PasBuild) and Blaise v0.17.0-SNAPSHOT or later;
[basedb](https://github.com/francescotinti/basedb) in the local PasBuild repository
(`pasbuild install` in its folder).

    ./build.sh            # builds and runs the tests: expected "OK (14 tests)"
    ./build.sh install    # into the local PasBuild repository

`PASBUILD` and `BLAISE` say where the two programs are.

## What is tested, and what is not

The tests use the vectors of the RFCs (6070, 2202, 4226, 6238, 4648, 7636) and ID tokens signed by
openssl, with a provider that never leaves the program. The whole flow over the network against a
fake provider, the documents and keys of a real one over HTTPS, and the refusal of invalid
certificates are tested in Pascal Server Pages, which uses this library.

Not tested: a real login with a real provider and a real user; a machine without `libssl.so.3`.

## Coming

What is stored in a database, on top of basedb: personal tokens, single-use values, the secrets
and backup codes of the second factor. Today they are in the page engine.
