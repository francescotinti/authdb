{ RFC 6070 for PBKDF2, FIPS 180-4 for SHA-256, RFC 2202 for HMAC-SHA1, RFC 4226 and 6238 for
  the codes, and a hash written by the Free Pascal version of Pascal Server Pages. }
unit authdb.password.tests;

interface

uses
  blaise.testing, SysUtils, StrUtils, authdb.password, authdb.totp;

type
  TPasswordTests = class(TTestCase)
  published
    procedure TestPbkdf2Rfc6070;
    procedure TestTimeCodes;
    procedure TestHashAndCheck;
    procedure TestHashWrittenByFreePascal;
    procedure TestMalformedStoredValue;
    procedure TestTokens;
    procedure TestHex;
    procedure TestFaults;
  end;

implementation

procedure TPasswordTests.TestPbkdf2Rfc6070;
begin
  AssertEquals('0c60c80f961f0e71f3a9b524af6012062fe037a6', AuthToHex(AuthPbkdf2Sha1('password', 'salt', 1)));
  AssertEquals('ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957', AuthToHex(AuthPbkdf2Sha1('password', 'salt', 2)));
  AssertEquals('4b007901b765489abead49d926f721d065a429c1', AuthToHex(AuthPbkdf2Sha1('password', 'salt', 4096)));
  { a key longer than a block: it goes through its hash }
  AssertEquals('26c5aad6369b5bf0f63761a693d30e4f3654fe13', AuthToHex(AuthPbkdf2Sha1(DupeString('k', 100), 'salt', 3)));
  { a salt longer than what fits in a block together with the counter }
  AssertEquals('3d2eec4fe41c849b80c8d83662c0e44a8b291a96',
    AuthToHex(AuthPbkdf2Sha1('passwordPASSWORDpassword', 'saltSALTsaltSALTsaltSALTsaltSALTsalt', 4096)));
end;

{ authdb.totp: HMAC-SHA1 (RFC 2202), Base32 (RFC 4648), HOTP (RFC 4226) and TOTP (RFC 6238). }
procedure TPasswordTests.TestTimeCodes;
var
  Bytes, Secret, Code: string;
  Step: Int64;
begin
  AssertEquals('b617318655057264e28bc0b6fb378c8ef146be00', AuthToHex(AuthHmacSha1(DupeString(Chr(11), 20), 'Hi There')));
  AssertEquals('effcdf6ae5eb2fa2d27416d5f184df9c259a7c79', AuthToHex(AuthHmacSha1('Jefe', 'what do ya want for nothing?')));
  { a key longer than a block }
  AssertEquals('aa4ae5e15272d00e95705637ce8a3b55ed402112',
    AuthToHex(AuthHmacSha1(DupeString(Chr(170), 80), 'Test Using Larger Than Block-Size Key - Hash Key First')));
  AssertEquals('', AuthBase32Encode(''));
  AssertEquals('MY', AuthBase32Encode('f'));
  AssertEquals('MZXQ', AuthBase32Encode('fo'));
  AssertEquals('MZXW6', AuthBase32Encode('foo'));
  AssertEquals('MZXW6YQ', AuthBase32Encode('foob'));
  AssertEquals('MZXW6YTB', AuthBase32Encode('fooba'));
  AssertEquals('MZXW6YTBOI', AuthBase32Encode('foobar'));
  AssertTrue('it reads back', AuthBase32Decode('MZXW6YTBOI', Bytes));
  AssertEquals('foobar', Bytes);
  AssertTrue('lowercase, spaces, hyphens and padding', AuthBase32Decode('mzxw 6ytb-oi======', Bytes));
  AssertEquals('foobar', Bytes);
  AssertFalse('a digit that does not exist', AuthBase32Decode('MZXW1', Bytes));
  AssertFalse('empty', AuthBase32Decode(' ', Bytes));
  { the codes of RFC 4226, appendix D }
  Secret := '12345678901234567890';
  AssertEquals('755224', HotpCode(Secret, 0));
  AssertEquals('287082', HotpCode(Secret, 1));
  AssertEquals('359152', HotpCode(Secret, 2));
  AssertEquals('520489', HotpCode(Secret, 9));
  { and those of RFC 6238, appendix B (eight digits there: here the last six) }
  AssertEquals('287082', TotpCode(Secret, 59));
  AssertEquals('081804', TotpCode(Secret, 1111111109));
  AssertEquals('050471', TotpCode(Secret, 1111111111));
  AssertEquals('005924', TotpCode(Secret, 1234567890));
  AssertEquals('279037', TotpCode(Secret, 2000000000));
  AssertEquals('353130', TotpCode(Secret, 20000000000));
  { the code of the moment, of the step before and of the one after count; no further }
  AssertTrue('its moment', TotpMatch(Secret, '005924', 1234567890, Step));
  AssertEquals(41152263, Int(Step));
  AssertTrue('half a minute later', TotpMatch(Secret, '005924', 1234567890 + 30, Step));
  AssertEquals(41152263, Int(Step));
  AssertTrue('half a minute earlier', TotpMatch(Secret, '005924', 1234567890 - 30, Step));
  AssertFalse('a minute later', TotpMatch(Secret, '005924', 1234567890 + 60, Step));
  AssertFalse('a minute earlier', TotpMatch(Secret, '005924', 1234567890 - 60, Step));
  AssertFalse('five digits', TotpMatch(Secret, '05924', 1234567890, Step));
  AssertFalse('another one', TotpMatch(Secret, '005925', 1234567890, Step));
  AssertFalse('without a secret', TotpMatch('', '005924', 1234567890, Step));
  { a new secret: 160 bits, different every time }
  Secret := TotpNewSecret();
  AssertEquals(32, Length(Secret));
  AssertTrue('it reads', AuthBase32Decode(Secret, Bytes));
  AssertEquals(20, Length(Bytes));
  AssertTrue('different', Secret <> TotpNewSecret());
  AssertEquals('otpauth://totp/La%20bottega:ada%40example.org?secret=MZXW6YTBOI&issuer=La%20bottega&algorithm=SHA1&digits=6&period=30',
    TotpUri('La bottega', 'ada@example.org', 'MZXW6YTBOI'));
  Code := TotpBackupCode();
  AssertEquals(11, Length(Code));
  AssertEquals('-', Copy(Code, 5, 1));
  AssertTrue('different', Code <> TotpBackupCode());
  AssertEquals('abcde23456', TotpCleanCode(' ABCDE-23456 '));
  AssertEquals('', TotpCleanCode(DupeString('1', 65)));
end;

procedure TPasswordTests.TestHashAndCheck;
var
  Stored: string;
begin
  Stored := PasswordHash('a-test-password');
  AssertTrue('format', Copy(Stored, 0, 19) = 'pbkdf2-sha1$600000$');
  AssertTrue('right', PasswordCheck('a-test-password', Stored));
  AssertFalse('wrong', PasswordCheck('a-test-passwore', Stored));
  AssertTrue('a different salt every time', Stored <> PasswordHash('a-test-password'));
end;

procedure TPasswordTests.TestHashWrittenByFreePascal;
begin
  { pbkdf2-sha1 with 4096 rounds, salt "salt": the third vector of the RFC in the stored format }
  AssertTrue(PasswordCheck('password', 'pbkdf2-sha1$4096$73616c74$4b007901b765489abead49d926f721d065a429c1'));
  AssertFalse(PasswordCheck('passwore', 'pbkdf2-sha1$4096$73616c74$4b007901b765489abead49d926f721d065a429c1'));
end;

procedure TPasswordTests.TestMalformedStoredValue;
begin
  AssertFalse(PasswordCheck('x', ''));
  AssertFalse(PasswordCheck('x', 'pbkdf2-sha1$0$73616c74$4b007901b765489abead49d926f721d065a429c1'));
  AssertFalse(PasswordCheck('x', 'pbkdf2-sha1$99999999$73616c74$4b007901b765489abead49d926f721d065a429c1'));
  AssertFalse(PasswordCheck('x', 'pbkdf2-sha1$10$zz$4b007901b765489abead49d926f721d065a429c1'));
  AssertFalse(PasswordCheck('x', 'pbkdf2-sha1$10$73616c74$4b00'));
  AssertFalse(PasswordCheck('x', 'other$10$73616c74$4b007901b765489abead49d926f721d065a429c1'));
  AssertFalse(PasswordCheck('', 'pbkdf2-sha1$4096$73616c74$4b007901b765489abead49d926f721d065a429c1'));
end;

procedure TPasswordTests.TestTokens;
var
  First, Second: string;
begin
  First := AuthRandomToken();
  Second := AuthRandomToken();
  AssertEquals(64, Length(First));
  AssertTrue('two tokens are not equal', First <> Second);
  AssertEquals('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad', AuthTokenHash('abc'));
  AssertEquals('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', AuthTokenHash(''));
end;

procedure TPasswordTests.TestHex;
var
  Bytes: string;
begin
  AssertEquals('00ff41', AuthToHex(Chr(0) + Chr(255) + 'A'));
  AssertTrue(AuthFromHex('00FF41', Bytes));
  AssertEquals(3, Length(Bytes));
  AssertEquals(255, Int32(Bytes[1]));
  AssertFalse(AuthFromHex('0', Bytes));
  AssertFalse(AuthFromHex('0g', Bytes));
end;

procedure TPasswordTests.TestFaults;
var
  Seen: string;
begin
  Seen := '';
  try
    PasswordHash('');
  except
    on Problem: EPassword do
      if Problem.Fault = pfEmpty then
        Seen := Problem.Message;
  end;
  AssertEquals('PasswordHash: empty password', Seen);
  Seen := '';
  try
    PasswordHash(DupeString('x', PasswordMaxLength + 1));
  except
    on Problem: EPassword do
      if Problem.Fault = pfTooLong then
        Seen := Problem.Message;
  end;
  AssertEquals('PasswordHash: password longer than 1024 bytes', Seen);
  Seen := '';
  try
    AuthPbkdf2Sha1('password', 'salt', 0);
  except
    on Problem: EPassword do
      if Problem.Fault = pfRounds then
        Seen := Problem.Message;
  end;
  AssertEquals('PBKDF2: at least one round', Seen);
  AssertEquals(20, Length(AuthRandomBytes(20)));
end;

initialization
  RegisterTest(TPasswordTests);

end.
