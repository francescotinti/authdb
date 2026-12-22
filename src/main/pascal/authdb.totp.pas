{ Time-based codes for a second factor (TOTP, RFC 6238, on top of HOTP, RFC 4226): six digits
  that change every thirty seconds, computed from a secret known only to the site and to the
  app on the phone (Google Authenticator, Aegis, FreeOTP, 1Password…). Here there is only the
  computation; who asks for them and where the secret lives is up to the program. SHA-1, six
  digits and thirty seconds are what every app understands. }
unit authdb.totp;

interface

uses
  SysUtils, StrUtils, authdb.password;

const
  TotpStepSeconds = 30;
  TotpDigits = 6;
  { how many bytes a new secret has: the 160 bits the RFC recommends }
  TotpSecretBytes = 20;

{ Base32 (RFC 4648), the way the secret is written for the apps: uppercase letters and digits
  2 to 7, no padding. When reading, case does not matter, and spaces, hyphens and "=" are
  skipped; false for any other character or for an empty text. }
function AuthBase32Encode(const Bytes: string): string;
function AuthBase32Decode(const Text: string; out Bytes: string): Boolean;
{ The code of a counter (HOTP) and that of a moment, in seconds since 1970 (TOTP). Secret is
  the bytes of the secret, not its Base32 text. }
function HotpCode(const Secret: string; Counter: Int64): string;
function TotpCode(const Secret: string; UnixSeconds: Int64): string;
{ True if Code is the code of that moment, of the step before or of the one after (the clock
  of the phone can be a little ahead or behind); Step says which step: whoever stores it can
  refuse a code already used. The comparison does not stop at the first different digit. }
function TotpMatch(const Secret, Code: string; UnixSeconds: Int64; out Step: Int64): Boolean;
{ A new secret, in Base32 (32 characters). }
function TotpNewSecret: string;
{ The "otpauth://" address the apps read (from a QR code or from a link opened on the
  phone): Issuer is the name of the site, Account that of the user. }
function TotpUri(const Issuer, Account, Secret: string): string;
{ A new backup code: ten characters (50 bits) in two groups, "abcde-fgh23". }
function TotpBackupCode: string;
{ A code as a person typed it: without spaces and hyphens, in lowercase. }
function TotpCleanCode(const Code: string): string;

implementation

const
  Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function AuthBase32Encode(const Bytes: string): string;
var
  Builder: TStringBuilder;
  Position, Buffer, Bits: Int;
begin
  Builder := TStringBuilder.Create();
  Buffer := 0;
  Bits := 0;
  for Position := 0 to Length(Bytes) - 1 do
  begin
    Buffer := ((Buffer shl 8) or Bytes[Position]) and $FFFF;
    Bits := Bits + 8;
    while Bits >= 5 do
    begin
      Builder.Append(Copy(Alphabet, (Buffer shr (Bits - 5)) and 31, 1));
      Bits := Bits - 5;
    end;
  end;
  if Bits > 0 then
    Builder.Append(Copy(Alphabet, (Buffer shl (5 - Bits)) and 31, 1));
  Result := Builder.ToString();
end;

function AuthBase32Decode(const Text: string; out Bytes: string): Boolean;
var
  Builder: TStringBuilder;
  Position, Code, Value, Buffer, Bits, Seen: Int;
begin
  Bytes := '';
  Result := True;
  Builder := TStringBuilder.Create();
  Buffer := 0;
  Bits := 0;
  Seen := 0;
  for Position := 0 to Length(Text) - 1 do
  begin
    Code := Text[Position];
    Value := -1;
    if (Code >= 65) and (Code <= 90) then
      Value := Code - 65
    else if (Code >= 97) and (Code <= 122) then
      Value := Code - 97
    else if (Code >= 50) and (Code <= 55) then
      Value := Code - 24
    else if (Code <> 32) and (Code <> 45) and (Code <> 61) then
      Result := False;
    if Value >= 0 then
    begin
      Seen := Seen + 1;
      Buffer := ((Buffer shl 5) or Value) and $FFFF;
      Bits := Bits + 5;
      if Bits >= 8 then
      begin
        Builder.Append(Chr((Buffer shr (Bits - 8)) and $FF));
        Bits := Bits - 8;
      end;
    end;
  end;
  Result := Result and (Seen > 0);
  if Result then
    Bytes := Builder.ToString();
end;

function HotpCode(const Secret: string; Counter: Int64): string;
var
  Message, Digest: string;
  Position, Offset: Int;
  Rest, Number: Int64;
begin
  { the counter in eight bytes, highest first }
  Message := '';
  Rest := Counter;
  for Position := 0 to 7 do
  begin
    Message := Chr(Int(Rest and $FF)) + Message;
    Rest := Rest shr 8;
  end;
  Digest := AuthHmacSha1(Secret, Message);
  { four bytes taken where the last one says, without the sign bit; then the last six digits }
  Offset := Digest[19] and 15;
  Number := (Int64(Digest[Offset] and $7F) shl 24) or (Int64(Digest[Offset + 1]) shl 16)
    or (Int64(Digest[Offset + 2]) shl 8) or Int64(Digest[Offset + 3]);
  Result := IntToStr(Number mod 1000000);
  while Length(Result) < TotpDigits do
    Result := '0' + Result;
end;

function TotpCode(const Secret: string; UnixSeconds: Int64): string;
begin
  Result := HotpCode(Secret, UnixSeconds div TotpStepSeconds);
end;

function SameText(const Left, Right: string): Boolean;
var
  Position, Difference: Int;
begin
  Difference := Length(Left) xor Length(Right);
  for Position := 0 to Length(Left) - 1 do
    if Position < Length(Right) then
      Difference := Difference or (Left[Position] xor Right[Position]);
  Result := Difference = 0;
end;

function TotpMatch(const Secret, Code: string; UnixSeconds: Int64; out Step: Int64): Boolean;
var
  Now, Offset: Int64;
begin
  Step := 0;
  Result := False;
  if (Secret = '') or (Length(Code) <> TotpDigits) or (UnixSeconds < TotpStepSeconds) then
    Exit;
  Now := UnixSeconds div TotpStepSeconds;
  { all three are always looked at: the time of the answer does not say which }
  for Offset := -1 to 1 do
    if SameText(HotpCode(Secret, Now + Offset), Code) and not Result then
    begin
      Result := True;
      Step := Now + Offset;
    end;
end;

function TotpNewSecret: string;
begin
  Result := AuthBase32Encode(AuthRandomBytes(TotpSecretBytes));
end;

{ For an address: letters, digits and "-._~" stay, the rest becomes %XX. }
function Escaped(const Text: string): string;
var
  Builder: TStringBuilder;
  Position, Code: Int;
begin
  Builder := TStringBuilder.Create();
  for Position := 0 to Length(Text) - 1 do
  begin
    Code := Text[Position];
    if ((Code >= 48) and (Code <= 57)) or ((Code >= 65) and (Code <= 90)) or ((Code >= 97) and (Code <= 122))
      or (Code = 45) or (Code = 46) or (Code = 95) or (Code = 126) then
      Builder.Append(Chr(Code))
    else
      Builder.Append('%' + UpperCase(AuthToHex(Chr(Code))));
  end;
  Result := Builder.ToString();
end;

function TotpUri(const Issuer, Account, Secret: string): string;
begin
  Result := 'otpauth://totp/' + Escaped(Issuer) + ':' + Escaped(Account) + '?secret=' + Escaped(Secret)
    + '&issuer=' + Escaped(Issuer) + '&algorithm=SHA1&digits=' + IntToStr(TotpDigits)
    + '&period=' + IntToStr(TotpStepSeconds);
end;

function TotpBackupCode: string;
var
  Text: string;
begin
  { seven bytes make twelve Base32 characters: the first ten, 50 bits }
  Text := LowerCase(AuthBase32Encode(AuthRandomBytes(7)));
  Result := Copy(Text, 0, 5) + '-' + Copy(Text, 5, 5);
end;

function TotpCleanCode(const Code: string): string;
var
  Position: Int;
begin
  Result := '';
  if Length(Code) > 64 then
    Exit;
  for Position := 0 to Length(Code) - 1 do
    if (Code[Position] > 32) and (Code[Position] <> 45) then
      Result := Result + Chr(Code[Position]);
  Result := LowerCase(Result);
end;

end.
