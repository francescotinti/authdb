{ Reading JWTs (RFC 7519): a text in three pieces, "header.payload.signature", each one in
  URL-safe Base64; the first two are JSON. Nothing here issues them: this reads the ones an
  OpenID Connect provider sends to say who logged in (authdb.oidc), and checks the RS256
  signature (RSA with SHA-256, RFC 7518), the only one every provider must support.
  A JWT that was read is not a JWT that is believed: until JwtSignedRs256 has said yes with the
  key of the provider, what is written in it was written by anybody. }
unit authdb.jwt;

interface

uses
  SysUtils, StrUtils, Json.Types, Json.Reader, Security.Crypto, Security.Rsa;

const
  { nothing longer is read: an ID token takes one or two kilobytes }
  JwtMaxLength = 16384;

{ URL-safe Base64 (RFC 4648, section 5): "-" and "_" instead of "+" and "/", without the
  trailing "=". When reading, false for a foreign character or an impossible length. }
function AuthBase64UrlEncode(const Bytes: string): string;
function AuthBase64UrlDecode(const Text: string; out Bytes: string): Boolean;

type
  { Why a text is not a signed JWT. }
  TJwtProblem = (jpNone, jpEmptyOrTooLong, jpNotThreePieces, jpHeader, jpPayload, jpSignature);

  TJwt = class
  public
    { from the header: the algorithm of the signature ("RS256") and the name of the key ("kid") }
    Algorithm, KeyId: string;
    { what was signed (the first two pieces with their dot) and the signature, in bytes }
    SigningInput, Signature: string;
    { the payload }
    Claims: TJSONObject;
    { A text claim; '' if it is missing or is not a text. }
    function Text(const Name: string): string;
    { A numeric claim (moments are seconds since 1970); false if it is missing or is not a number. }
    function Number(const Name: string; out Value: Int64): Boolean;
    { A true/false claim: true for true and for the text "true". }
    function Flag(const Name: string): Boolean;
    { "aud", who the token is for: a text or a list of texts. True if Wanted is there. }
    function AudienceHas(const Wanted: string): Boolean;
    function AudienceCount: Int;
  end;

{ Reads a signed JWT (three pieces). False, with the reason in Problem, if it is not made so. }
function JwtRead(const Token: string; out Jwt: TJwt; out Problem: TJwtProblem): Boolean;
{ The problem in English; '' for jpNone. }
function JwtProblemText(Problem: TJwtProblem): string;
{ True if the signature is RS256 and is that of the given public key (modulus and exponent in
  bytes, most significant first). False also for a key under 2048 bits. }
function JwtSignedRs256(Jwt: TJwt; const Modulus, Exponent: string): Boolean;

implementation

const
  Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function AuthBase64UrlEncode(const Bytes: string): string;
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
    while Bits >= 6 do
    begin
      Builder.Append(Copy(Alphabet, (Buffer shr (Bits - 6)) and 63, 1));
      Bits := Bits - 6;
    end;
  end;
  if Bits > 0 then
    Builder.Append(Copy(Alphabet, (Buffer shl (6 - Bits)) and 63, 1));
  Result := Builder.ToString();
end;

function AuthBase64UrlDecode(const Text: string; out Bytes: string): Boolean;
var
  Builder: TStringBuilder;
  Position, Code, Value, Buffer, Bits: Int;
begin
  Bytes := '';
  Result := False;
  if Length(Text) mod 4 = 1 then
    Exit;
  Builder := TStringBuilder.Create();
  Buffer := 0;
  Bits := 0;
  for Position := 0 to Length(Text) - 1 do
  begin
    Code := Text[Position];
    if (Code >= 65) and (Code <= 90) then
      Value := Code - 65
    else if (Code >= 97) and (Code <= 122) then
      Value := Code - 97 + 26
    else if (Code >= 48) and (Code <= 57) then
      Value := Code - 48 + 52
    else if Code = 45 then
      Value := 62
    else if Code = 95 then
      Value := 63
    else
      Exit;
    Buffer := ((Buffer shl 6) or Value) and $FFFF;
    Bits := Bits + 6;
    if Bits >= 8 then
    begin
      Builder.AppendByte((Buffer shr (Bits - 8)) and 255);
      Bits := Bits - 8;
    end;
  end;
  Bytes := Builder.ToString();
  Result := True;
end;

function TJwt.Text(const Name: string): string;
var
  Found: TJSONData;
begin
  Result := '';
  Found := Claims.Find(Name);
  if (Found <> nil) and (Found.JSONType = jtString) then
    Result := Found.AsString;
end;

function TJwt.Number(const Name: string; out Value: Int64): Boolean;
var
  Found: TJSONData;
begin
  Value := 0;
  Found := Claims.Find(Name);
  Result := (Found <> nil) and (Found.JSONType = jtNumber);
  if Result then
    Value := Found.AsInt64;
end;

function TJwt.Flag(const Name: string): Boolean;
var
  Found: TJSONData;
begin
  Result := False;
  Found := Claims.Find(Name);
  if Found = nil then
    Exit;
  if Found.JSONType = jtBoolean then
    Result := Found.AsBoolean
  else if Found.JSONType = jtString then
    Result := Found.AsString = 'true';
end;

function TJwt.AudienceCount: Int;
var
  Found: TJSONData;
begin
  Result := 0;
  Found := Claims.Find('aud');
  if Found = nil then
    Exit;
  if Found.JSONType = jtString then
    Result := 1
  else if Found.JSONType = jtArray then
    Result := Found.Count;
end;

function TJwt.AudienceHas(const Wanted: string): Boolean;
var
  Found, Item: TJSONData;
  Index: Int;
begin
  Result := False;
  Found := Claims.Find('aud');
  if (Found = nil) or (Wanted = '') then
    Exit;
  if Found.JSONType = jtString then
    Result := Found.AsString = Wanted
  else if Found.JSONType = jtArray then
    for Index := 0 to Found.Count - 1 do
    begin
      Item := TJSONArray(Found).Items[Index];
      if (Item.JSONType = jtString) and (Item.AsString = Wanted) then
        Result := True;
    end;
end;

function ObjectOf(const Piece: string; out Whole: TJSONObject): Boolean;
var
  Bytes: string;
  Document: TJSONData;
begin
  Result := False;
  Whole := nil;
  if not AuthBase64UrlDecode(Piece, Bytes) then
    Exit;
  Document := nil;
  try
    Document := GetJSON(Bytes);
  except
    on Problem: Exception do
      Document := nil;
  end;
  if (Document = nil) or (Document.JSONType <> jtObject) then
    Exit;
  Whole := TJSONObject(Document);
  Result := True;
end;

function JwtProblemText(Problem: TJwtProblem): string;
begin
  case Problem of
    jpEmptyOrTooLong: Result := 'empty or too long';
    jpNotThreePieces: Result := 'not a signed JWT (three pieces separated by a dot)';
    jpHeader: Result := 'the header is not JSON in Base64';
    jpPayload: Result := 'the payload is not JSON in Base64';
    jpSignature: Result := 'the signature is not Base64';
  else
    Result := '';
  end;
end;

function JwtRead(const Token: string; out Jwt: TJwt; out Problem: TJwtProblem): Boolean;
var
  First, Second, Dots, Position: Int;
  Header: TJSONObject;
  Found: TJSONData;
begin
  Result := False;
  Problem := jpNone;
  Jwt := TJwt.Create();
  Jwt.Claims := TJSONObject.Create();
  if (Token = '') or (Length(Token) > JwtMaxLength) then
  begin
    Problem := jpEmptyOrTooLong;
    Exit;
  end;
  First := -1;
  Second := -1;
  Dots := 0;
  for Position := 0 to Length(Token) - 1 do
    if Token[Position] = 46 then
    begin
      Dots := Dots + 1;
      if Dots = 1 then
        First := Position
      else if Dots = 2 then
        Second := Position;
    end;
  if (Dots <> 2) or (First = 0) or (Second = First + 1) or (Second = Length(Token) - 1) then
  begin
    Problem := jpNotThreePieces;
    Exit;
  end;
  if not ObjectOf(Copy(Token, 0, First), Header) then
  begin
    Problem := jpHeader;
    Exit;
  end;
  Found := Header.Find('alg');
  if (Found <> nil) and (Found.JSONType = jtString) then
    Jwt.Algorithm := Found.AsString;
  Found := Header.Find('kid');
  if (Found <> nil) and (Found.JSONType = jtString) then
    Jwt.KeyId := Found.AsString;
  if not ObjectOf(Copy(Token, First + 1, Second - First - 1), Jwt.Claims) then
  begin
    Jwt.Claims := TJSONObject.Create();
    Problem := jpPayload;
    Exit;
  end;
  if not AuthBase64UrlDecode(Copy(Token, Second + 1, Length(Token) - Second - 1), Jwt.Signature) or (Jwt.Signature = '') then
  begin
    Problem := jpSignature;
    Exit;
  end;
  Jwt.SigningInput := Copy(Token, 0, Second);
  Result := True;
end;

function JwtSignedRs256(Jwt: TJwt; const Modulus, Exponent: string): Boolean;
begin
  Result := False;
  if (Jwt = nil) or (Jwt.Algorithm <> 'RS256') or (Jwt.Signature = '') or (Jwt.SigningInput = '') then
    Exit;
  try
    Result := RsaPkcs1Verify(Modulus, Exponent, Jwt.SigningInput, Jwt.Signature, TSha256Digest);
  except
    on Problem: Exception do
      Result := False;
  end;
end;

end.
