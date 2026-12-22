{ OpenID Connect as a client ("log in with an external provider": Google, Microsoft, Keycloak…),
  with the "authorization code" flow and PKCE (OpenID Connect Core 1.0, RFC 6749, RFC 7636):

    1. the site sends the browser to the provider (AuthorizationUrl), with three random values
       it keeps in the session: State (to recognise the answer), Nonce (it will end up inside
       the token) and Verifier (of which the provider only sees the hash);
    2. the provider, once it has recognised the user, sends the browser back to the site with a
       code;
    3. the site, server to server, exchanges the code for an ID token (Redeem): a JWT signed by
       the provider that says who the user is.

  Of the token, everything the standard asks is checked: RS256 signature with the keys the
  provider publishes, issuer, audience, expiry, nonce. Who the user of the site is, the site
  decides; here one only knows what the provider states.

  Requests to the provider go over HTTPS with the certificate checked (the system's OpenSSL 3,
  loaded at the first request); "http://" is allowed only with AllowHttp, for tests. One object
  serves all the requests of the site: it keeps the document of the provider (one hour) and its
  keys (read again when a token arrives signed with a new key, at most once a minute). }
unit authdb.oidc;

interface

uses
  SysUtils, StrUtils, Generics.Collections, DateUtils, Json.Types, Json.Reader, Security.Crypto,
  Encoding.Base64, Net.Http.Client, Net.Http.Client.Tls, Net.Tls.Provider, basedb.lock, authdb.jwt;

const
  OidcDocumentSeconds = 3600;
  OidcKeysRetrySeconds = 60;
  { a longer answer from the provider is not read }
  OidcMaxAnswer = 1048576;
  OidcConnectMs = 5000;
  OidcReadMs = 10000;

type
  { What went wrong. }
  TOidcFault = (
    ofUsageClient,      { the client was created without issuer, client id or redirect address }
    ofUsageStart,       { AuthorizationUrl without State, Nonce or a long enough Verifier }
    ofNotHttps,         { Request or Name, Detail: an address that is not https }
    ofNoAnswer,         { Request, Detail: why, if known }
    ofAnswerTooLong,    { Request }
    ofStatus,           { Request, Status, Detail: the reason the provider gave }
    ofNotJson,          { Request }
    ofWrongIssuer,      { Detail: the issuer the document declares, Name: the expected one }
    ofNoKeyList,
    ofNoCode,
    ofNoIdToken,
    ofTokenUnreadable,  { JwtProblem }
    ofAlgorithm,        { Detail: the algorithm of the token }
    ofUnknownKey,       { Detail: the key name of the token }
    ofSignature,
    ofIssuer,           { Detail: the issuer of the token }
    ofAudience,
    ofAuthorizedParty,
    ofExpired,
    ofIssuedAt,
    ofNotYetValid,
    ofNonce,
    ofSubject);

  { Which request to the provider. }
  TOidcRequest = (orNone, orDocument, orKeys, orExchange);

  { Something went wrong with the provider or with its token: the message is for the log of the
    site, not for whoever is logging in. Message is in English (or what ErrorText of the client
    gave); the fields say what happened: Request and Name which request or which address, Detail
    what was found (an address, the reason the provider gave, an algorithm, a key name; for
    ofWrongIssuer the declared issuer, with the expected one in Name), Status the HTTP status. }
  EOidc = class(Exception)
  public
    Fault: TOidcFault;
    Request: TOidcRequest;
    Name, Detail: string;
    Status: Int;
    JwtProblem: TJwtProblem;
    constructor CreateFault(const Text: string; AFault: TOidcFault; ARequest: TOidcRequest; const AName, ADetail: string;
      AStatus: Int; AJwtProblem: TJwtProblem);
  end;

  { What the provider states about who logged in. Subject is the key of the user at that
    provider (it never changes); the e-mail address counts only if EmailVerified. }
  TOidcClaims = class
  public
    Issuer, Subject, Email, Name: string;
    EmailVerified: Boolean;
  end;

  TOidcClient = class
  private
    FIssuer, FClientId, FClientSecret, FRedirectUri, FScope, FTrustCaFile: string;
    FAllowHttp: Boolean;
    FLeeway: Int;
    FLock: TDbLock;
    FAuthorizationEndpoint, FTokenEndpoint, FKeysUri, FKeys: string;
    FSecretInBody: Boolean;
    FDocumentAt, FKeysAt: Int64;
    procedure Fail(Fault: TOidcFault; Request: TOidcRequest; const Name, Detail: string; Status: Int; JwtProblem: TJwtProblem);
    procedure FailPlain(Fault: TOidcFault);
    procedure FailDetail(Fault: TOidcFault; const Detail: string);
    procedure NeedAddress(const Address: string; Request: TOidcRequest; const Name: string);
    function AnswerOf(const Method, Address, Body, Authorization: string; Request: TOidcRequest): TJSONObject;
    procedure LoadDocument;
    procedure LoadKeys(Force: Boolean);
    function KeyOf(const KeyId: string; out Modulus, Exponent: string): Boolean;
  protected
    { The text of an error: by default OidcErrorText, in English. A program that speaks another
      language overrides it. }
    function ErrorText(Fault: TOidcFault; Request: TOidcRequest; const Name, Detail: string; Status: Int;
      JwtProblem: TJwtProblem): string; virtual;
    { The moment, in seconds since 1970: to override in tests. }
    function ClockSeconds: Int64; virtual;
    { A request to the provider: false if there was no answer (then Answer, if it is not empty,
      says why). To override in tests. }
    function Fetch(const Method, Address, Body, Authorization: string; out Status: Int; out Answer: string): Boolean; virtual;
  public
    { Issuer is the address of the provider as written in its tokens ("https://accounts.google.com");
      ClientId and ClientSecret the ones the provider gave to the site; RedirectUri the address of
      the site the provider sends back to, equal to the one registered with it. }
    constructor Create(const Issuer, ClientId, ClientSecret, RedirectUri: string);
    { The address to send the browser to. }
    function AuthorizationUrl(const State, Nonce, Verifier: string): string;
    { Exchanges the code for the ID token and checks it; EOidc if something is wrong. }
    function Redeem(const Code, Verifier, Nonce: string): TOidcClaims; virtual;
    { The check of an ID token (Redeem calls it). }
    function CheckIdToken(const Token, Nonce: string): TOidcClaims;
    property Issuer: string read FIssuer;
    property ClientId: string read FClientId;
    { what is asked for: by default "openid email profile" }
    property Scope: string read FScope write FScope;
    { admits a provider over "http://": for tests only }
    property AllowHttp: Boolean read FAllowHttp write FAllowHttp;
    { how many seconds of difference between our clock and the provider's: by default 60 }
    property Leeway: Int read FLeeway write FLeeway;
    { a PEM file with one more certification authority (an internal provider) }
    property TrustCaFile: string read FTrustCaFile write FTrustCaFile;
  end;

{ The hash of the Verifier that is sent to the provider (PKCE, method S256). }
function OidcPkceChallenge(const Verifier: string): string;
{ A text inside an address: everything that is not a letter, a digit, "-", ".", "_", "~" becomes %XX. }
function OidcEncode(const Text: string): string;
{ The English text of an error, from its parts. }
function OidcErrorText(Fault: TOidcFault; Request: TOidcRequest; const Name, Detail: string; Status: Int;
  JwtProblem: TJwtProblem): string;

implementation

constructor EOidc.CreateFault(const Text: string; AFault: TOidcFault; ARequest: TOidcRequest; const AName, ADetail: string;
  AStatus: Int; AJwtProblem: TJwtProblem);
begin
  inherited Create(Text);
  Fault := AFault;
  Request := ARequest;
  Name := AName;
  Detail := ADetail;
  Status := AStatus;
  JwtProblem := AJwtProblem;
end;

function OidcErrorText(Fault: TOidcFault; Request: TOidcRequest; const Name, Detail: string; Status: Int;
  JwtProblem: TJwtProblem): string;
var
  What, Extra: string;
begin
  case Request of
    orDocument: What := 'provider document';
    orKeys: What := 'provider keys';
    orExchange: What := 'code exchange';
  else
    What := Name;
  end;
  Extra := '';
  if Detail <> '' then
    Extra := ' (' + Detail + ')';
  case Fault of
    ofUsageClient: Result := 'OpenID: the issuer, the client id and the redirect address are required';
    ofUsageStart: Result := 'OpenID: State, Nonce and a Verifier of at least 43 characters are required';
    ofNotHttps: Result := 'OpenID: ' + What + ' is not an https address ("' + Detail + '")';
    ofNoAnswer: Result := 'OpenID: ' + What + ': no answer from the provider' + Extra;
    ofAnswerTooLong: Result := 'OpenID: ' + What + ': answer too long';
    ofStatus: Result := 'OpenID: ' + What + ': the provider answered ' + IntToStr(Status) + Extra;
    ofNotJson: Result := 'OpenID: ' + What + ': the answer is not a JSON object';
    ofWrongIssuer: Result := 'OpenID: the provider document declares the issuer "' + Detail + '", expected "' + Name + '"';
    ofNoKeyList: Result := 'OpenID: provider keys: the "keys" list is missing';
    ofNoCode: Result := 'OpenID: the provider gave no code';
    ofNoIdToken: Result := 'OpenID: code exchange: "id_token" is missing from the answer';
    ofTokenUnreadable: Result := 'OpenID: ID token: ' + JwtProblemText(JwtProblem);
    ofAlgorithm: Result := 'OpenID: ID token signed with "' + Detail + '": only RS256 is accepted';
    ofUnknownKey: Result := 'OpenID: ID token: the provider has no key "' + Detail + '"';
    ofSignature: Result := 'OpenID: ID token: the signature is not the provider''s';
    ofIssuer: Result := 'OpenID: ID token from another issuer ("' + Detail + '")';
    ofAudience: Result := 'OpenID: ID token not meant for this client';
    ofAuthorizedParty: Result := 'OpenID: ID token requested by someone else ("azp")';
    ofExpired: Result := 'OpenID: ID token expired or without expiry';
    ofIssuedAt: Result := 'OpenID: ID token without a date or with a future date';
    ofNotYetValid: Result := 'OpenID: ID token not valid yet';
    ofNonce: Result := 'OpenID: ID token with a "nonce" that is not ours';
  else
    Result := 'OpenID: ID token without a subject';
  end;
end;

function OidcPkceChallenge(const Verifier: string): string;
begin
  Result := AuthBase64UrlEncode(Sha256(Verifier));
end;

function OidcEncode(const Text: string): string;
const
  Digits = '0123456789ABCDEF';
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
      Builder.AppendByte(Code)
    else
      Builder.Append('%' + Copy(Digits, Code shr 4, 1) + Copy(Digits, Code and 15, 1));
  end;
  Result := Builder.ToString();
end;

function StartsWith(const Text, Head: string): Boolean;
begin
  Result := (Length(Text) >= Length(Head)) and (Copy(Text, 0, Length(Head)) = Head);
end;

function Short(const Text: string): string;
begin
  if Length(Text) > 200 then
    Result := Copy(Text, 0, 200) + '…'
  else
    Result := Text;
end;

function TextOf(Whole: TJSONObject; const Name: string): string;
var
  Found: TJSONData;
begin
  Result := '';
  Found := Whole.Find(Name);
  if (Found <> nil) and (Found.JSONType = jtString) then
    Result := Found.AsString;
end;

function TOidcClient.ErrorText(Fault: TOidcFault; Request: TOidcRequest; const Name, Detail: string; Status: Int;
  JwtProblem: TJwtProblem): string;
begin
  Result := OidcErrorText(Fault, Request, Name, Detail, Status, JwtProblem);
end;

procedure TOidcClient.Fail(Fault: TOidcFault; Request: TOidcRequest; const Name, Detail: string; Status: Int;
  JwtProblem: TJwtProblem);
begin
  raise EOidc.CreateFault(ErrorText(Fault, Request, Name, Detail, Status, JwtProblem), Fault, Request, Name, Detail, Status,
    JwtProblem);
end;

procedure TOidcClient.FailPlain(Fault: TOidcFault);
begin
  Fail(Fault, orNone, '', '', 0, jpNone);
end;

procedure TOidcClient.FailDetail(Fault: TOidcFault; const Detail: string);
begin
  Fail(Fault, orNone, '', Detail, 0, jpNone);
end;

constructor TOidcClient.Create(const Issuer, ClientId, ClientSecret, RedirectUri: string);
begin
  if (Issuer = '') or (ClientId = '') or (RedirectUri = '') then
    FailPlain(ofUsageClient);
  FIssuer := Issuer;
  FClientId := ClientId;
  FClientSecret := ClientSecret;
  FRedirectUri := RedirectUri;
  FScope := 'openid email profile';
  FLeeway := 60;
  FLock := TDbLock.Create();
end;

function TOidcClient.ClockSeconds: Int64;
begin
  Result := InstantNow().ToUnixMillis() div 1000;
end;

function TOidcClient.Fetch(const Method, Address, Body, Authorization: string; out Status: Int; out Answer: string): Boolean;
var
  Client: THttpClient;
  Headers: TList<string>;
  Response: THttpClientResponse;
begin
  Result := False;
  Status := 0;
  Answer := '';
  try
    Client := THttpClient.Create();
    { a redirect is not followed: the addresses are the ones the provider declares }
    Client.MaxRedirects := 0;
    Client.ConnectTimeoutMs := OidcConnectMs;
    Client.ReadTimeoutMs := OidcReadMs;
    if FTrustCaFile <> '' then
      Client.TrustCaFile := FTrustCaFile;
    Headers := TList<string>.Create();
    Headers.Add('Accept: application/json');
    if Body <> '' then
      Headers.Add('Content-Type: application/x-www-form-urlencoded');
    if Authorization <> '' then
      Headers.Add('Authorization: ' + Authorization);
    Response := Client.Request(Method, Address, Headers, Body);
    if Response <> nil then
    begin
      Status := Response.Status;
      Answer := Response.Body;
      Result := True;
    end;
  except
    on Problem: Exception do
    begin
      Result := False;
      Answer := Problem.Message;
    end;
  end;
end;

procedure TOidcClient.NeedAddress(const Address: string; Request: TOidcRequest; const Name: string);
begin
  if StartsWith(Address, 'https://') then
    Exit;
  if FAllowHttp and StartsWith(Address, 'http://') then
    Exit;
  Fail(ofNotHttps, Request, Name, Short(Address), 0, jpNone);
end;

{ A JSON answer of the provider. A status other than 200 is an error, with the reason the
  provider gives ("error", "error_description") but not the rest. }
function TOidcClient.AnswerOf(const Method, Address, Body, Authorization: string; Request: TOidcRequest): TJSONObject;
var
  Status: Int;
  Answer, Reason: string;
  Document: TJSONData;
begin
  NeedAddress(Address, Request, '');
  if not Fetch(Method, Address, Body, Authorization, Status, Answer) then
    Fail(ofNoAnswer, Request, '', Short(Answer), 0, jpNone);
  if Length(Answer) > OidcMaxAnswer then
    Fail(ofAnswerTooLong, Request, '', '', 0, jpNone);
  Document := nil;
  try
    Document := GetJSON(Answer);
  except
    on Problem: Exception do
      Document := nil;
  end;
  if (Document <> nil) and (Document.JSONType <> jtObject) then
    Document := nil;
  if Status <> 200 then
  begin
    Reason := '';
    if Document <> nil then
      Reason := Trim(TextOf(TJSONObject(Document), 'error') + ' ' + TextOf(TJSONObject(Document), 'error_description'));
    Fail(ofStatus, Request, '', Short(Reason), Status, jpNone);
  end;
  if Document = nil then
    Fail(ofNotJson, Request, '', '', 0, jpNone);
  Result := TJSONObject(Document);
end;

{ The document in which the provider declares its addresses (OpenID Connect Discovery 1.0). }
procedure TOidcClient.LoadDocument;
var
  Fresh: Boolean;
  Base, Authorization, Token, Keys: string;
  Whole: TJSONObject;
  Methods: TJSONData;
  Index: Int;
  InBody, Basic: Boolean;
begin
  FLock.Lock();
  try
    Fresh := (FDocumentAt > 0) and (ClockSeconds() - FDocumentAt < OidcDocumentSeconds);
  finally
    FLock.Unlock();
  end;
  if Fresh then
    Exit;
  Base := FIssuer;
  while (Base <> '') and (Base[Length(Base) - 1] = 47) do
    Base := Copy(Base, 0, Length(Base) - 1);
  Whole := AnswerOf('GET', Base + '/.well-known/openid-configuration', '', '', orDocument);
  { the document must be about the provider we asked, not another one }
  if TextOf(Whole, 'issuer') <> FIssuer then
    Fail(ofWrongIssuer, orNone, FIssuer, Short(TextOf(Whole, 'issuer')), 0, jpNone);
  Authorization := TextOf(Whole, 'authorization_endpoint');
  Token := TextOf(Whole, 'token_endpoint');
  Keys := TextOf(Whole, 'jwks_uri');
  NeedAddress(Authorization, orNone, 'authorization_endpoint');
  NeedAddress(Token, orNone, 'token_endpoint');
  NeedAddress(Keys, orNone, 'jwks_uri');
  { how to give the secret: in the header (what the standard wants from everybody) unless the
    provider declares it accepts it only in the body }
  InBody := False;
  Basic := False;
  Methods := Whole.Find('token_endpoint_auth_methods_supported');
  if (Methods <> nil) and (Methods.JSONType = jtArray) then
    for Index := 0 to Methods.Count - 1 do
      if TJSONArray(Methods).Items[Index].JSONType = jtString then
      begin
        if TJSONArray(Methods).Items[Index].AsString = 'client_secret_basic' then
          Basic := True;
        if TJSONArray(Methods).Items[Index].AsString = 'client_secret_post' then
          InBody := True;
      end;
  FLock.Lock();
  try
    FAuthorizationEndpoint := Authorization;
    FTokenEndpoint := Token;
    if FKeysUri <> Keys then
    begin
      FKeysUri := Keys;
      FKeys := '';
      FKeysAt := 0;
    end;
    FSecretInBody := InBody and not Basic;
    FDocumentAt := ClockSeconds();
  finally
    FLock.Unlock();
  end;
end;

{ The public keys of the provider (JWK Set, RFC 7517). Force: read them again even if they are
  there, but no more than once a minute (a token with a made-up "kid" must not start a request
  every time). }
procedure TOidcClient.LoadKeys(Force: Boolean);
var
  Address: string;
  Have: Boolean;
  Whole: TJSONObject;
  Found: TJSONData;
begin
  LoadDocument();
  FLock.Lock();
  try
    Address := FKeysUri;
    Have := FKeys <> '';
    if Have and Force and (ClockSeconds() - FKeysAt < OidcKeysRetrySeconds) then
      Force := False;
  finally
    FLock.Unlock();
  end;
  if Have and not Force then
    Exit;
  Whole := AnswerOf('GET', Address, '', '', orKeys);
  Found := Whole.Find('keys');
  if (Found = nil) or (Found.JSONType <> jtArray) then
    FailPlain(ofNoKeyList);
  FLock.Lock();
  try
    FKeys := Found.AsJSON();
    FKeysAt := ClockSeconds();
  finally
    FLock.Unlock();
  end;
end;

{ The RSA signing key with that name; without a name it counts only if the provider has just one. }
function TOidcClient.KeyOf(const KeyId: string; out Modulus, Exponent: string): Boolean;
var
  Text: string;
  Document: TJSONData;
  One: TJSONObject;
  Index, Candidates: Int;
begin
  Result := False;
  Modulus := '';
  Exponent := '';
  FLock.Lock();
  try
    Text := FKeys;
  finally
    FLock.Unlock();
  end;
  if Text = '' then
    Exit;
  Document := GetJSON(Text);
  Candidates := 0;
  for Index := 0 to Document.Count - 1 do
    if TJSONArray(Document).Items[Index].JSONType = jtObject then
    begin
      One := TJSONObject(TJSONArray(Document).Items[Index]);
      if (TextOf(One, 'kty') = 'RSA') and ((TextOf(One, 'use') = '') or (TextOf(One, 'use') = 'sig'))
        and ((KeyId = '') or (TextOf(One, 'kid') = KeyId)) then
      begin
        Candidates := Candidates + 1;
        if not (AuthBase64UrlDecode(TextOf(One, 'n'), Modulus) and AuthBase64UrlDecode(TextOf(One, 'e'), Exponent)) then
          Candidates := Candidates + 1000;
      end;
    end;
  Result := (Candidates = 1) and (Modulus <> '') and (Exponent <> '');
end;

function TOidcClient.AuthorizationUrl(const State, Nonce, Verifier: string): string;
var
  Address, Joiner: string;
begin
  if (State = '') or (Nonce = '') or (Length(Verifier) < 43) then
    FailPlain(ofUsageStart);
  LoadDocument();
  FLock.Lock();
  try
    Address := FAuthorizationEndpoint;
  finally
    FLock.Unlock();
  end;
  if Pos('?', Address) >= 0 then
    Joiner := '&'
  else
    Joiner := '?';
  Result := Address + Joiner + 'response_type=code&client_id=' + OidcEncode(FClientId)
    + '&redirect_uri=' + OidcEncode(FRedirectUri) + '&scope=' + OidcEncode(FScope)
    + '&state=' + OidcEncode(State) + '&nonce=' + OidcEncode(Nonce)
    + '&code_challenge=' + OidcPkceChallenge(Verifier) + '&code_challenge_method=S256';
end;

function TOidcClient.Redeem(const Code, Verifier, Nonce: string): TOidcClaims;
var
  Address, Body, Authorization, Token: string;
  InBody: Boolean;
  Whole: TJSONObject;
begin
  if Code = '' then
    FailPlain(ofNoCode);
  LoadDocument();
  FLock.Lock();
  try
    Address := FTokenEndpoint;
    InBody := FSecretInBody;
  finally
    FLock.Unlock();
  end;
  Body := 'grant_type=authorization_code&code=' + OidcEncode(Code) + '&redirect_uri=' + OidcEncode(FRedirectUri)
    + '&code_verifier=' + OidcEncode(Verifier);
  Authorization := '';
  if InBody or (FClientSecret = '') then
  begin
    Body := Body + '&client_id=' + OidcEncode(FClientId);
    if FClientSecret <> '' then
      Body := Body + '&client_secret=' + OidcEncode(FClientSecret);
  end
  else
    Authorization := 'Basic ' + Base64Encode(OidcEncode(FClientId) + ':' + OidcEncode(FClientSecret));
  Whole := AnswerOf('POST', Address, Body, Authorization, orExchange);
  Token := TextOf(Whole, 'id_token');
  if Token = '' then
    FailPlain(ofNoIdToken);
  Result := CheckIdToken(Token, Nonce);
end;

function TOidcClient.CheckIdToken(const Token, Nonce: string): TOidcClaims;
var
  Jwt: TJwt;
  Problem: TJwtProblem;
  Modulus, Exponent: string;
  Moment, Expires, Issued, NotBefore: Int64;
begin
  if not JwtRead(Token, Jwt, Problem) then
    Fail(ofTokenUnreadable, orNone, '', '', 0, Problem);
  { RS256 only: "none" and signatures with the shared secret (HS256) are never accepted }
  if Jwt.Algorithm <> 'RS256' then
    FailDetail(ofAlgorithm, Short(Jwt.Algorithm));
  LoadKeys(False);
  if not KeyOf(Jwt.KeyId, Modulus, Exponent) then
  begin
    { maybe the provider changed its keys }
    LoadKeys(True);
    if not KeyOf(Jwt.KeyId, Modulus, Exponent) then
      FailDetail(ofUnknownKey, Short(Jwt.KeyId));
  end;
  if not JwtSignedRs256(Jwt, Modulus, Exponent) then
    FailPlain(ofSignature);
  if Jwt.Text('iss') <> FIssuer then
    FailDetail(ofIssuer, Short(Jwt.Text('iss')));
  if not Jwt.AudienceHas(FClientId) then
    FailPlain(ofAudience);
  if ((Jwt.AudienceCount() > 1) or (Jwt.Text('azp') <> '')) and (Jwt.Text('azp') <> FClientId) then
    FailPlain(ofAuthorizedParty);
  Moment := ClockSeconds();
  if not Jwt.Number('exp', Expires) or (Moment >= Expires + FLeeway) then
    FailPlain(ofExpired);
  if not Jwt.Number('iat', Issued) or (Issued > Moment + FLeeway) then
    FailPlain(ofIssuedAt);
  if Jwt.Number('nbf', NotBefore) and (NotBefore > Moment + FLeeway) then
    FailPlain(ofNotYetValid);
  if (Nonce = '') or (Jwt.Text('nonce') <> Nonce) then
    FailPlain(ofNonce);
  if (Jwt.Text('sub') = '') or (Length(Jwt.Text('sub')) > 255) then
    FailPlain(ofSubject);
  Result := TOidcClaims.Create();
  Result.Issuer := FIssuer;
  Result.Subject := Jwt.Text('sub');
  Result.Email := Jwt.Text('email');
  Result.EmailVerified := Jwt.Flag('email_verified');
  Result.Name := Jwt.Text('name');
end;

initialization
  { HTTPS is done by the system's OpenSSL 3: here one only says it is the one; the library is
    loaded at the first request to a provider, not at start-up (who does not use OpenID does not
    need it) }
  InstallOpenSSLProvider();

end.
