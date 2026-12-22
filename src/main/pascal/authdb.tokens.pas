{ Personal tokens for an API: a text the user creates, shows once and can revoke.

  A token is the prefix, sixteen hexadecimal digits that name it (they are shown in lists and are
  what revokes it), an underscore and 48 digits of secret. The table keeps only its SHA-256.
  Moments are seconds since 1970; 0 = never. The table is the same on SQLite, PostgreSQL and
  MySQL. }
unit authdb.tokens;

interface

uses
  SysUtils, StrUtils, Generics.Collections, Security.Crypto, basedb.connection, authdb.password, authdb.store;

const
  TokenNameMaxLength = 100;
  TokenScopeMaxLength = 190;
  TokenMaxDays = 3660;

type
  { A token as lists show it: the secret is not there (it is seen once, when it is born). }
  TToken = class
  public
    Id, Name: string;
    { the scopes, lower case, separated by one space }
    Scope: string;
    { seconds since 1970; 0 = never }
    CreatedAt, ExpiresAt, LastUsedAt: Int64;
    { Case does not count; an empty scope is held by nobody. }
    function HasScope(const Wanted: string): Boolean;
  end;

  TTokenStore = class
  private
    FTable, FPrefix: string;
  public
    { how many tokens not revoked a user may have }
    MaxPerUser: Int;
    { every how many seconds Touch rewrites the last use: not one write per request }
    TouchSeconds: Int;
    constructor Create(const TableName, TokenPrefix: string);
    { "create table if not exists …", for a migration. }
    function TableSql: string;
    procedure CreateTable(Connection: TDbConnection);
    { The length of a token, and whether a text has its shape (nothing is read). }
    function TokenLength: Int;
    function WellFormed(const Given: string): Boolean;
    { A new token for this user: the returned text is the only time the secret is seen.
      UserVersion is a number of the caller that grows when the user's password changes: Find
      gives it back, and the caller refuses a token born under another version. DaysValid 0 = no
      expiry. An EAuthStore for a bad name, scope or number of days, or when the user has
      MaxPerUser already. }
    function Issue(Connection: TDbConnection; const UserId: string; UserVersion: Int; const Name, Scope: string;
      DaysValid: Int; Now: Int64; out Token: TToken): string;
    { The token of a request: true if it exists, the secret is right, it is not revoked and not
      expired. The secret is compared in constant time, also for a token that does not exist.
      Whether the user still counts is the caller's question. }
    function Find(Connection: TDbConnection; const Given: string; Now: Int64; out UserId: string;
      out UserVersion: Int64; out Token: TToken): Boolean;
    { Records the use, if the last one recorded is older than TouchSeconds. }
    procedure Touch(Connection: TDbConnection; Token: TToken; Now: Int64);
    { The tokens of a user that are not revoked, by name. }
    function List(Connection: TDbConnection; const UserId: string): TList<TToken>;
    function Revoke(Connection: TDbConnection; const Id, UserId: string): Boolean;
    function RevokeAll(Connection: TDbConnection; const UserId: string): Int;
    { Deletes the revoked ones, and those expired for more than Days days; how many. }
    function Purge(Connection: TDbConnection; Days: Int; Now: Int64): Int;
  end;

{ The scopes as they are stored: lower-case words separated by one space, each once. Commas
  count as spaces. An EAuthStore for a word with a character that is not a letter, a digit or
  one of - _ . : }
function TokenCleanScope(const Scope: string): string;
function TokenScopeHas(const Scopes, Wanted: string): Boolean;

implementation

const
  IdDigits = 16;
  SecretDigits = 48;

function TokenScopeHas(const Scopes, Wanted: string): Boolean;
var
  Word: string;
begin
  Word := LowerCase(Trim(Wanted));
  if (Word = '') or (Pos(' ', Word) >= 0) then
    Exit(False);
  Result := Pos(' ' + Word + ' ', ' ' + Scopes + ' ') >= 0;
end;

function TokenCleanScope(const Scope: string): string;
var
  Parts: TList<String>;
  Index, Position, Code: Int;
  Word: string;
begin
  Result := '';
  Parts := SplitChar(ReplaceAll(LowerCase(Scope), ',', ' '), 32);
  for Index := 0 to Parts.Count - 1 do
  begin
    Word := Trim(Parts[Index]);
    if Word = '' then
      Continue;
    for Position := 0 to Length(Word) - 1 do
    begin
      Code := Word[Position];
      if not (((Code >= 97) and (Code <= 122)) or ((Code >= 48) and (Code <= 57)) or (Code = 45) or (Code = 95)
        or (Code = 46) or (Code = 58)) then
        raise EAuthStore.CreateFault(sfScopeWord, Word);
    end;
    if TokenScopeHas(Result, Word) then
      Continue;
    if Result <> '' then
      Result := Result + ' ';
    Result := Result + Word;
  end;
  if Length(Result) > TokenScopeMaxLength then
    raise EAuthStore.CreateFault(sfScopeTooLong, '');
end;

function TToken.HasScope(const Wanted: string): Boolean;
begin
  Result := TokenScopeHas(Scope, Wanted);
end;

constructor TTokenStore.Create(const TableName, TokenPrefix: string);
begin
  FTable := StoreTableName(TableName);
  FPrefix := TokenPrefix;
  MaxPerUser := 50;
  TouchSeconds := 300;
end;

function TTokenStore.TableSql: string;
begin
  Result := 'create table if not exists ' + FTable + ' (id varchar(32) not null primary key, '
    + 'user_id varchar(190) not null, user_version integer not null, name varchar(190) not null, '
    + 'token_hash varchar(64) not null, scope varchar(190) not null, created_at bigint not null, '
    + 'expires_at bigint not null, last_used_at bigint not null, revoked integer not null)';
end;

procedure TTokenStore.CreateTable(Connection: TDbConnection);
begin
  Connection.Exec(TableSql());
end;

function TTokenStore.TokenLength: Int;
begin
  Result := Length(FPrefix) + IdDigits + 1 + SecretDigits;
end;

function TTokenStore.WellFormed(const Given: string): Boolean;
var
  Position, Code, Underscore: Int;
begin
  Result := False;
  Underscore := Length(FPrefix) + IdDigits;
  if (Length(Given) <> TokenLength()) or (Copy(Given, 0, Length(FPrefix)) <> FPrefix) or (Given[Underscore] <> 95) then
    Exit;
  for Position := Length(FPrefix) to Length(Given) - 1 do
  begin
    Code := Given[Position];
    if (Position <> Underscore) and not (((Code >= 48) and (Code <= 57)) or ((Code >= 97) and (Code <= 102))) then
      Exit;
  end;
  Result := True;
end;

function TTokenStore.Issue(Connection: TDbConnection; const UserId: string; UserVersion: Int; const Name, Scope: string;
  DaysValid: Int; Now: Int64; out Token: TToken): string;
var
  Title, Clean, Raw: string;
  Statement: TDbStatement;
  Count: Int64;
begin
  Token := nil;
  Title := Trim(Name);
  if (Title = '') or (Length(Title) > TokenNameMaxLength) then
    raise EAuthStore.CreateFault(sfTokenName, '');
  Clean := TokenCleanScope(Scope);
  if (DaysValid < 0) or (DaysValid > TokenMaxDays) then
    raise EAuthStore.CreateFault(sfTokenDays, '');
  Count := 0;
  Statement := Connection.Prepare('select count(*) as how_many from ' + FTable + ' where user_id = :user_id and revoked = 0');
  try
    Statement.BindText('user_id', UserId);
    if Statement.Next() then
      Count := Statement.AsInteger(0);
  finally
    Statement.Close();
  end;
  if Count >= MaxPerUser then
    raise EAuthStore.CreateFault(sfTooManyTokens, IntToStr(MaxPerUser));
  Raw := AuthRandomToken();
  Token := TToken.Create();
  Token.Id := Copy(Raw, 0, IdDigits);
  Token.Name := Title;
  Token.Scope := Clean;
  Token.CreatedAt := Now;
  Token.ExpiresAt := 0;
  if DaysValid > 0 then
    Token.ExpiresAt := Now + Int64(DaysValid) * 86400;
  Token.LastUsedAt := 0;
  Result := FPrefix + Token.Id + '_' + Copy(Raw, IdDigits, SecretDigits);
  Statement := Connection.Prepare('insert into ' + FTable + ' (id, user_id, user_version, name, token_hash, scope, '
    + 'created_at, expires_at, last_used_at, revoked) values (:id, :user_id, :user_version, :name, :token_hash, :scope, '
    + ':created_at, :expires_at, 0, 0)');
  Statement.BindText('id', Token.Id);
  Statement.BindText('user_id', UserId);
  Statement.BindInteger('user_version', UserVersion);
  Statement.BindText('name', Title);
  Statement.BindText('token_hash', AuthTokenHash(Result));
  Statement.BindText('scope', Clean);
  Statement.BindInteger('created_at', Token.CreatedAt);
  Statement.BindInteger('expires_at', Token.ExpiresAt);
  StoreExecute(Statement);
end;

function TTokenStore.Find(Connection: TDbConnection; const Given: string; Now: Int64; out UserId: string;
  out UserVersion: Int64; out Token: TToken): Boolean;
var
  Hash: string;
  Revoked: Int64;
  Statement: TDbStatement;
  Known: Boolean;
begin
  Result := False;
  UserId := '';
  UserVersion := 0;
  Hash := '';
  Revoked := 1;
  Token := TToken.Create();
  Token.Id := Copy(Given, Length(FPrefix), IdDigits);
  Statement := Connection.Prepare('select user_id, user_version, name, token_hash, scope, created_at, expires_at, '
    + 'last_used_at, revoked from ' + FTable + ' where id = :id');
  try
    Statement.BindText('id', Token.Id);
    Known := Statement.Next();
    if Known then
    begin
      UserId := Statement.AsText(0);
      UserVersion := Statement.AsInteger(1);
      Token.Name := Statement.AsText(2);
      Hash := Statement.AsText(3);
      Token.Scope := Statement.AsText(4);
      Token.CreatedAt := Statement.AsInteger(5);
      Token.ExpiresAt := Statement.AsInteger(6);
      Token.LastUsedAt := Statement.AsInteger(7);
      Revoked := Statement.AsInteger(8);
    end;
  finally
    Statement.Close();
  end;
  { the hash is always compared, also for a token that is not there: in constant time }
  if not ConstantTimeEqual(AuthTokenHash(Given), Hash) or not Known then
    Exit;
  if (Revoked <> 0) or ((Token.ExpiresAt <> 0) and (Token.ExpiresAt <= Now)) then
    Exit;
  Result := True;
end;

procedure TTokenStore.Touch(Connection: TDbConnection; Token: TToken; Now: Int64);
var
  Statement: TDbStatement;
begin
  if Now - Token.LastUsedAt < TouchSeconds then
    Exit;
  Statement := Connection.Prepare('update ' + FTable + ' set last_used_at = :now where id = :id');
  Statement.BindInteger('now', Now);
  Statement.BindText('id', Token.Id);
  StoreExecute(Statement);
  Token.LastUsedAt := Now;
end;

function TTokenStore.List(Connection: TDbConnection; const UserId: string): TList<TToken>;
var
  Statement: TDbStatement;
  Token: TToken;
begin
  Result := TList<TToken>.Create();
  Statement := Connection.Prepare('select id, name, scope, created_at, expires_at, last_used_at from ' + FTable
    + ' where user_id = :user_id and revoked = 0 order by name, id');
  try
    Statement.BindText('user_id', UserId);
    while Statement.Next() do
    begin
      Token := TToken.Create();
      Token.Id := Statement.AsText(0);
      Token.Name := Statement.AsText(1);
      Token.Scope := Statement.AsText(2);
      Token.CreatedAt := Statement.AsInteger(3);
      Token.ExpiresAt := Statement.AsInteger(4);
      Token.LastUsedAt := Statement.AsInteger(5);
      Result.Add(Token);
    end;
  finally
    Statement.Close();
  end;
end;

function TTokenStore.Revoke(Connection: TDbConnection; const Id, UserId: string): Boolean;
var
  Statement: TDbStatement;
begin
  Statement := Connection.Prepare('update ' + FTable + ' set revoked = 1 where id = :id and user_id = :user_id and revoked = 0');
  Statement.BindText('id', Id);
  Statement.BindText('user_id', UserId);
  Result := StoreExecute(Statement) > 0;
end;

function TTokenStore.RevokeAll(Connection: TDbConnection; const UserId: string): Int;
var
  Statement: TDbStatement;
begin
  Statement := Connection.Prepare('update ' + FTable + ' set revoked = 1 where user_id = :user_id and revoked = 0');
  Statement.BindText('user_id', UserId);
  Result := StoreExecute(Statement);
end;

function TTokenStore.Purge(Connection: TDbConnection; Days: Int; Now: Int64): Int;
var
  Statement: TDbStatement;
begin
  if Days < 0 then
    raise EAuthStore.CreateFault(sfPurgeDays, '');
  Statement := Connection.Prepare('delete from ' + FTable + ' where revoked <> 0 or (expires_at <> 0 and expires_at <= :limit_at)');
  Statement.BindInteger('limit_at', Now - Int64(Days) * 86400);
  Result := StoreExecute(Statement);
end;

end.
