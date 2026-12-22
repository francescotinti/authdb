{ The three stores on a real SQLite database in a temporary folder. With AUTHDB_TEST_PG,
  AUTHDB_TEST_MYSQL (MariaDB) and AUTHDB_TEST_MYSQL8 (MySQL), addresses like
  postgres://user:password@host:port/database, the same against real servers: the database is
  dirtied with the tables authdb_test_tokens, authdb_test_once, authdb_test_factor and
  authdb_test_codes. Without the variables that test checks nothing. }
unit authdb.store.tests;

interface

uses
  blaise.testing, SysUtils, StrUtils, Generics.Collections, IO.Files, basedb.target, basedb.connection,
  authdb.password, authdb.totp, authdb.store, authdb.tokens, authdb.once, authdb.secondfactor;

type
  TStoreTests = class(TTestCase)
  private
    FFolder: string;
    function Open: TDbConnection;
    function FaultOfIssue(Store: TTokenStore; Connection: TDbConnection; const Name, Scope: string; Days: Int): string;
    function FaultOfOnce(Store: TOnceStore; Connection: TDbConnection; const Purpose, Payload: string; Minutes: Int): string;
    procedure TokensOn(Connection: TDbConnection);
    procedure OnceOn(Connection: TDbConnection);
    procedure SecondFactorOn(Connection: TDbConnection);
    procedure OnServer(const Address: string);
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure TestTableNames;
    procedure TestScopes;
    procedure TestTokens;
    procedure TestOnce;
    procedure TestSecondFactor;
    procedure TestServers;
  end;

implementation

const
  { 2026-12-22 08:00:00 UTC, more or less: any moment will do }
  Start = 1797926400;

procedure TStoreTests.SetUp;
begin
  FFolder := ExcludeTrailingPathDelimiter(GetTempDir()) + '/authdb-' + IntToStr(GetProcessID());
  ForceDirectories(FFolder);
end;

procedure TStoreTests.TearDown;
begin
  DeleteTree(FFolder);
end;

function TStoreTests.Open: TDbConnection;
begin
  Result := TDbConnection.Create('test', DbParseTarget('test', FFolder + '/test.sqlite'), 0, 2000);
end;

procedure TStoreTests.TestTableNames;
var
  Refused: string;
begin
  AssertEquals('psp_tokens', StoreTableName('psp_tokens'));
  Refused := '';
  try
    TOnceStore.Create('once; drop table users');
  except
    on E: EAuthStore do
      if E.Fault = sfTableName then
        Refused := E.Detail;
  end;
  AssertEquals('once; drop table users', Refused);
  Refused := '';
  try
    TTokenStore.Create('1tokens', 'tk_');
  except
    on E: EAuthStore do
      Refused := E.Message;
  end;
  AssertEquals('a table name is made of letters, digits and underscores: 1tokens', Refused);
  Refused := '';
  try
    TSecondFactorStore.Create('factor', '');
  except
    on E: EAuthStore do
      Refused := 'refused';
  end;
  AssertEquals('refused', Refused);
end;

procedure TStoreTests.TestScopes;
var
  Word: string;
  Token: TToken;
begin
  AssertEquals('read write', TokenCleanScope(' Read,write  READ '));
  AssertEquals('', TokenCleanScope(' , '));
  AssertEquals('orders:read a-b_c.d', TokenCleanScope('orders:read a-b_c.d'));
  Word := '';
  try
    TokenCleanScope('read wri/te');
  except
    on E: EAuthStore do
      if E.Fault = sfScopeWord then
        Word := E.Detail;
  end;
  AssertEquals('wri/te', Word);
  Word := '';
  try
    TokenCleanScope(DupeString('a', 191));
  except
    on E: EAuthStore do
      if E.Fault = sfScopeTooLong then
        Word := 'too long';
  end;
  AssertEquals('too long', Word);
  Token := TToken.Create();
  Token.Scope := 'read write';
  AssertTrue(Token.HasScope('READ'));
  AssertTrue(Token.HasScope(' write '));
  AssertFalse(Token.HasScope('rea'));
  AssertFalse(Token.HasScope(''));
  AssertFalse(Token.HasScope('read write'));
end;

function TStoreTests.FaultOfIssue(Store: TTokenStore; Connection: TDbConnection; const Name, Scope: string; Days: Int): string;
var
  Token: TToken;
begin
  Result := 'none';
  try
    Store.Issue(Connection, 'ada', 1, Name, Scope, Days, Start, Token);
  except
    on E: EAuthStore do
      Result := IntToStr(Ord(E.Fault)) + ' ' + E.Detail;
  end;
end;

procedure TStoreTests.TokensOn(Connection: TDbConnection);
var
  Store: TTokenStore;
  First, Second, Short, UserId, Wrong: string;
  Version: Int64;
  Token, Found: TToken;
  Listed: TList<TToken>;
begin
  Store := TTokenStore.Create('authdb_test_tokens', 'tk_');
  Connection.Exec('drop table if exists authdb_test_tokens');
  Store.CreateTable(Connection);
  Store.CreateTable(Connection);
  AssertEquals(68, Store.TokenLength());

  First := Store.Issue(Connection, 'ada', 3, ' zeta ', 'Write, read', 0, Start, Token);
  AssertEquals(68, Length(First));
  AssertTrue(Store.WellFormed(First));
  AssertEquals('tk_' + Token.Id + '_', Copy(First, 0, 20));
  AssertEquals('zeta', Token.Name);
  AssertEquals('write read', Token.Scope);
  AssertEquals(0, Int(Token.ExpiresAt));
  AssertFalse(Store.WellFormed(''));
  AssertFalse(Store.WellFormed(Copy(First, 0, 67)));
  AssertFalse(Store.WellFormed('xx_' + Copy(First, 3, 65)));
  AssertFalse(Store.WellFormed(UpperCase(First)));
  AssertFalse(Store.WellFormed(ReplaceAll(First, '_', '-')));

  AssertTrue(Store.Find(Connection, First, Start + 10, UserId, Version, Found));
  AssertEquals('ada', UserId);
  AssertEquals(3, Int(Version));
  AssertEquals(Token.Id, Found.Id);
  AssertEquals('zeta', Found.Name);
  AssertTrue(Found.HasScope('read'));
  AssertEquals(0, Int(Found.LastUsedAt));
  { the right name with a wrong secret, and a name nobody has }
  Wrong := Copy(First, 0, 20) + DupeString('0', 48);
  AssertFalse(Store.Find(Connection, Wrong, Start + 10, UserId, Version, Found));
  AssertFalse(Store.Find(Connection, 'tk_' + DupeString('0', 16) + '_' + Copy(First, 20, 48), Start + 10, UserId, Version, Found));

  { the use is written the first time, then not before TouchSeconds }
  AssertTrue(Store.Find(Connection, First, Start + 10, UserId, Version, Found));
  Store.Touch(Connection, Found, Start + 10);
  AssertTrue(Store.Find(Connection, First, Start + 20, UserId, Version, Found));
  AssertEquals(10, Int(Found.LastUsedAt - Start));
  Store.Touch(Connection, Found, Start + 20);
  AssertTrue(Store.Find(Connection, First, Start + 400, UserId, Version, Found));
  AssertEquals(10, Int(Found.LastUsedAt - Start));
  Store.Touch(Connection, Found, Start + 400);
  AssertTrue(Store.Find(Connection, First, Start + 401, UserId, Version, Found));
  AssertEquals(400, Int(Found.LastUsedAt - Start));

  { one that expires }
  Short := Store.Issue(Connection, 'ada', 3, 'alpha', '', 2, Start, Token);
  AssertEquals(2 * 86400, Int(Token.ExpiresAt - Start));
  AssertTrue(Store.Find(Connection, Short, Start + 2 * 86400 - 1, UserId, Version, Found));
  AssertFalse(Store.Find(Connection, Short, Start + 2 * 86400, UserId, Version, Found));
  Second := Store.Issue(Connection, 'bob', 1, 'bob''s', 'read', 0, Start, Token);

  Listed := Store.List(Connection, 'ada');
  AssertEquals(2, Listed.Count);
  { by name: the order of upper and lower case is the database's }
  AssertEquals('alpha', Listed[0].Name);
  AssertEquals('zeta', Listed[1].Name);
  AssertEquals('write read', Listed[1].Scope);
  AssertEquals(0, Store.List(Connection, 'nobody').Count);

  { the faults, in the order they are looked for }
  AssertEquals(IntToStr(Ord(sfTokenName)) + ' ', FaultOfIssue(Store, Connection, '  ', 'bad/scope', -1));
  AssertEquals(IntToStr(Ord(sfTokenName)) + ' ', FaultOfIssue(Store, Connection, DupeString('n', 101), '', 0));
  AssertEquals(IntToStr(Ord(sfScopeWord)) + ' bad/scope', FaultOfIssue(Store, Connection, 'name', 'bad/scope', -1));
  AssertEquals(IntToStr(Ord(sfTokenDays)) + ' ', FaultOfIssue(Store, Connection, 'name', '', -1));
  AssertEquals(IntToStr(Ord(sfTokenDays)) + ' ', FaultOfIssue(Store, Connection, 'name', '', 3661));
  Store.MaxPerUser := 2;
  AssertEquals(IntToStr(Ord(sfTooManyTokens)) + ' 2', FaultOfIssue(Store, Connection, 'name', '', 0));
  Store.MaxPerUser := 50;

  { revoking: only one's own, only once }
  Listed := Store.List(Connection, 'bob');
  AssertFalse(Store.Revoke(Connection, Listed[0].Id, 'ada'));
  AssertTrue(Store.Find(Connection, Second, Start, UserId, Version, Found));
  AssertTrue(Store.Revoke(Connection, Listed[0].Id, 'bob'));
  AssertFalse(Store.Revoke(Connection, Listed[0].Id, 'bob'));
  AssertFalse(Store.Find(Connection, Second, Start, UserId, Version, Found));
  AssertEquals(0, Store.List(Connection, 'bob').Count);

  { purge: the revoked one at once, the expired one after the days asked }
  AssertEquals(1, Store.Purge(Connection, 30, Start + 3 * 86400));
  AssertEquals(2, Store.List(Connection, 'ada').Count);
  AssertEquals(1, Store.Purge(Connection, 30, Start + 33 * 86400));
  AssertEquals(1, Store.List(Connection, 'ada').Count);
  Wrong := '';
  try
    Store.Purge(Connection, -1, Start);
  except
    on E: EAuthStore do
      if E.Fault = sfPurgeDays then
        Wrong := 'refused';
  end;
  AssertEquals('refused', Wrong);

  Store.Issue(Connection, 'ada', 3, 'beta', '', 0, Start, Token);
  AssertEquals(2, Store.RevokeAll(Connection, 'ada'));
  AssertEquals(0, Store.RevokeAll(Connection, 'ada'));
  AssertFalse(Store.Find(Connection, First, Start, UserId, Version, Found));
  Connection.Exec('drop table authdb_test_tokens');
end;

function TStoreTests.FaultOfOnce(Store: TOnceStore; Connection: TDbConnection; const Purpose, Payload: string; Minutes: Int): string;
begin
  Result := 'none';
  try
    Store.Issue(Connection, Purpose, Payload, Minutes, Start);
  except
    on E: EAuthStore do
      Result := IntToStr(Ord(E.Fault));
  end;
end;

procedure TStoreTests.OnceOn(Connection: TDbConnection);
var
  Store: TOnceStore;
  Value, Other, Payload: string;
begin
  Store := TOnceStore.Create('authdb_test_once');
  Connection.Exec('drop table if exists authdb_test_once');
  Store.CreateTable(Connection);
  Store.CreateTable(Connection);

  Value := Store.Issue(Connection, 'reset', 'ada', 30, Start);
  AssertEquals(64, Length(Value));
  AssertTrue(Store.Peek(Connection, 'reset', Value, Start + 60, Payload));
  AssertEquals('ada', Payload);
  AssertTrue(Store.Peek(Connection, 'reset', Value, Start + 60, Payload));
  { born for one thing, it does not open another }
  AssertFalse(Store.Peek(Connection, 'invite', Value, Start + 60, Payload));
  AssertEquals('', Payload);
  AssertFalse(Store.Consume(Connection, 'invite', Value, Start + 60, Payload));
  AssertFalse(Store.Peek(Connection, 'reset', DupeString('0', 64), Start + 60, Payload));
  { it expires }
  AssertTrue(Store.Peek(Connection, 'reset', Value, Start + 1799, Payload));
  AssertFalse(Store.Peek(Connection, 'reset', Value, Start + 1800, Payload));
  AssertFalse(Store.Consume(Connection, 'reset', Value, Start + 1800, Payload));
  { it is good once }
  AssertTrue(Store.Consume(Connection, 'reset', Value, Start + 60, Payload));
  AssertEquals('ada', Payload);
  AssertFalse(Store.Consume(Connection, 'reset', Value, Start + 60, Payload));
  AssertEquals('', Payload);
  AssertFalse(Store.Peek(Connection, 'reset', Value, Start + 60, Payload));

  { asking again drops the older ones of the same user }
  Value := Store.Issue(Connection, 'reset', 'ada', 30, Start);
  Other := Store.Issue(Connection, 'reset', 'ada', 30, Start);
  Store.Issue(Connection, 'reset', 'bob', 30, Start);
  Store.Issue(Connection, 'invite', 'ada', 30, Start);
  AssertEquals(2, Store.Drop(Connection, 'reset', 'ada'));
  AssertEquals(0, Store.Drop(Connection, 'reset', 'ada'));
  AssertFalse(Store.Peek(Connection, 'reset', Other, Start, Payload));
  { issuing deletes the expired ones of anybody: bob's and the invitation }
  Value := Store.Issue(Connection, 'reset', 'eve', 1, Start + 3600);
  AssertEquals(0, Store.Drop(Connection, 'reset', 'bob'));
  AssertEquals(0, Store.Drop(Connection, 'invite', 'ada'));
  AssertEquals(1, Store.Drop(Connection, 'reset', 'eve'));

  AssertEquals(IntToStr(Ord(sfOncePurpose)), FaultOfOnce(Store, Connection, ' ', '', 0));
  AssertEquals(IntToStr(Ord(sfOncePurpose)), FaultOfOnce(Store, Connection, DupeString('p', 65), '', 1));
  AssertEquals(IntToStr(Ord(sfOncePayload)), FaultOfOnce(Store, Connection, 'reset', DupeString('p', 191), 0));
  AssertEquals(IntToStr(Ord(sfOnceMinutes)), FaultOfOnce(Store, Connection, 'reset', '', 0));
  AssertEquals(IntToStr(Ord(sfOnceMinutes)), FaultOfOnce(Store, Connection, 'reset', '', 525601));
  AssertEquals('none', FaultOfOnce(Store, Connection, 'reset', '', 525600));
  Connection.Exec('drop table authdb_test_once');
end;

procedure TStoreTests.SecondFactorOn(Connection: TDbConnection);
var
  Store: TSecondFactorStore;
  Secret, Again, Bytes, Refused: string;
  Active: Boolean;
  LastStep, CreatedAt: Int64;
  Codes, Fresh: TList<String>;
begin
  Store := TSecondFactorStore.Create('authdb_test_factor', 'authdb_test_codes');
  Connection.Exec('drop table if exists authdb_test_factor');
  Connection.Exec('drop table if exists authdb_test_codes');
  Store.CreateTables(Connection);
  Store.CreateTables(Connection);

  AssertFalse(Store.IsActive(Connection, 'ada'));
  AssertFalse(Store.IsActive(Connection, ''));
  AssertFalse(Store.Verify(Connection, 'ada', '123456', Start));
  AssertFalse(Store.Confirm(Connection, 'ada', '123456', Start, nil));
  AssertFalse(Store.Disable(Connection, 'ada'));

  Secret := Store.Start(Connection, 'ada', Start);
  AssertEquals(32, Length(Secret));
  AssertTrue(AuthBase32Decode(Secret, Bytes));
  { asked again before confirming: the same; a day later: another }
  AssertEquals(Secret, Store.Start(Connection, 'ada', Start + 86400));
  Again := Store.Start(Connection, 'ada', Start + 86401);
  AssertTrue(Again <> Secret);
  Secret := Again;
  AssertTrue(AuthBase32Decode(Secret, Bytes));
  AssertTrue(Store.Read(Connection, 'ada', Again, Active, LastStep, CreatedAt));
  AssertEquals(Secret, Again);
  AssertFalse(Active);
  AssertEquals(86401, Int(CreatedAt - Start));
  { not confirmed yet: no code is asked, none is good }
  AssertFalse(Store.IsActive(Connection, 'ada'));
  AssertFalse(Store.Verify(Connection, 'ada', TotpCode(Bytes, Start), Start));

  Codes := TList<String>.Create();
  AssertFalse(Store.Confirm(Connection, 'ada', '000000x', Start, Codes));
  AssertEquals(0, Codes.Count);
  AssertTrue(Store.Confirm(Connection, 'ada', ' ' + TotpCode(Bytes, Start) + ' ', Start, Codes));
  AssertEquals(10, Codes.Count);
  AssertTrue(Codes[0] <> Codes[1]);
  AssertTrue(Store.IsActive(Connection, 'ada'));
  AssertFalse(Store.Confirm(Connection, 'ada', TotpCode(Bytes, Start), Start, nil));
  AssertEquals(10, Store.BackupCodesLeft(Connection, 'ada'));
  Refused := '';
  try
    Store.Start(Connection, 'ada', Start);
  except
    on E: EAuthStore do
      if E.Fault = sfSecondFactorActive then
        Refused := 'refused';
  end;
  AssertEquals('refused', Refused);

  { the code that confirmed is spent; the next one is good once }
  AssertFalse(Store.Verify(Connection, 'ada', TotpCode(Bytes, Start), Start));
  AssertFalse(Store.Verify(Connection, 'ada', '', Start + 30));
  AssertTrue(Store.Verify(Connection, 'ada', TotpCode(Bytes, Start + 30), Start + 30));
  AssertFalse(Store.Verify(Connection, 'ada', TotpCode(Bytes, Start + 30), Start + 30));
  AssertTrue(Store.Verify(Connection, 'ada', TotpCode(Bytes, Start + 90), Start + 90));
  { one of another user's secret }
  AssertFalse(Store.Verify(Connection, 'bob', TotpCode(Bytes, Start + 120), Start + 120));

  { a backup code: once, and only its owner's }
  AssertFalse(Store.Verify(Connection, 'bob', Codes[3], Start + 120));
  AssertTrue(Store.Verify(Connection, 'ada', Codes[3], Start + 120));
  AssertFalse(Store.Verify(Connection, 'ada', Codes[3], Start + 120));
  AssertEquals(9, Store.BackupCodesLeft(Connection, 'ada'));
  Fresh := TList<String>.Create();
  Store.NewBackupCodes(Connection, 'ada', Fresh);
  AssertEquals(10, Fresh.Count);
  AssertEquals(10, Store.BackupCodesLeft(Connection, 'ada'));
  AssertFalse(Store.Verify(Connection, 'ada', Codes[4], Start + 120));
  AssertTrue(Store.Verify(Connection, 'ada', LowerCase(Fresh[0]), Start + 120));

  AssertTrue(Store.Disable(Connection, 'ada'));
  AssertFalse(Store.Disable(Connection, 'ada'));
  AssertFalse(Store.IsActive(Connection, 'ada'));
  AssertEquals(0, Store.BackupCodesLeft(Connection, 'ada'));
  AssertFalse(Store.Verify(Connection, 'ada', Fresh[1], Start + 120));
  Connection.Exec('drop table authdb_test_factor');
  Connection.Exec('drop table authdb_test_codes');
end;

procedure TStoreTests.TestTokens;
var
  Connection: TDbConnection;
begin
  Connection := Open();
  TokensOn(Connection);
  Connection.Close();
end;

procedure TStoreTests.TestOnce;
var
  Connection: TDbConnection;
begin
  Connection := Open();
  OnceOn(Connection);
  Connection.Close();
end;

procedure TStoreTests.TestSecondFactor;
var
  Connection: TDbConnection;
begin
  Connection := Open();
  SecondFactorOn(Connection);
  Connection.Close();
end;

procedure TStoreTests.OnServer(const Address: string);
var
  Target: TDbTarget;
  Connection: TDbConnection;
begin
  if Address = '' then
    Exit;
  Target := DbParseTarget('server', Address);
  DbLoadDriver(Target.Kind);
  Connection := TDbConnection.Create('server', Target, 0, 2000);
  TokensOn(Connection);
  OnceOn(Connection);
  SecondFactorOn(Connection);
  { inside a transaction of the caller: undone with it }
  Connection.Exec('drop table if exists authdb_test_once');
  TOnceStore.Create('authdb_test_once').CreateTable(Connection);
  Connection.BeginTransaction();
  TOnceStore.Create('authdb_test_once').Issue(Connection, 'reset', 'ada', 5, Start);
  Connection.Rollback();
  AssertEquals(0, TOnceStore.Create('authdb_test_once').Drop(Connection, 'reset', 'ada'));
  Connection.Exec('drop table authdb_test_once');
  Connection.Close();
end;

procedure TStoreTests.TestServers;
begin
  OnServer(DbEnvironment('AUTHDB_TEST_PG'));
  OnServer(DbEnvironment('AUTHDB_TEST_MYSQL'));
  OnServer(DbEnvironment('AUTHDB_TEST_MYSQL8'));
end;

initialization
  RegisterTest(TStoreTests);

end.
