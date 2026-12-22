{ The second factor of each user: the secret of the time-based codes (authdb.totp) and the
  backup codes.

  The secret is kept in Base32 and readable: it is what the codes are computed from. A secret is
  born inactive (Start), becomes active when the user proves the application has it (Confirm),
  and from then on Verify asks for a code. A code is good once: the table remembers the last
  time step used. Of the backup codes only the SHA-256 is kept; each is good once. }
unit authdb.secondfactor;

interface

uses
  SysUtils, Generics.Collections, basedb.connection, authdb.password, authdb.totp, authdb.store;

type
  TSecondFactorStore = class
  private
    FTable, FCodesTable: string;
    function CodeHash(const UserId, Code: string): string;
  public
    { how many backup codes are written at a time }
    BackupCodes: Int;
    { a secret that was never confirmed is replaced by a new one after this many seconds }
    UnconfirmedSeconds: Int;
    constructor Create(const TableName, CodesTableName: string);
    function TableSql: string;
    function CodesTableSql: string;
    procedure CreateTables(Connection: TDbConnection);
    { The row of a user, if there is one. }
    function Read(Connection: TDbConnection; const UserId: string; out Secret: string; out Active: Boolean;
      out LastStep, CreatedAt: Int64): Boolean;
    function IsActive(Connection: TDbConnection; const UserId: string): Boolean;
    { The secret to put in the application (Base32): a new one, or the one already waiting to be
      confirmed. An EAuthStore if the second factor is already active. }
    function Start(Connection: TDbConnection; const UserId: string; Now: Int64): string;
    { The first code from the application: activates, and writes new backup codes (added to
      Codes if it is not nil: it is the only time they are seen). False if the code is wrong or
      there is nothing to confirm. }
    function Confirm(Connection: TDbConnection; const UserId, Code: string; Now: Int64; Codes: TList<String>): Boolean;
    { A code at login: of the application (once per time step) or a backup code (spent). False
      if the second factor is not active. }
    function Verify(Connection: TDbConnection; const UserId, Code: string; Now: Int64): Boolean;
    { Replaces the backup codes with new ones. }
    procedure NewBackupCodes(Connection: TDbConnection; const UserId: string; Codes: TList<String>);
    function BackupCodesLeft(Connection: TDbConnection; const UserId: string): Int;
    { Removes secret and backup codes; true if there was a secret. }
    function Disable(Connection: TDbConnection; const UserId: string): Boolean;
  end;

implementation

constructor TSecondFactorStore.Create(const TableName, CodesTableName: string);
begin
  FTable := StoreTableName(TableName);
  FCodesTable := StoreTableName(CodesTableName);
  BackupCodes := 10;
  UnconfirmedSeconds := 86400;
end;

function TSecondFactorStore.TableSql: string;
begin
  Result := 'create table if not exists ' + FTable + ' (user_id varchar(190) not null primary key, '
    + 'secret varchar(64) not null, active integer not null, last_step bigint not null, created_at bigint not null)';
end;

function TSecondFactorStore.CodesTableSql: string;
begin
  Result := 'create table if not exists ' + FCodesTable + ' (code_hash varchar(64) not null primary key, '
    + 'user_id varchar(190) not null)';
end;

procedure TSecondFactorStore.CreateTables(Connection: TDbConnection);
begin
  Connection.Exec(TableSql());
  Connection.Exec(CodesTableSql());
end;

function TSecondFactorStore.CodeHash(const UserId, Code: string): string;
begin
  Result := AuthTokenHash(UserId + ':' + TotpCleanCode(Code));
end;

function TSecondFactorStore.Read(Connection: TDbConnection; const UserId: string; out Secret: string; out Active: Boolean;
  out LastStep, CreatedAt: Int64): Boolean;
var
  Statement: TDbStatement;
begin
  Secret := '';
  Active := False;
  LastStep := 0;
  CreatedAt := 0;
  Statement := Connection.Prepare('select secret, active, last_step, created_at from ' + FTable + ' where user_id = :user_id');
  try
    Statement.BindText('user_id', UserId);
    Result := Statement.Next();
    if Result then
    begin
      Secret := Statement.AsText(0);
      Active := Statement.AsInteger(1) <> 0;
      LastStep := Statement.AsInteger(2);
      CreatedAt := Statement.AsInteger(3);
    end;
  finally
    Statement.Close();
  end;
end;

function TSecondFactorStore.IsActive(Connection: TDbConnection; const UserId: string): Boolean;
var
  Secret: string;
  Active: Boolean;
  LastStep, CreatedAt: Int64;
begin
  Result := (UserId <> '') and Read(Connection, UserId, Secret, Active, LastStep, CreatedAt) and Active;
end;

function TSecondFactorStore.Start(Connection: TDbConnection; const UserId: string; Now: Int64): string;
var
  Secret: string;
  Active, Fresh: Boolean;
  LastStep, CreatedAt: Int64;
  Statement: TDbStatement;
begin
  Fresh := True;
  if Read(Connection, UserId, Secret, Active, LastStep, CreatedAt) then
  begin
    if Active then
      raise EAuthStore.CreateFault(sfSecondFactorActive, '');
    if Now - CreatedAt <= UnconfirmedSeconds then
      Fresh := False
    else
    begin
      Statement := Connection.Prepare('delete from ' + FTable + ' where user_id = :user_id and active = 0');
      Statement.BindText('user_id', UserId);
      StoreExecute(Statement);
    end;
  end;
  if Fresh then
  begin
    Secret := TotpNewSecret();
    Statement := Connection.Prepare('insert into ' + FTable + ' (user_id, secret, active, last_step, created_at) '
      + 'values (:user_id, :secret, 0, 0, :created_at)');
    Statement.BindText('user_id', UserId);
    Statement.BindText('secret', Secret);
    Statement.BindInteger('created_at', Now);
    StoreExecute(Statement);
  end;
  Result := Secret;
end;

procedure TSecondFactorStore.NewBackupCodes(Connection: TDbConnection; const UserId: string; Codes: TList<String>);
var
  Statement: TDbStatement;
  Index: Int;
  Code: string;
begin
  Statement := Connection.Prepare('delete from ' + FCodesTable + ' where user_id = :user_id');
  Statement.BindText('user_id', UserId);
  StoreExecute(Statement);
  for Index := 1 to BackupCodes do
  begin
    Code := TotpBackupCode();
    Statement := Connection.Prepare('insert into ' + FCodesTable + ' (code_hash, user_id) values (:code_hash, :user_id)');
    Statement.BindText('code_hash', CodeHash(UserId, Code));
    Statement.BindText('user_id', UserId);
    StoreExecute(Statement);
    if Codes <> nil then
      Codes.Add(Code);
  end;
end;

function TSecondFactorStore.Confirm(Connection: TDbConnection; const UserId, Code: string; Now: Int64;
  Codes: TList<String>): Boolean;
var
  Secret, Bytes: string;
  Active: Boolean;
  LastStep, CreatedAt, Step: Int64;
  Statement: TDbStatement;
begin
  Result := False;
  if not Read(Connection, UserId, Secret, Active, LastStep, CreatedAt) or Active then
    Exit;
  if not AuthBase32Decode(Secret, Bytes) or not TotpMatch(Bytes, TotpCleanCode(Code), Now, Step) then
    Exit;
  Statement := Connection.Prepare('update ' + FTable + ' set active = 1, last_step = :step where user_id = :user_id and active = 0');
  Statement.BindInteger('step', Step);
  Statement.BindText('user_id', UserId);
  Result := StoreExecute(Statement) = 1;
  if Result then
    NewBackupCodes(Connection, UserId, Codes);
end;

function TSecondFactorStore.Verify(Connection: TDbConnection; const UserId, Code: string; Now: Int64): Boolean;
var
  Clean, Secret, Bytes: string;
  Active: Boolean;
  LastStep, CreatedAt, Step: Int64;
  Statement: TDbStatement;
begin
  Result := False;
  Clean := TotpCleanCode(Code);
  if (Clean = '') or not Read(Connection, UserId, Secret, Active, LastStep, CreatedAt) or not Active then
    Exit;
  if Length(Clean) = TotpDigits then
  begin
    if AuthBase32Decode(Secret, Bytes) and TotpMatch(Bytes, Clean, Now, Step) and (Step > LastStep) then
    begin
      { a code is good once: between two requests at once, the one that moves the step passes }
      Statement := Connection.Prepare('update ' + FTable + ' set last_step = :step where user_id = :user_id and last_step < :before');
      Statement.BindInteger('step', Step);
      Statement.BindText('user_id', UserId);
      Statement.BindInteger('before', Step);
      Result := StoreExecute(Statement) = 1;
    end;
  end
  else
  begin
    { a backup code: good if its row is there, and the row goes }
    Statement := Connection.Prepare('delete from ' + FCodesTable + ' where code_hash = :code_hash and user_id = :user_id');
    Statement.BindText('code_hash', CodeHash(UserId, Clean));
    Statement.BindText('user_id', UserId);
    Result := StoreExecute(Statement) = 1;
  end;
end;

function TSecondFactorStore.BackupCodesLeft(Connection: TDbConnection; const UserId: string): Int;
var
  Statement: TDbStatement;
begin
  Result := 0;
  Statement := Connection.Prepare('select count(*) as how_many from ' + FCodesTable + ' where user_id = :user_id');
  try
    Statement.BindText('user_id', UserId);
    if Statement.Next() then
      Result := Int(Statement.AsInteger(0));
  finally
    Statement.Close();
  end;
end;

function TSecondFactorStore.Disable(Connection: TDbConnection; const UserId: string): Boolean;
var
  Statement: TDbStatement;
begin
  Statement := Connection.Prepare('delete from ' + FCodesTable + ' where user_id = :user_id');
  Statement.BindText('user_id', UserId);
  StoreExecute(Statement);
  Statement := Connection.Prepare('delete from ' + FTable + ' where user_id = :user_id');
  Statement.BindText('user_id', UserId);
  Result := StoreExecute(Statement) = 1;
end;

end.
