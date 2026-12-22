{ Single-use values with an expiry: the secret of a "reset your password" link, of an address
  to confirm, of an invitation. The value is 64 hexadecimal digits; the table keeps only its
  SHA-256, with a purpose (so a value born for one thing does not open another) and a payload
  (whom it is for: a user's key, an address). }
unit authdb.once;

interface

uses
  SysUtils, basedb.connection, authdb.password, authdb.store;

const
  OncePurposeMaxLength = 64;
  OncePayloadMaxLength = 190;
  OnceMaxMinutes = 525600;

type
  TOnceStore = class
  private
    FTable: string;
  public
    constructor Create(const TableName: string);
    function TableSql: string;
    procedure CreateTable(Connection: TDbConnection);
    { A new value, good for Minutes minutes. The expired ones, of anybody, are deleted here: the
      table does not grow by itself. }
    function Issue(Connection: TDbConnection; const Purpose, Payload: string; Minutes: Int; Now: Int64): string;
    { True if the value exists for this purpose and has not expired; it stays. }
    function Peek(Connection: TDbConnection; const Purpose, Value: string; Now: Int64; out Payload: string): Boolean;
    { As Peek, and the value is spent: between two requests at once, the one that deletes the
      row uses it. }
    function Consume(Connection: TDbConnection; const Purpose, Value: string; Now: Int64; out Payload: string): Boolean;
    { Deletes the values of this purpose with this payload (the older links of a user who asks
      for a new one); how many. }
    function Drop(Connection: TDbConnection; const Purpose, Payload: string): Int;
  end;

implementation

constructor TOnceStore.Create(const TableName: string);
begin
  FTable := StoreTableName(TableName);
end;

function TOnceStore.TableSql: string;
begin
  Result := 'create table if not exists ' + FTable + ' (token_hash varchar(64) not null primary key, '
    + 'purpose varchar(64) not null, payload varchar(190) not null, expires_at bigint not null)';
end;

procedure TOnceStore.CreateTable(Connection: TDbConnection);
begin
  Connection.Exec(TableSql());
end;

function TOnceStore.Issue(Connection: TDbConnection; const Purpose, Payload: string; Minutes: Int; Now: Int64): string;
var
  Statement: TDbStatement;
begin
  if (Trim(Purpose) = '') or (Length(Purpose) > OncePurposeMaxLength) then
    raise EAuthStore.CreateFault(sfOncePurpose, '');
  if Length(Payload) > OncePayloadMaxLength then
    raise EAuthStore.CreateFault(sfOncePayload, '');
  if (Minutes < 1) or (Minutes > OnceMaxMinutes) then
    raise EAuthStore.CreateFault(sfOnceMinutes, '');
  Statement := Connection.Prepare('delete from ' + FTable + ' where expires_at <= :now');
  Statement.BindInteger('now', Now);
  StoreExecute(Statement);
  Result := AuthRandomToken();
  Statement := Connection.Prepare('insert into ' + FTable + ' (token_hash, purpose, payload, expires_at) '
    + 'values (:token_hash, :purpose, :payload, :expires_at)');
  Statement.BindText('token_hash', AuthTokenHash(Result));
  Statement.BindText('purpose', Purpose);
  Statement.BindText('payload', Payload);
  Statement.BindInteger('expires_at', Now + Int64(Minutes) * 60);
  StoreExecute(Statement);
end;

function TOnceStore.Peek(Connection: TDbConnection; const Purpose, Value: string; Now: Int64; out Payload: string): Boolean;
var
  Statement: TDbStatement;
begin
  Payload := '';
  Statement := Connection.Prepare('select payload from ' + FTable
    + ' where token_hash = :token_hash and purpose = :purpose and expires_at > :now');
  try
    Statement.BindText('token_hash', AuthTokenHash(Value));
    Statement.BindText('purpose', Purpose);
    Statement.BindInteger('now', Now);
    Result := Statement.Next();
    if Result then
      Payload := Statement.AsText(0);
  finally
    Statement.Close();
  end;
end;

function TOnceStore.Consume(Connection: TDbConnection; const Purpose, Value: string; Now: Int64; out Payload: string): Boolean;
var
  Statement: TDbStatement;
begin
  Result := Peek(Connection, Purpose, Value, Now, Payload);
  if not Result then
    Exit;
  Statement := Connection.Prepare('delete from ' + FTable + ' where token_hash = :token_hash and purpose = :purpose');
  Statement.BindText('token_hash', AuthTokenHash(Value));
  Statement.BindText('purpose', Purpose);
  Result := StoreExecute(Statement) = 1;
  if not Result then
    Payload := '';
end;

function TOnceStore.Drop(Connection: TDbConnection; const Purpose, Payload: string): Int;
var
  Statement: TDbStatement;
begin
  Statement := Connection.Prepare('delete from ' + FTable + ' where purpose = :purpose and payload = :payload');
  Statement.BindText('purpose', Purpose);
  Statement.BindText('payload', Payload);
  Result := StoreExecute(Statement);
end;

end.
