{ What the three stores share (authdb.tokens, authdb.once, authdb.secondfactor): their error and
  the names of their tables.

  A store keeps no connection: every call receives the basedb connection to work on, so it runs
  inside whatever transaction the caller has open, and one store can be shared by several threads
  once its fields are set. It keeps no clock either: the caller says what time it is, in seconds
  since 1970. A database error leaves as basedb raised it. }
unit authdb.store;

interface

uses
  SysUtils, basedb.connection;

type
  TStoreFault = (
    sfTableName,           { a table name that is not letters, digits and underscores (Detail: the name) }
    sfTokenName,           { tokens: the name of a token has 1 to 100 characters }
    sfScopeWord,           { tokens: a scope with a character that is not allowed (Detail: the word) }
    sfScopeTooLong,        { tokens: the scopes together are longer than 190 characters }
    sfTokenDays,           { tokens: the days of life go from 0 to 3660 }
    sfTooManyTokens,       { tokens: the user already has the most allowed (Detail: how many) }
    sfPurgeDays,           { tokens: a negative number of days }
    sfOncePurpose,         { single-use values: the purpose has 1 to 64 characters }
    sfOncePayload,         { single-use values: the payload has at most 190 characters }
    sfOnceMinutes,         { single-use values: the minutes go from 1 to 525600 }
    sfSecondFactorActive); { second factor: Start for a user who already has it active }

  { Every error of the stores that is not a database error. Message is in English; a program
    that speaks another language builds its own text from Fault and Detail. }
  EAuthStore = class(Exception)
  public
    Fault: TStoreFault;
    Detail: string;
    constructor CreateFault(AFault: TStoreFault; const ADetail: string);
  end;

function StoreFaultText(Fault: TStoreFault; const Detail: string): string;
{ The name, if it can stand in the text of a statement: letters, digits and underscores, not
  starting with a digit, at most 60 characters. Otherwise an EAuthStore. }
function StoreTableName(const Name: string): string;
{ Executes a statement that returns no rows; closed in every case. The rows affected. }
function StoreExecute(Statement: TDbStatement): Int;

implementation

function StoreExecute(Statement: TDbStatement): Int;
begin
  try
    Result := Statement.Execute();
  finally
    Statement.Close();
  end;
end;

function StoreFaultText(Fault: TStoreFault; const Detail: string): string;
begin
  case Fault of
    sfTableName: Result := 'a table name is made of letters, digits and underscores: ' + Detail;
    sfTokenName: Result := 'the name of a token has 1 to 100 characters';
    sfScopeWord: Result := 'a scope is made of letters, digits and - _ . : (' + Detail + ')';
    sfScopeTooLong: Result := 'too many scopes';
    sfTokenDays: Result := 'the days of life go from 0 (no expiry) to 3660';
    sfTooManyTokens: Result := 'there are already ' + Detail + ' tokens: revoke one first';
    sfPurgeDays: Result := 'the days are not negative';
    sfOncePurpose: Result := 'the purpose has 1 to 64 characters';
    sfOncePayload: Result := 'the payload has at most 190 characters';
    sfOnceMinutes: Result := 'the minutes go from 1 to 525600 (one year)';
  else
    Result := 'the second factor is already active (remove it first)';
  end;
end;

constructor EAuthStore.CreateFault(AFault: TStoreFault; const ADetail: string);
begin
  inherited Create(StoreFaultText(AFault, ADetail));
  Fault := AFault;
  Detail := ADetail;
end;

function StoreTableName(const Name: string): string;
var
  Position, Code: Int;
  Good: Boolean;
begin
  Good := (Length(Name) >= 1) and (Length(Name) <= 60);
  for Position := 0 to Length(Name) - 1 do
  begin
    Code := Name[Position];
    if not (((Code >= 97) and (Code <= 122)) or ((Code >= 65) and (Code <= 90)) or (Code = 95)
      or ((Code >= 48) and (Code <= 57) and (Position > 0))) then
      Good := False;
  end;
  if not Good then
    raise EAuthStore.CreateFault(sfTableName, Name);
  Result := Name;
end;

end.
