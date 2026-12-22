program TestRunner;

uses
  blaise.testing,
  blaise.testing.runner.text,
  authdb.password.tests,
  authdb.oidc.tests,
  authdb.store.tests;

begin
  Halt(RunAll());
end.
