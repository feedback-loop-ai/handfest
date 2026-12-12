# Design record · Run a permitted process with a controlled environment

## Observed decision

`ExecProxy::execute` records mapping failures or sends the mapped action to `GateEngine`. On permit it resolves `pass_env` and `env_secrets` and builds `ExecSpec`. `OsCommandExecutor` launches the program directly with `Command::env_clear` and captures both streams.

## Inferred rationale

Direct process launch avoids shell interpretation and gives the operator control over inherited inputs. Buffering both streams costs memory for large outputs.

## Alternative and tradeoff

Launching a shell command string would add another layer of expansion and quoting.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
