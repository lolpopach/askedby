# JSON output, schema 1

Fields are only added within a schema number. Optional fields are left out when there is no value.
Times are ISO 8601 in UTC with milliseconds.

`whoasked --json` prints one object:

| Field | Meaning |
|---|---|
| `schema` | `1` |
| `whoasked` | version |
| `from`, `to` | the time span that was asked for |
| `promptLinesSince` | oldest log line that can prove a prompt. Prompts before it are lost. Missing if there is none |
| `events` | list of events, oldest first |

`whoasked watch --json` prints one event per line. When there is news about a prompt (an answer, or macOS held it back), the same event is printed again with the new values. `ancestry` and `askedBy.pid` stay the same; `time` is the time of the answer.

An event:

| Field | Meaning |
|---|---|
| `kind` | `prompt`: macOS logged a prompt. `maybe`: no stored answer, but the proof is gone from the log. `check`: answered silently (only with `--all`). `local-network`: traffic was blocked, a prompt may have been shown |
| `time` | when it was logged |
| `service`, `serviceName` | `kTCCServiceSystemPolicyDocumentsFolder`, `Documents folder` |
| `askedBy` | the process that asked. Missing if unknown; `askedByNote` then says why |
| `blamed` | the app macOS holds responsible and names in the prompt |
| `grantee` | the bundle id or path that the answer is stored under |
| `target` | Automation only: the app that would be controlled |
| `ancestry` | `pid`, `name`, `path`, `command` of each process, outermost first, ending with the one that asked. Empty if it had exited |
| `ancestryNote` | why the ancestry is missing or incomplete |
| `candidates` | `local-network` only: processes that run as part of the app now. Not evidence |
| `allow` | completes "The app can …" |
| `settings` | page in System Settings > Privacy & Security |
| `answer` | `value` and `reason` as macOS logs them, `text` in words |
| `delayed` | macOS held the prompt back |
| `count` | `local-network` only: number of blocks |
| `unreadable` | log lines that could not be read reliably |

`askedBy` and `blamed` have `name`, `pid`, `path`, `identifier`, `running` (the same process was still alive) and `signature` (text, about the file that is at `path` now).

`command` is what the process reports about itself, with likely secrets replaced by `***`.

`whoasked permissions --json` prints the table in [services.json](../Sources/WhoaskedCore/services.json).
