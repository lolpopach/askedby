# JSON output, schema 1

Fields are only added within a schema number. Optional fields are left out when there is no value.
Times are ISO 8601 in UTC with milliseconds.

`askedby --json` prints one object:

| Field | Meaning |
|---|---|
| `schema` | `1` |
| `askedby` | version |
| `from`, `to` | the time span that was asked for, by default 5 minutes. Without `--last`, up to 3 older events from the history can follow |
| `sources` | `history`, `log` or both |
| `recordingSince` | the background recorder has missed nothing since then. Missing if it is not running |
| `promptLinesSince` | oldest log line that can prove a prompt. Missing if there is none or the log was not read |
| `events` | list of events, oldest first |

`askedby watch --json` prints one event per line. When there is news about a prompt (an answer, or macOS held it back), the same event is printed again with the new values. `time`, `service` and `askedBy.pid` stay the same.

An event:

| Field | Meaning |
|---|---|
| `kind` | `prompt`: macOS logged a prompt. `maybe`: no stored answer, but the proof is gone from the log. `check`: answered silently (only with `--all`). `local-network`: traffic was blocked, a prompt may have been shown |
| `time` | when the process asked |
| `service`, `serviceName` | `kTCCServiceSystemPolicyDocumentsFolder`, `Documents folder` |
| `askedBy` | the process that asked. Missing if unknown; `askedByNote` then says why |
| `blamed` | the app macOS holds responsible and names in the prompt |
| `grantee` | the bundle id or path that the answer is stored under |
| `target` | Automation only: the app that would be controlled |
| `ancestry` | `pid`, `name`, `path`, `command` of each process, outermost first, ending with the one that asked. Empty if it had exited |
| `ancestryNote` | why the ancestry is missing or incomplete |
| `candidates` | `local-network` only: processes that ran as part of the app when `askedby` looked. Not evidence |
| `allow` | completes "The app can …" |
| `settings` | page in System Settings > Privacy & Security |
| `answer` | `value` and `reason` as macOS logs them, `text` in words, and `time`. Missing if none was logged, or if nobody was listening when it came |
| `delayed` | macOS held the prompt back |
| `count` | `local-network` only: number of blocks in the log. Missing in the history and with `watch` |
| `unreadable` | log lines that could not be read reliably |

`askedBy` and `blamed` have `name`, `pid`, `path`, `identifier`, `running` (the same process is still alive) and `signature` (text, about the file that was at `path` when `askedby` looked).

`command` is what the process reports about itself, with likely secrets replaced by `***`.

`askedby status --json` prints one object:

| Field | Meaning |
|---|---|
| `installed` | launchd knows the recorder |
| `running` | the recorder runs now |
| `program`, `programExists` | the file that launchd starts |
| `recorderVersion`, `recordingSince` | of the running recorder. No `recordingSince`: it is not reading the log at the moment |
| `error` | last problem of the recorder |
| `processes` | the recorder and its `log stream`: `pid`, `cpuSeconds`, `memoryBytes`, `wakeups` |
| `records`, `oldestRecord`, `historyBytes`, `historyPath` | the history |

The history has one event per line in the format above. A later line with the same `service`, `askedBy.pid` and `time` replaces an earlier one.

`askedby permissions --json` prints the table in [services.json](../Sources/AskedbyCore/services.json).
