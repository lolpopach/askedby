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
| `recordingSince` | the background recorder has been listening since then. macOS can still drop lines silently. Missing if it is not running |
| `checkedAt` | the last time a test line of the recorder came back from the log. It writes one per minute |
| `dropped` | log lines and requests that were skipped because there were too many at once. Silent checks are skipped first and prompts last |
| `promptLinesSince` | oldest log line that can prove a prompt. Missing if there is none or the log was not read |
| `events` | list of events, oldest first |

`askedby watch --json` prints one event per line. When there is news about a prompt (an answer, macOS held it back, or later lines make it unclear who asked), the event is printed again with the same `id` and the new values. The last one replaces all before it: with `attribution` `refused`, a name or an answer that was printed earlier does not count any more, and it is in no field of the new object. A `local-network` event that comes again without `grantee` has lost its bundle id in the same way.

An event:

| Field | Meaning |
|---|---|
| `id` | the same request has the same id in the history, in the log and in `watch`. macOS can use an id again later, for example after a restart: then `time` tells them apart. An id that ends in `/-` belongs to a log line that names no request |
| `kind` | `prompt`: macOS logged a prompt. `maybe`: it was not answered silently, but there is no line that proves a prompt, or it came while so much was logged that lines may be missing. `check`: answered silently (only with `--all`). `local-network`: traffic was blocked, a prompt may have been shown |
| `time` | when the process asked |
| `service`, `serviceName` | `kTCCServiceSystemPolicyDocumentsFolder`, `Documents folder`. `unknown permission` if log lines disagree about it |
| `attribution` | `proven`: log lines with the id of this request name the processes or give the pid of the one that asked. `missing`: they are not in the log. `refused`: they cannot be trusted, for example because a second request used the same activity, and no process is named, now or later |
| `askedBy` | the process that asked. Only with `proven`; else `askedByNote` says why it is missing |
| `blamed` | the app macOS holds responsible and names in the prompt |
| `grantee` | the bundle id or path that the answer is stored under |
| `target`, `targetIdentifier`, `targetPath` | Automation only: the app that would be controlled |
| `ancestry` | `pid`, `name`, `path`, `command` of each process, outermost first, ending with the one that asked. Empty if it had exited |
| `ancestryNote` | why the ancestry is missing or incomplete |
| `candidates` | `local-network` only: `pid`, `name` and `path` of processes that ran as part of the app when `askedby` looked. Not evidence |
| `allow` | completes "The app can …" |
| `settings` | page in System Settings > Privacy & Security |
| `answer` | `value` and `reason` as macOS logs them, `text` in words, and `time`. Only from a log line with the id of this request, so never for Automation, which has none. Missing if there is no such line, if two of them disagree, if lines may have been lost, or if a prompt was shown and the reason is not that a person answered |
| `startSeen` | `true`: the first line of the request was seen |
| `delayed` | macOS held the prompt back |
| `count` | `local-network` only: number of blocks in the log. Missing in the history and with `watch` |
| `unreadable` | up to 3 log lines that could not be trusted |

`askedBy` and `blamed` have `name`, `pid`, `path`, `identifier`, `running` (the same process is still alive), `confirmed` (the kernel gave the same path for this process; `false`: it had exited before `askedby` could look, so the path comes from the log alone) and `signature` (text; about the running program, or about the file at `path` if it had exited). `name` is what the app calls itself, so show `path` with it.

`command` is what the process reports about itself: the program, the script and known subcommands, everything else as `…`. With `--full-arguments` all arguments, with likely secrets replaced by `***`.

`askedby status --json` prints one object:

| Field | Meaning |
|---|---|
| `schema`, `askedby` | `1`, and the version of the program that you run |
| `installed` | launchd knows the recorder |
| `running` | the recorder runs now |
| `program`, `programExists` | the file that launchd starts |
| `recorderVersion`, `recordingSince` | of the running recorder. It is the start of the current recording: after a break that could not be read back from the log it is set anew, and `error` says so. No `recordingSince`: it is not reading the log at the moment |
| `checkedAt`, `dropped` | as above |
| `error` | last problem of the recorder |
| `processes` | the recorder and its `log stream`: `pid`, `cpuSeconds`, `memoryBytes`, `wakeups` |
| `records`, `oldestRecord`, `historyBytes`, `historyPath` | the history |

The history has one event per line in the format above. Lines with the same `id` belong together, except when the id was used again: after a restart, after a new start of the request, or more than 24 hours later. A refusal wins, and what two lines disagree about is dropped. A line whose `kind` this version does not know is kept.

`askedby permissions --json` prints the table in [services.json](../Sources/AskedbyCore/services.json).
