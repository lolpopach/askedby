# Contributing

## A first contribution that takes ten minutes

Add or correct a permission in [Sources/AskedbyCore/services.json](Sources/AskedbyCore/services.json):

```json
{"id": "kTCCServiceMicrophone", "name": "Microphone", "allow": "record from the microphone", "settings": "Microphone"}
```

- `id` is the name macOS logs. `askedby --all --last 5m --json` shows the ones your Mac used.
- `allow` completes the sentence "The app can …". Say what a person would notice, not the API name.
- `settings` is the page in System Settings > Privacy & Security on macOS 27 where it can be turned off, or `null` if you have not seen it there yourself.
- Keep the list sorted by `id`.

Four entries have `"settings": null` because nobody has confirmed their page yet, for example `kTCCServiceSystemPolicyAppData`. Finding one of those is a good start.

For Automation, `targets` holds a sentence of its own for apps where control means much more, such as running commands. Another app of that kind, with a source, is a good contribution too.

Then run the tests, which check the table (they need Swift 6 or later):

```sh
scripts/test.sh
```

## Log lines from other macOS versions

Only macOS 27.3.1 has been tested. If a prompt is missing or unreadable, the output of `askedby report` shows the format without your names and paths. Read it before you post it.

## Code

`AskedbyCore` holds the parser, the wording and the history file. Only `History.swift` in it touches files, in a folder it is given. `askedby` holds everything else that touches the machine: processes, `log`, launchd. `scripts/check-live.sh <program>` checks a build against the real log of your Mac, without showing a prompt. There are no dependencies, and there should be none.

Two rules matter more than features. Never name a process unless the log lines of that request prove it: names can only be made in `Attribution.swift`, and `Correlator.swift` uses a line only for the one request in its activity, and takes everything back at any sign of a second one. `ASKEDBY_FUZZ=40000 scripts/test.sh --filter "Fuzz|Hostile|Simulator"` tries to break that for several minutes (`100000`: a cut at every byte, about 30 minutes). Never print text from another program without `printable`.
