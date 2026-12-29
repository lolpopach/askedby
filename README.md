# askedby

macOS says "Terminal wants to access files in your Documents folder". `askedby` tells you which process really asked, what started it, and what Allow would mean.

![askedby explains a prompt from earlier: sync-contacts, started by an npm postinstall script, asked; macOS blames Demo Terminal](docs/demo.svg)

*A real prompt on macOS 27.3.1, caused by an npm postinstall script inside a throwaway app made for this test. By then the system log had nothing left about it.*

macOS puts the name of the responsible app in the prompt: your terminal, your editor, your agent app. The process that caused it can be five levels below, and Allow goes to the whole app, not to that process.

## Install

macOS 13 or later, an administrator account, no other requirements. Only macOS 27.3.1 on Apple silicon has been tested.

```sh
git clone https://github.com/lolpopach/askedby && cd askedby
swift build -c release --product askedby     # needs only the Command Line Tools
mkdir -p ~/.local/bin && install -m 755 .build/release/askedby ~/.local/bin/
askedby on
```

Any folder in your `PATH` will do. The recorder runs the program from where it is. To upgrade, use `install` again, not `cp`: macOS can kill a running program whose file is overwritten.

`scripts/test.sh` runs the tests.

Prebuilt universal binary, checked against its SHA-256, into `~/.local/bin` without sudo:

```sh
curl -fsSL https://raw.githubusercontent.com/lolpopach/askedby/main/scripts/install.sh | bash
```

A Homebrew formula is in [Formula/askedby.rb](Formula/askedby.rb).

## Use

Turn on the recorder once:

```sh
askedby on
```

From then on, after any prompt, even hours later:

```sh
askedby
```

macOS drops its own record of a prompt within minutes, sometimes within seconds, and the process that asked is often gone sooner. The recorder writes down the explanation while the process is still there. It is a LaunchAgent for your user: no sudo, no new permission. `askedby on` prints what it created.

```sh
askedby status                  # is it running, and what does it cost
askedby off --delete-history    # stop it and remove everything `on` created
```

Without the recorder, `askedby` reads the system log and works only right after a prompt. To follow prompts in a terminal instead, use `askedby watch`.

Also: `askedby --last 1d` looks further back, `--all` includes the silent checks that never show anything (they are not recorded), `askedby permissions` lists what it can explain, and `--json` is described in [docs/json.md](docs/json.md). Exit status: 0 found, 1 nothing found, 2 wrong usage, 3 log not readable, 4 a prompt was logged in a form it cannot read, 5 the recorder or its history could not be used.

## How it works

`tccd`, the daemon behind these prompts, writes to the system log who is *responsible* for a request, who was *accessing* the data and who was *requesting* the check. `askedby` runs `/usr/bin/log`, joins the lines that belong together, and then asks the kernel for the parents and command lines of that process, and the Security framework for its signature.

It needs no sudo and no permission of its own. It changes no permission, answers no prompt and has no network code. Values in command lines that look like secrets are masked before they are shown or written.

Only `askedby on` writes files:

| | |
|---|---|
| `~/Library/LaunchAgents/io.github.lolpopach.askedby.plist` | tells macOS to run `askedby record` when you log in |
| `~/Library/Application Support/askedby/` | the history, a lock and a small state file. Only you can read the folder. The history keeps 30 days and at most 2 MB |

The recorder stops when the program is moved or deleted, and starts again when it is back; after an upgrade it restarts by itself within about a minute. If you delete `askedby` before you ran `askedby off`, delete those two by hand and log out.

## Limits

- **What happened before `askedby on` is mostly lost.** On the test Mac the log line that proves a prompt was gone after 14 seconds to 3 minutes, related lines after 5 to 11 minutes. Other Macs may keep them longer. `askedby` says which source it used and how far back it reached, and says "possible prompt" when the proof is missing.
- **The history describes the moment of the prompt.** The signature is the one the file had then. The answer is missing if you gave it while the recorder was not running.
- **No notification.** macOS offers notifications only to app bundles; for a plain command they would have to carry another program's name.
- **Local Network prompts name only the app.** macOS logs neither the process that sent the traffic nor whether a prompt was shown. `askedby` says so, and lists the programs that ran as part of the app at that moment as candidates.
- **One prompt at a time.** While a prompt waits, for example behind a locked screen, macOS does not log a second process that asks for the same permission.
- **Logged is not always visible.** macOS can hold a prompt back. `askedby` reports that when it is logged.
- **A process writes its own command line.** The path comes from the kernel and can be trusted, the arguments cannot. Masking secrets is best effort.
- **File names can imitate the log format.** If a line can be read in two ways, `askedby` prints it and names nobody.
- **The log format is not documented by Apple** and may change. Then `askedby` prints the raw line; `askedby report` prints an anonymised snippet for a bug report. It sends nothing.
- Prompts for passwords, the keychain, location and notifications do not go through `tccd` and are not covered.

## Cost

Measured on Apple silicon with macOS 27.3.1, on an idle Mac with the screen locked and no new prompt. Expect more while you work:

| | |
|---|---|
| Recorder, 13 minutes with the LaunchAgent running | 0.36 s of CPU time, 5.8 MB, 28 wakeups |
| Its `log stream`, same time | 0.35 s of CPU time, 3.5 MB |
| macOS' own `diagnosticd`, extra while a stream is open | about 0.02 to 0.05 s of CPU time per minute |
| `askedby`, answered from the history | 0.07 s |
| `askedby`, reading the system log | 1.0 to 1.5 s, almost all of it `/usr/bin/log` |
| One recorded prompt | 1.5 to 3 kB |

`askedby status --json` shows the first two on your Mac, `time askedby` the others.

## Compared with

- **[whoRU](https://github.com/yairixStudio/whoRU)**, a menu bar app, shows a panel next to the prompt. It checks whether the dialog is genuine and whether the app is what it claims to be, with optional AI analysis. That goes further than `askedby` on trust. It examines the responsible app; as of version 0.3.0 it does not name the child process. It needs the Accessibility permission.
- **[permtrace](https://github.com/00xmorty/permtrace)** counts permission requests per app from the same log. Better for "what is asked how often". No process ancestry, no live mode.
- **`eslogger tcc_modify`** comes with macOS and reports from Endpoint Security when a permission changes, with the process behind it. A better source for security monitoring. Needs root and Full Disk Access.
- **[Kronos](https://github.com/PhorionTech/Kronos)** is an app with a system extension that records permission use and can revoke permissions after a time. Needs Full Disk Access; its last release is from 2023.
- **[WhoAsked](https://github.com/0xPerseus/whoasked)** has the same aim and a wider plan: a system extension that can also block access. As of December 2026 its source and downloads are not public, so it could not be compared.

If you know another tool that names the process, please open an issue.

## Contributing

Explaining one more permission takes one line of JSON: see [CONTRIBUTING.md](CONTRIBUTING.md).

This tool was written with AI (Claude), including the tests and this text. The log formats come from prompts that were really triggered; those lines, with names replaced, are the [test fixtures](Tests/AskedbyCoreTests/Fixtures).

MIT license.
