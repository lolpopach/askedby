# askedby

*Terminal asked for your contacts. It was `sync-contacts`, started by an npm postinstall script.*

macOS tells you the first sentence. `askedby` tells you the second, and what Allow would mean.

![askedby explains a prompt from earlier: sync-contacts, started by an npm postinstall script, asked; macOS blames Demo Terminal](docs/demo.svg)

*A real prompt on macOS 27.3.1, caused by an npm postinstall script inside a throwaway app made for this test. Shown 12 minutes later, from a copy of the recorded entry. The system log alone could no longer tell who had started `sync-contacts`.*

macOS puts the name of the responsible app in the prompt: your terminal, your editor, your agent app. The process that caused it can be five levels below, and Allow goes to the whole app, not to that process.

## Install

macOS 13 or later and an administrator account. Used on macOS 27.3.1 on Apple silicon, built with Swift 6.4. On macOS 26 with Xcode 26, CI runs the tests and checks requests that show nothing on screen against the real log, but no prompt was ever tried there. The tests use Swift Testing and need Swift 6 or later.

```sh
git clone https://github.com/lolpopach/askedby && cd askedby
swift build -c release --product askedby     # needs only the Command Line Tools
mkdir -p ~/.local/bin && install -m 755 .build/release/askedby ~/.local/bin/
~/.local/bin/askedby on
```

`~/.local/bin` is often not in the `PATH`. To type only `askedby`, add `export PATH="$HOME/.local/bin:$PATH"` to `~/.zshrc` and open a new terminal, or install to a folder that is in your `PATH` already. The recorder runs the program from where it is. To upgrade, use `install` again, not `cp`: macOS can kill a running program whose file is overwritten.

`scripts/test.sh` runs the tests.

Once version 0.1.0 is released (**this command and the Homebrew formula do not work before that**): a prebuilt universal binary, into `~/.local/bin` without sudo. The script compares a SHA-256 from the same release: that finds a damaged download, not a forged one.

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

Also: `askedby --last 1d` looks further back, `--all` includes the silent checks that never show anything (they are not recorded), `askedby permissions` lists what it can explain, and `--json` is described in [docs/json.md](docs/json.md). Exit status: 0 found, 1 nothing found, 2 wrong usage, 3 log not readable, 4 a prompt was logged but nobody can be named for certain, 5 the recorder or its history could not be used.

## How it works

`tccd`, the daemon behind these prompts, writes to the system log who is *responsible* for a request, who was *accessing* the data and who was *requesting* the check. `askedby` runs `/usr/bin/log`, joins the lines that belong together, and then asks the kernel for the parents and command lines of that process, and the Security framework for its signature.

**It names a process only when log lines with the id of that request name it or give its pid.** Paths and code signing identifiers are free text, so a program can put a fake process into its own path, and macOS cuts long lines, mostly without a mark. If a line may be cut, contains something twice or disagrees with another line, `askedby` says "cannot tell", and nothing that comes later changes that. While the process is alive, its path is compared with the kernel's, and the signature is that of the running program, not of the file at its path. If it has exited, the output says so.

**Every request has to be alone in its place.** `tccd` gave each of the 3,213 requests of half an hour on the test Mac an activity number of its own, on one thread and with one id. `askedby` relies on that and checks it: as soon as anything shows that a second request used the same activity (a second beginning, another id, another thread, an id that comes back, lines that do not fit together), everything about it becomes "cannot tell", also in the history if it was recorded already. "A prompt was shown" and your answer count only from lines with the id, and a prompt gets a name only if the line that macOS logs right before it is there too. macOS logs Automation prompts without one: there the whole sequence of lines has to be right, and the answer is always "not recorded".

**In a flood nothing new is certain.** `log stream` starts to lose lines when a lot is logged at once, and does not say so. In our tests nothing was lost up to 16,000 lines in a second. From 5,000 on, `askedby` names nobody, shows no answer (also if you click after the flood), and a prompt is only a "possible prompt". The busiest ordinary second that we saw had 777 lines. This count covers only the lines that `askedby` reads, from `tccd` and the Local Network agent.

Four reviews before the first release each found ways to make it say something wrong: forged names, cut lines, lines of two requests taken for one, and names that stayed after they had come into doubt. Every reported case is fixed and is now a test. A simulator adds what macOS might do at worst: requests that share an activity or bring back an id, with lines lost, doubled and out of order, read at once or live, and floods in which 5, 50 or 75% of the lines are lost. The long run had 2.6 million forged and cut log lines (a cut at every byte), 400,000 requests with forged names and 537,500 simulated rounds. **Under one condition, that every request has an activity of its own as on the test Mac, nothing wrong came out**, with or without lost lines, and nothing wrong in the floods that `askedby` notices. If two requests share an activity and the log loses lines, it can be wrong: in the general simulation 101 of 2.8 million results had the answer of another request. In the worst case that we could build (the same thread, id, permission and app again within 4 seconds, three of four lines lost, no flood noticed) 1.1% of the results with a name put a prompt on the wrong process, and 12% showed a wrong answer. See [Limits](#limits). That is evidence, not a proof. If you find another way, please [report it](SECURITY.md).

It needs no sudo and no permission of its own. It changes no permission, answers no prompt and has no network code.

**Command lines can hold secrets.** The history and JSON keep only the program, the script and known subcommands: `npm install …`. Your terminal shows whole command lines, with values that look like secrets masked. `--full-arguments` keeps those in the history too.

Only `askedby on` writes files:

| | |
|---|---|
| `~/Library/LaunchAgents/io.github.lolpopach.askedby.plist` | tells macOS to run `askedby record` when you log in |
| `~/Library/Application Support/askedby/` | the history, a lock and a small state file. Only you can read the folder. The history keeps 30 days and at most 2 MB |

The recorder stops when the program is moved or deleted, and starts again when it is back; after an upgrade it restarts by itself within about a minute. Once a minute it writes a test line to the log and starts a new `log stream` if the line does not come back. If you delete `askedby` before you ran `askedby off`, delete those two by hand and log out.

## Limits

- **What happened before `askedby on` is mostly lost.** On the test Mac the log line that proves a prompt was gone after 5 seconds to 3 minutes, related lines often after 5 to 11 minutes, some stayed longer. Other Macs may keep them longer. `askedby` says which source it used and how far back it reached. Without the recorder, minutes after the click, it can often still name the process, but says "possible prompt" and "answer: not recorded", because the lines that prove both are gone.
- **"Recording since" does not mean "nothing missed".** `log stream` can drop lines without saying so: of 60,000 lines written as fast as possible, 15,000 arrived in one test and 27,000 in another, and no loss was reported. The test line once a minute finds a stream that hangs, not a single lost line. `askedby` counts what it had to skip itself and says so.
- **A flood of other log lines is not noticed.** `askedby` counts only the lines that it reads. If a program floods the log with lines of its own and `log stream` then drops lines of `tccd`, nothing says so, and the rule for floods does not apply. In one test it did not happen (all 1,000 lines arrived), but that is no promise.
- **A flood can hide who asked.** A program that causes thousands of requests in a second can make a prompt that comes at that time a "possible prompt" without a name, or push it out of the log. What it should not get is a wrong name. When `askedby` has to skip requests itself, silent checks go first and prompts last, and the number is shown.
- **The history describes the moment of the prompt.** The answer is missing if you gave it while the recorder was not running.
- **No notification.** macOS offers notifications only to app bundles; for a plain command they would have to carry another program's name.
- **Local Network prompts name only the app.** macOS logs neither the process that sent the traffic nor whether a prompt was shown. `askedby` says so, and lists the names of the programs that ran as part of the app at that moment. Programs started from Terminal or over SSH and programs of root are left out, because macOS lets those use the local network [without asking](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy).
- **A Local Network bundle id is tied by time alone.** Its log line has no id and no activity. `askedby` takes it only from the same thread within 5 ms (the longest of 659 was 0.8 ms). If two apps were blocked within 5 ms and just the lines between them were lost, without a flood that `askedby` notices, one app could be shown with the bundle id of the other. In a flood that it notices, blocked traffic is not shown at all.
- **One prompt at a time.** While a prompt waits, for example behind a locked screen, macOS does not log a second process that asks for the same permission.
- **Logged is not always visible.** macOS can hold a prompt back, for example until the screen is unlocked, and show it hours later, even if the program has exited by then. If the recorder saw the request, `askedby` adds the answer to it. If not, it says that the log does not name who asked.
- **A process writes its own command line.** The path comes from the kernel, or from the log if the process has exited; the arguments are only what the process says. An app also chooses its own name, so the path is always shown with it. Masking secrets is best effort: a review got 10 of 10 unusual forms past it. Those are covered now, others will not be.
- **Long paths are not explained.** macOS cuts log lines after about 1,020 bytes, so `askedby` does not read lines of 1,000 bytes or more and then names nobody. The limit was measured on macOS 27.3.1. A version that cuts shorter lines without a mark could make it believe a forged name; `scripts/check-live.sh` tests for that.
- **Automation answers are never shown.** Their log line has no request id, and no real one has been recorded. The line for the prompt has no id either. If two Automation requests used one activity at the same moment, and the log lost just the lines that tell them apart, the prompt could be shown for the wrong one of the two. It did not happen in the simulator's long run, but nothing in the log rules it out. No Automation request came up in the half hour that was measured.
- **Requests that macOS passes on have no name.** For some microphone checks the `tccd` of the system asks the `tccd` of the user (2 of 306 requests in three hours). In that second log entry the one that asks is `tccd`, so `askedby` says "cannot tell".
- **Two requests that share everything can be taken for one.** If the same `tccd` used an id again within seconds, on the same thread, in the same activity, for the same permission and app, and the log lost the lines in between, the second one's prompt or answer could be shown with the process of the first. For an answer, only its own line has to survive: it holds an id, a value and a reason, no name, and it can come much later. The log would hold nothing that tells the two apart. No activity was used twice in the 3,213 requests that were measured.
- **A process can start another program under the same pid.** The log has only the pid and the path. If a program starts its own file again before `askedby` looks, the command line and the signature are those of the second start. Once the recorder has looked, it notices the change.
- **A signature says who, not whether it is safe.** For `node`, `python3` or `zsh` it covers the interpreter and says nothing about the script.
- **Automation can mean much more than its name.** Allow for Terminal, iTerm2 or Script Editor lets a program run commands with that app's permissions, and Finder [has access to all files](https://attack.mitre.org/techniques/T1548/006/). `askedby` says so for these apps and System Events, not for others with similar powers.
- **Settings pages have the names of macOS 27.** On other versions `askedby` adds that yours may differ.
- **The log format is not documented by Apple** and may change. Then `askedby` prints the raw line; `askedby report` prints an anonymised snippet for a bug report. It sends nothing.
- Prompts for passwords, the keychain, location and notifications do not go through `tccd` and are not covered.

## Cost

Measured on one Apple silicon Mac with macOS 27.3.1. All rows are from builds before the last two reviews; the part that joins log lines has been rewritten since. The second row is from an outside review, with more going on.

| | |
|---|---|
| Recorder for 10 minutes, unlocked Mac, nothing heavy running, no new prompt | 0.11 s of CPU time, 4 MB, plus 0.12 s and 3 MB for its `log stream` |
| The same on a busier Mac | 1.5 s of CPU time, plus 1.6 s for its `log stream` |
| macOS' own `diagnosticd` in 10 minutes | 0.17 s of CPU time in total |
| Start of the recorder, once | about 2 s of CPU time |
| `askedby`, answered from the history | 0.07 s |
| `askedby`, reading the last 5 minutes of the log | 1.0 to 1.8 s, almost all of it `/usr/bin/log` |
| `askedby --last 1d`, reading the log | 22 s |
| One recorded prompt | 1.5 to 3 kB |

`askedby status --json` shows the recorder's cost on your Mac, `time askedby` the others.

## Compared with

- **[whoRU](https://github.com/yairixStudio/whoRU)**, a menu bar app, shows a panel next to the prompt. It checks whether the dialog is genuine and whether the app is what it claims to be, with optional AI analysis. That goes further than `askedby` on trust. It examines the responsible app; as of version 0.3.0 it does not name the child process. It needs the Accessibility permission.
- **[permtrace](https://github.com/00xmorty/permtrace)** counts permission requests per app from the same log. It reads the identifier and path of the accessing process too. Better for "what is asked how often". No process ancestry, no live mode.
- **`eslogger tcc_modify`** comes with macOS 15.4 and later and reports from Endpoint Security when a permission changes, with the process behind it. A better source for security monitoring. Needs root and Full Disk Access.
- **[Kronos](https://github.com/PhorionTech/Kronos)** is an app with a system extension that records permission use and can revoke permissions after a time. Needs Full Disk Access; its last release is from 2023.
- **[WhoAsked](https://github.com/0xPerseus/whoasked)** has the same aim and a wider plan: a system extension that can also block access. As of December 2026 its source and downloads are not public, so it could not be compared.

If you know a tool that belongs here, please open an issue.

## Contributing

Explaining one more permission takes one line of JSON: see [CONTRIBUTING.md](CONTRIBUTING.md).

This tool was written with AI (Claude), including the tests and this text. The log formats come from prompts that were really triggered; those lines, with names replaced, are the [test fixtures](Tests/AskedbyCoreTests/Fixtures).

MIT license.
