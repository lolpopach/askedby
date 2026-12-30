# Security

Please report problems privately through "Report a vulnerability" on the Security tab of the GitHub repository.

What counts as a vulnerability here:

- A program can make `askedby` name another process than the one that asked, or show a prompt or an answer that was another request's (apart from the three cases that the README's Limits describe: two Automation requests at once, two requests that share everything, and a Local Network bundle id), by its path, its identifier, its timing or the number of its requests. Naming nobody is not a vulnerability.
- Text from another program reaches the terminal as control characters.
- An argument other than the script or a known subcommand reaches the history or JSON without `--full-arguments`.
- A secret of a common form is shown on the screen. Masking is best effort, but known forms should be covered.
- `askedby report` prints a name or path.
- The history can be read by another user, a link in its folder makes `askedby` write somewhere else, or `askedby off` deletes a file it did not create.

`askedby` runs without privileges and has no network code. It starts only `/usr/bin/log`, and `/bin/launchctl` for `on`, `off` and `status`. Only `askedby on` leads to files being written: the LaunchAgent and the history, both listed in the README.

## What it does not protect against

- **Programs that already run as you.** They can read and change the history, stop the recorder, or replace the `askedby` program if it lies in a folder you can write to, and launchd then starts the replacement at the next login. They could do the same without `askedby`, by adding a LaunchAgent of their own, so the recorder gives them nothing new. It should not make it easier either: `askedby on` refuses a program file that belongs to someone else or that other users can change, a folder on the way to it that other users can change, and a LaunchAgents folder that is a link. For more, install to a folder that only root can write to.
- **Lost log lines.** macOS can drop lines without saying so, for example when a program floods it with requests. A flood can hide a prompt or who asked. It should not lead to a wrong name: that would be a vulnerability.
- **A forged release.** The checksum that `install.sh` compares comes from the same place as the download. Build from source if that matters to you.

Four reviews before the first release found wrong names, prompts and answers: through forged roles and marked cuts, then through cuts without a mark and lines of two requests in one thread, then through facts taken from a neighbouring request or from an old one with the same id, then through activities shared by two requests, forgotten ones and floods, and in a recheck through a bundle id that stayed in a note. The tests in `HostileTests.swift`, `FuzzTests.swift`, `SecondReviewTests.swift`, `ThirdReviewTests.swift`, `FourthReviewTests.swift`, `FifthReviewTests.swift` and `SimulatorTests.swift` cover them.

It explains prompts; it does not detect malware.
