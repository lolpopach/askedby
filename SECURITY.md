# Security

Please report problems privately through "Report a vulnerability" on the Security tab of the GitHub repository.

What counts as a vulnerability here:

- A program can make `askedby` name another process than the one that asked.
- Text from another program reaches the terminal as control characters.
- A secret from a command line is printed although it has a common form. Masking is best effort, but known forms should be covered.
- `askedby report` prints a name or path.
- The history can be read by another user, a link in its folder makes `askedby` write somewhere else, or `askedby off` deletes a file it did not create.

`askedby` runs without privileges and has no network code. It starts only `/usr/bin/log`, and `/bin/launchctl` for `on`, `off` and `status`. Only `askedby on` leads to files being written: the LaunchAgent and the history, both listed in the README. The history holds names, paths and command lines of processes that caused a prompt. Programs that run as your user can read it, as they can read your other files. It explains prompts; it does not detect malware.
