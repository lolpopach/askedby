# Security

Please report problems privately through "Report a vulnerability" on the Security tab of the GitHub repository.

What counts as a vulnerability here:

- A program can make `whoasked` name another process than the one that asked.
- Text from another program reaches the terminal as control characters.
- A secret from a command line is printed although it has a common form. Masking is best effort, but known forms should be covered.
- `whoasked report` prints a name or path.

`whoasked` runs without privileges, starts only `/usr/bin/log`, writes no files and has no network code. It explains prompts; it does not detect malware.
