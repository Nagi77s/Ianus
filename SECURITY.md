# Security policy

ianus parses untrusted input (arbitrary source files and binaries). Memory
safety bugs in the lexer or in the ELF / Mach-O parsers are treated as
security issues.

Please report them privately through GitHub's
[security advisory form](https://github.com/Nagi77s/Ianus/security/advisories/new)
rather than in a public issue. Include the input file if possible. You should
get an answer within a week.

Missed detections (false negatives) are not security vulnerabilities in
ianus itself; please open a normal issue for those.
