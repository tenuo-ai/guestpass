# Security

Guestpass is pre-release. Its threat model is in [docs/spec.md §14](docs/spec.md#14-threat-model); what a malicious reporter can and cannot do is summarized in the README.

Report vulnerabilities privately through GitHub's private vulnerability reporting on this repository. Do not open public issues for security problems.

Guestpass will never ask you to enter a password, token or one-time code; sign in or authorize an app; install an extension or download a file; paste from your clipboard; run `curl … | sh`, `sudo`, or any command other than the `guestpass share`, `report` or `local` command the repository's bot posts; turn off a security feature; or continue a conversation in private messages. Anything that does is not guestpass (spec §14.1.3).
