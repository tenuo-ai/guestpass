# @tenuo/guestpass-PLATFORM

The `guestpass` binary for PLATFORM, built and attested by the
[release workflow](https://github.com/tenuo-ai/guestpass/blob/main/.github/workflows/release.yml).
The [`@tenuo/guestpass`](https://www.npmjs.com/package/@tenuo/guestpass) package installs it
and checks its SHA-256 before running it; there is no reason to install this
package on its own.

Check the binary's build provenance:

    gh attestation verify node_modules/@tenuo/guestpass-PLATFORM/bin/guestpass -R tenuo-ai/guestpass
