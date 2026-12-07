**guestpass diagnosis from the reporter's machine**

**Environment:** Node v23.9.0, npm 10.9.2 (pnpm 9.15.9 declared in `packageManager`, but the lockfile is `package-lock.json`), macOS 26.5 on aarch64; date-fns 2.30.0.

**Evidence**
- `env_info`: node v23.9.0, npm 10.9.2, pnpm 9.15.9, macOS 26.5, aarch64. Environment variables, including `TZ`, are not visible.
- `package.json`: `"date-fns": "2.30.0"`, test script `node --test`.
- `billing.mjs`: `addMonths(new Date(iso), 1).toISOString()`. The comment says start dates are "stored as UTC midnight".
- `billing.test.mjs`: expects `nextBilling('2017-09-01T00:00:00.000Z')` to equal `'2017-10-01T00:00:00.000Z'`.
- `npm test` (offline sandbox): exit code 0, `✔ Sep 1 -> Oct 1`, 1 pass, 0 fail.

**Finding:** Not reproduced. The test passed in the sandboxed run, as it does for the colleague.

**Bot's hypothesis:** This looks like a time zone effect, not a date-fns bug. `addMonths` works in the process's local time zone. The input is UTC midnight, so the result shifts whenever local time changes its UTC offset between Sep 1 and Oct 1, 2017. The reported result, 2017-09-30T23:00Z, is exactly one hour early. That matches a zone that started daylight saving time in late September 2017, such as Pacific/Auckland (+12 to +13 on Sep 24): Sep 1 12:00 local becomes Oct 1 12:00 local, which is Sep 30 23:00Z. The sandboxed run, like the colleague's machine, most likely uses a zone without that change, such as UTC, so it passes. This is unconfirmed: the session can't see the reporter's `TZ` or system time zone.

**Suggested fix:** If billing dates are meant to be UTC calendar dates, don't use local-time helpers on them. One option is to do the month arithmetic in UTC, e.g. `const d = new Date(iso); d.setUTCMonth(d.getUTCMonth() + 1)`, with an end-of-month clamp if needed. Another is to upgrade to date-fns v3+ and pass a `UTCDate` from `@date-fns/utc` into `addMonths`. To make the test independent of the machine, the script could also pin the zone, e.g. `"test": "TZ=UTC node --test"`. That only hides the problem in tests, so the code should still be fixed. To confirm the cause, the reporter can run `TZ=Pacific/Auckland npm test`, which should fail the same way, and `TZ=UTC npm test`, which should pass.
