// One-shot deployment initialization. Never print or overwrite an existing secret.
import { randomBytes } from "node:crypto";
import {
  mkdirSync,
  writeFileSync,
  chmodSync,
  chownSync,
  lstatSync,
} from "node:fs";
const directory = process.env.SECRET_DIRECTORY ?? "/run/guestpass";
mkdirSync(directory, { recursive: true, mode: 0o755 });
const file = directory + "/admin-secret";
try {
  writeFileSync(file, randomBytes(32).toString("base64url"), {
    flag: "wx",
    mode: 0o400,
  });
} catch (error) {
  if (error.code !== "EEXIST") throw error;
}
if (!lstatSync(file).isFile()) throw Error("secret must be a regular file");
chmodSync(file, 0o400);
if (process.getuid?.() === 0) chownSync(file, 65532, 65532);
console.log("Authorization service secret ready");
