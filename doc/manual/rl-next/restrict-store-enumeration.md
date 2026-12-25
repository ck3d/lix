---
synopsis: "Add `restrict-store-enumeration` setting to prevent untrusted users from listing store paths"
cls: []
category: Features
credits: []
issues: []
---

Added the `restrict-store-enumeration` boolean setting (default: `false`).
When enabled:

- The Lix daemon rejects store-enumerating operations (`QueryAllValidPaths`,
  `QueryReferrers`, `QueryValidDerivers`, `FindRoots`, `CollectGarbage`,
  `OptimiseStore`, and `VerifyStore`) for clients not in `trusted-users`,
  omits `deriver` from `QueryPathInfo` / `AddToStore` responses for untrusted
  clients, and keeps `auto-GC` log messages from being forwarded to untrusted
  clients. Operations on already-known store paths remain allowed.
- Multi-user stores remove group and other read bits on `/nix/store` (`01731`
  instead of `01775`, combining NixOS RFC 0097's `g-r` and optional `o-r`)
  without widening stricter existing permissions, and restrict listing
  permissions on `.links`, `temproots`, `db`, `profiles`, `profiles/per-user`,
  `gcroots`, `gcroots/per-user`, `gcroots/auto`, and existing/new `drvs` build
  log directories.
