---
name: restrict-store-enumeration
internalName: restrictStoreEnumeration
type: bool
default: false
---
If set to `true`, Lix restricts unprivileged users from enumerating store paths
they do not already know:

- The Lix daemon rejects store-enumerating operations (`QueryAllValidPaths`,
  `QueryReferrers`, `QueryValidDerivers`, `FindRoots`, `CollectGarbage`,
  `OptimiseStore`, and `VerifyStore`) for clients that are not in
  [`trusted-users`](#conf-trusted-users). Operations on already-known store
  paths (such as `IsValidPath`, `QueryPathInfo`, building, and reading build
  logs of known derivations) remain allowed.
- For untrusted clients, `QueryPathInfo` and `AddToStore` omit the `deriver`
  field so that knowing an output path (such as a fixed-output derivation or
  runtime artifact) does not reveal the derivation path or its build-time
  inputs. Commands such as `nix log` still work when given a `.drv` path or an
  installable directly, while `nix-store --query --deriver` returns
  `unknown-deriver`.
- Automatic garbage collection (`min-free` / `max-free`) triggered during an
  untrusted client's session redirects its log output to the daemon's own
  logger instead of forwarding deleted store paths or roots to the client.
- In multi-user installs, the local store directory (typically `/nix/store`)
  has group and other read permissions removed (`01731` instead of `01775`,
  combining the `g-r` default and optional `o-r` discussed in
  [NixOS RFC 0097](https://github.com/NixOS/rfcs/pull/97)) without widening
  stricter administrator-configured modes. In single-user or
  `auto-allocate-uids` stores without `build-users-group`, group and other read
  permissions are similarly stripped from the store directory.
- On writable local stores, Lix restricts directory permissions without
  widening stricter existing modes:
  - `.links`, `temproots`, and `gcroots/auto` have group and other permissions
    stripped (`0700` from default `0755`).
  - `profiles`, `profiles/per-user`, `gcroots`, `gcroots/per-user`, and `drvs`
    (including existing and newly created build log subdirectories) have group
    and other read permissions stripped (`0711` from default `0755`) so known
    profiles and build logs remain accessible without allowing directory
    listings.
  - The store database directory (`db`) has other permissions stripped (`0750`
    from default `0755`), preserving group access for dedicated services (such
    as binary cache daemons). On systems where the store owner shares a primary
    group with unprivileged users (such as `users` or `staff`), administrators
    should additionally restrict group ownership or permissions on `db`.

> **Note**
> Disabling `restrict-store-enumeration` later automatically restores
> `/nix/store` to `01775` in multi-user installs, but does not automatically
> re-widen permissions on state and log directories (`.links`, `temproots`,
> `db`, `profiles`, `gcroots`, `drvs`).

> **Warning**
> This setting is a defense-in-depth measure to prevent casual or bulk
> inventory of unrelated store paths on shared systems (such as multi-tenant
> hosts, CI runners, or sandboxed workloads). It is **not** a complete security
> boundary and does **not** make it safe to store secrets in `/nix/store`.
> Store paths may still be exposed through `/proc`, environment variables,
> system profiles, or existence side-channels (such as content-addressed or
> fixed-output deduplication).
