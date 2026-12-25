import json
import shutil
import stat
from pathlib import Path

import pytest

from testlib.fixtures.file_helper import File, with_files
from testlib.fixtures.nix import Nix, NixDaemon
from testlib.utils import get_global_asset_pack

GUARD = (
    "enumerating store paths is not allowed because 'restrict-store-enumeration' "
    "is enabled and you are not in 'trusted-users'"
)

FILES = {"simple": get_global_asset_pack("simple-drv"), "dummy": File("hello")}


def _setup_paths(nix: Nix, files: Path) -> tuple[str, str, str]:
    nix.settings.add_xp_feature("nix-command")
    known = nix.nix_store(["--add", str(files / "dummy")]).run().ok().stdout_plain
    out = nix.nix_build([str(files / "simple/simple.nix"), "--no-out-link"]).run().ok().stdout_plain
    drv = nix.nix_store(["--query", "--deriver", out]).run().ok().stdout_plain
    return known, out, drv


@with_files(FILES)
def test_default_allows_untrusted_enumeration(nix: Nix, daemon: NixDaemon, files: Path):
    known, out, drv = _setup_paths(nix, files)
    with daemon(nix) as client:
        assert known in client.nix(["path-info", "--all"]).run().ok().stdout_s
        client.nix_store(["-q", "--referrers", known]).run().ok()
        client.nix_store(["-q", "--valid-derivers", out]).run().ok()
        assert client.nix_store(["-q", "--deriver", out]).run().ok().stdout_plain == drv
        assert "PATH=" in client.nix(["log", out]).run().ok().stdout_s
        client.nix_store(["--gc", "--print-roots"]).run().ok()
        client.nix_store(["--gc", "--print-dead"]).run().ok()
        client.nix_store(["--gc", "--print-live"]).run().ok()
        client.nix_store(["--verify"]).run().ok()
        client.nix_store(["--optimise"]).run().ok()
        client.nix_store(["--delete", known]).run().ok()
        client.nix_store(["--gc"]).run().ok()


@with_files(FILES)
def test_untrusted_enumeration_is_rejected(nix: Nix, daemon: NixDaemon, files: Path):
    known, out, drv = _setup_paths(nix, files)

    with daemon(nix, [], {"restrict-store-enumeration": True}) as client:
        for cmd in [
            client.nix(["path-info", "--all"]),
            client.nix_store(["-q", "--referrers", known]),
            client.nix_store(["-q", "--referrers-closure", known]),
            client.nix_store(["-q", "--valid-derivers", out]),
            client.nix(["derivation", "show", out]),
            client.nix_store(["--gc", "--print-roots"]),
            client.nix_store(["--gc", "--print-dead"]),
            client.nix_store(["--gc", "--print-live"]),
            client.nix_store(["--gc"]),
            client.nix_store(["--delete", known]),
            client.nix_store(["--verify"]),
            client.nix_store(["--optimise"]),
        ]:
            result = cmd.run()
            result.expect(1)
            assert GUARD in result.stderr_s

        # Client-side overrides via --option or NIX_CONFIG must be rejected.
        override = client.nix(
            ["path-info", "--all", "--option", "restrict-store-enumeration", "false"]
        ).run()
        override.expect(1)
        assert GUARD in override.stderr_s
        assert (
            "Ignoring the client-specified setting 'restrict-store-enumeration'"
            in override.stderr_s
        )

        client.settings["restrict-store-enumeration"] = False
        env_override = client.nix(["path-info", "--all"]).run()
        env_override.expect(1)
        assert GUARD in env_override.stderr_s
        assert (
            "Ignoring the client-specified setting 'restrict-store-enumeration'"
            in env_override.stderr_s
        )
        client.settings["restrict-store-enumeration"] = None

        # QueryPathInfo and AddToStore omit deriver for untrusted clients.
        assert (
            client.nix_store(["-q", "--deriver", out]).run().ok().stdout_plain == "unknown-deriver"
        )
        info = json.loads(client.nix(["path-info", "--json", out]).run().ok().stdout_s)
        assert len(info) == 1
        assert info[0]["path"] == out
        assert info[0].get("deriver") is None
        client.nix(["log", out]).run().expect(1)

        # Operations on known paths remain allowed.
        assert known in client.nix(["path-info", known]).run().ok().stdout_s
        assert known in client.nix_store(["-qR", known]).run().ok().stdout_s
        hash_part = Path(known).name.split("-", 1)[0]
        assert (
            client.nix(["store", "path-from-hash-part", hash_part]).run().ok().stdout_plain == known
        )
        result_link = files / "result"
        client.nix_build([str(files / "simple/simple.nix"), "-o", str(result_link)]).run().ok()
        assert "PATH=" in client.nix(["log", drv]).run().ok().stdout_s


@with_files(FILES)
def test_trusted_enumeration_is_allowed(nix: Nix, daemon: NixDaemon, files: Path):
    known, out, drv = _setup_paths(nix, files)

    with daemon(nix, [], {"restrict-store-enumeration": True, "trusted-users": "*"}) as client:
        assert known in client.nix(["path-info", "--all"]).run().ok().stdout_s
        client.nix_store(["-q", "--referrers", known]).run().ok()
        client.nix_store(["-q", "--valid-derivers", out]).run().ok()
        assert client.nix_store(["-q", "--deriver", out]).run().ok().stdout_plain == drv
        assert "PATH=" in client.nix(["log", out]).run().ok().stdout_s
        client.nix_store(["--gc", "--print-roots"]).run().ok()
        client.nix_store(["--gc", "--print-dead"]).run().ok()
        client.nix_store(["--gc", "--print-live"]).run().ok()
        client.nix_store(["--verify"]).run().ok()
        client.nix_store(["--optimise"]).run().ok()
        client.nix_store(["--delete", known]).run().ok()
        client.nix_store(["--gc"]).run().ok()


@with_files(FILES)
def test_directory_permissions_and_upgrade(nix: Nix, daemon: NixDaemon, files: Path):
    nix.settings.add_xp_feature("nix-command")

    # Populate an existing store BEFORE enabling restrict-store-enumeration
    # (creating drvs/XX and gcroots/auto with default modes).
    pre_link = files / "pre-result"
    pre_out = (
        nix.nix_build([str(files / "simple/simple.nix"), "-o", str(pre_link)])
        .run()
        .ok()
        .stdout_plain
    )
    pre_drv = nix.nix_store(["--query", "--deriver", pre_out]).run().ok().stdout_plain
    pre_bucket = nix.env.dirs.nix_log_dir / "drvs" / Path(pre_drv).name[:2]
    assert pre_bucket.is_dir()

    # Copy the log to a cache so we can also exercise LocalStore::addBuildLog below.
    nix.nix(["store", "copy-log", "--to", f"file://{nix.env.dirs.cache_dir}", pre_drv]).run().ok()

    # Make sure stricter existing admin permissions are not widened.
    db_dir = nix.env.dirs.nix_state_dir / "db"
    db_dir.chmod(0o700)

    # Opening the store with restrict-store-enumeration=true must tighten all existing dirs.
    with daemon(nix, [], {"restrict-store-enumeration": True}) as client:
        assert "PATH=" in client.nix(["log", pre_drv]).run().ok().stdout_s

    state_dir = nix.env.dirs.nix_state_dir
    log_dir = nix.env.dirs.nix_log_dir
    real_store_dir = nix.env.dirs.real_store_dir
    links_dir = real_store_dir / ".links"

    def mode(path: Path) -> int:
        return stat.S_IMODE(path.stat().st_mode)

    assert (mode(real_store_dir) & 0o744) == 0o700
    assert (mode(real_store_dir) & 0o001) == 0o001
    assert mode(links_dir) == 0o700
    assert mode(state_dir / "temproots") == 0o700
    assert mode(db_dir) == 0o700  # stricter admin mode preserved
    assert (mode(state_dir / "profiles") & 0o744) == 0o700
    assert (mode(state_dir / "profiles") & 0o001) == 0o001
    assert (mode(state_dir / "profiles" / "per-user") & 0o744) == 0o700
    assert (mode(state_dir / "profiles" / "per-user") & 0o001) == 0o001
    assert (mode(state_dir / "gcroots") & 0o744) == 0o700
    assert (mode(state_dir / "gcroots") & 0o001) == 0o001
    assert (mode(state_dir / "gcroots" / "per-user") & 0o744) == 0o700
    assert (mode(state_dir / "gcroots" / "per-user") & 0o001) == 0o001
    assert mode(state_dir / "gcroots" / "auto") == 0o700
    assert (mode(log_dir / "drvs") & 0o744) == 0o700
    assert (mode(log_dir / "drvs") & 0o001) == 0o001
    assert (mode(pre_bucket) & 0o744) == 0o700
    assert (mode(pre_bucket) & 0o001) == 0o001

    # Default db mode (0755) strips only other bits (0750) to preserve group access.
    db_dir.chmod(0o755)
    shutil.rmtree(log_dir / "drvs")
    with daemon(nix, [], {"restrict-store-enumeration": True, "trusted-users": "*"}) as client:
        client.nix(
            ["store", "copy-log", "--from", f"file://{nix.env.dirs.cache_dir}", pre_drv]
        ).run().ok()

    assert mode(db_dir) == 0o750
    assert (mode(log_dir / "drvs") & 0o744) == 0o700
    assert (mode(log_dir / "drvs") & 0o001) == 0o001
    assert (mode(pre_bucket) & 0o744) == 0o700
    assert (mode(pre_bucket) & 0o001) == 0o001


@pytest.mark.no_daemon
@with_files(FILES)
def test_readonly_store_and_dangling_symlink(nix: Nix, files: Path):
    known, _, _ = _setup_paths(nix, files)

    # A dangling symlink at gcroots/auto must not prevent opening LocalStore.
    auto_dir = nix.env.dirs.nix_state_dir / "gcroots" / "auto"
    if auto_dir.exists() or auto_dir.is_symlink():
        shutil.rmtree(
            auto_dir
        ) if auto_dir.is_dir() and not auto_dir.is_symlink() else auto_dir.unlink()
    auto_dir.symlink_to(files / "does-not-exist")

    nix.settings["restrict-store-enumeration"] = True
    assert known in nix.nix(["path-info", known]).run().ok().stdout_s

    # Opening a read-only local store must succeed without attempting chmod.
    nix.settings.add_xp_feature("read-only-local-store")
    ro_store = (
        f"local?root={nix.env.dirs.test_root}"
        f"&log={nix.env.dirs.nix_log_dir}"
        f"&state={nix.env.dirs.nix_state_dir}"
        f"&read-only=true"
    )
    assert known in nix.nix(["path-info", "--store", ro_store, known]).run().ok().stdout_s


@with_files(FILES)
def test_auto_gc_does_not_leak_paths_to_untrusted_client(nix: Nix, daemon: NixDaemon, files: Path):
    nix.settings.add_xp_feature("nix-command")
    free_space = files / "fake-free"
    free_space.write_text("10000\n")

    secret_file = files / "secret-garbage"
    secret_file.write_text("secret garbage payload\n")
    secret = nix.nix_store(["--add", str(secret_file)]).run().ok().stdout_plain
    secret_path = nix.physical_store_path_for(secret)
    assert secret_path.exists()

    # Trigger auto-GC during an untrusted client's AddToStore with high verbosity.
    free_space.write_text("100\n")
    nix.env.set_env("_NIX_TEST_FREE_SPACE_FILE", str(free_space))

    with daemon(
        nix,
        [],
        {
            "restrict-store-enumeration": True,
            "min-free": 2000,
            "max-free": 1000000,
            "min-free-check-interval": 0,
        },
    ) as client:
        res = client.nix_store(["--add", str(files / "dummy"), "-vvvv"]).run().ok()
        assert not secret_path.exists()
        assert secret not in res.stderr_s
        assert "deleting '" not in res.stderr_s
        assert "running auto-GC" not in res.stderr_s
