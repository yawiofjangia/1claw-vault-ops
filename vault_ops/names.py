"""Env-var name mapping and dotenv key parsing (names only, never values)."""

import re


def env_name(path, prefix=""):
    """Map a vault secret path to an env-var name.

    Upper-cased, with every non-alphanumeric character replaced by "_".
    e.g. ``api-keys/openai`` -> ``API_KEYS_OPENAI``.
    """
    return prefix + re.sub(r"[^A-Za-z0-9]", "_", path).upper()


def parse_env_keys(text):
    """Return the set of KEY names from a dotenv-style file body.

    Values are discarded immediately — never kept or printed.
    Handles blank lines, ``#`` comments, optional ``export ``, and optional
    single/double quotes around the value.
    """
    keys = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        if "=" not in line:
            continue
        key, _value = line.split("=", 1)
        key = key.strip()
        if key and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            keys.add(key)
    return keys


def parse_env_file(path):
    with open(path, "r", encoding="utf-8") as f:
        return parse_env_keys(f.read())


def vault_env_names(secrets, prefix=""):
    """Build the set of env-var names implied by vault secret paths."""
    names = set()
    for meta in secrets:
        path = meta.get("path")
        if not path:
            continue
        names.add(env_name(path, prefix))
    return names


def diff_keys(env_keys, vault_keys):
    env_keys = set(env_keys)
    vault_keys = set(vault_keys)
    return {
        "matched": sorted(env_keys & vault_keys),
        "missing_from_vault": sorted(env_keys - vault_keys),
        "only_in_vault": sorted(vault_keys - env_keys),
    }
