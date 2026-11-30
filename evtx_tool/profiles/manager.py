"""
Profile Manager — CRUD, import/export, and multi-profile application.

Profile schema (JSON):
{
  "name": "Logon/Logoff Activity",
  "description": "...",
  "version": "1.0",
  "author": "EventHawk",
  "tags": ["authentication"],
  "event_ids": [4624, 4625, 4634],
  "sources": ["Security"],
  "target_logs": ["Security.evtx"],
  "keywords": [],
  "severity_overrides": {"4625": "warning"}
}

Default profiles: evtx_tool/profiles/defaults/*.json
User profiles: ./profiles/*.json (relative to cwd) or custom dir
"""

from __future__ import annotations

import logging
import os
import shutil
from pathlib import Path
from typing import Iterator

from evtx_tool.core._json_compat import fast_loads, fast_dumps

logger = logging.getLogger(__name__)

# ── Paths ──────────────────────────────────────────────────────────────────────

_HERE = Path(__file__).parent
DEFAULTS_DIR = _HERE / "defaults"
DEFAULT_USER_DIR = Path("profiles")


class ProfileNotFoundError(ValueError):
    """Profiles asked for by name or path that do not exist (or cannot be read)."""

    def __init__(self, missing):
        self.missing = list(missing)
        super().__init__("Profile not found: " + ", ".join(self.missing))


class ProfileManager:
    """
    Manages DFIR profiles: load, save, create, delete, import, export.

    Parameters
    ----------
    user_dir : str | Path
        Directory for user-created profiles. Defaults to ./profiles/
    """

    def __init__(self, user_dir: str | Path | None = None):
        self._user_dir = self._writable_user_dir(Path(user_dir) if user_dir else self._default_user_dir())
        self._cache: dict[str, dict] = {}
        self._load_all()

    @staticmethod
    def _default_user_dir() -> Path:
        """./profiles if it already exists (profiles saved there stay), else
        the per-user folder: ./profiles was created in whatever folder the
        tool ran from, an evidence folder included (Gemini audit 4,
        GEM4-24)."""
        if DEFAULT_USER_DIR.is_dir():
            return DEFAULT_USER_DIR
        lad = os.environ.get("LOCALAPPDATA")
        return Path(lad) / "EventHawk" / "profiles" if lad else DEFAULT_USER_DIR

    @staticmethod
    def _writable_user_dir(wanted: Path) -> "Path | None":
        """*wanted* if it can be created; else the per-user folder
        (%LOCALAPPDATA%\\EventHawk\\profiles); else None (built-in profiles
        only).  A read-only working folder -- an all-users install under
        Program Files -- crashed every ProfileManager (Gemini audit 11-05).
        The existing ./profiles stays first, so profiles saved there stay."""
        tries = [wanted]
        lad = os.environ.get("LOCALAPPDATA")
        if lad:
            tries.append(Path(lad) / "EventHawk" / "profiles")
        for d in tries:
            try:
                d.mkdir(parents=True, exist_ok=True)
                if d != wanted:
                    logger.warning("Profile folder %s is not writable; user profiles are in %s", wanted, d)
                return d
            except OSError as exc:
                logger.warning("Profile folder %s cannot be used: %s", d, exc)
        logger.warning("No writable profile folder: only the built-in profiles are available")
        return None

    # ── Loading ────────────────────────────────────────────────────────────────

    def _load_all(self) -> None:
        """Load all profiles from defaults dir and user dir."""
        self._cache.clear()
        # Defaults first (lower priority)
        if DEFAULTS_DIR.exists():
            for path in sorted(DEFAULTS_DIR.glob("*.json")):
                try:
                    profile = self._load_file(path)
                    self._cache[profile["name"]] = profile
                except Exception as exc:
                    logger.warning("Failed to load default profile %s: %s", path.name, exc)

        # User profiles override defaults with same name
        for path in (sorted(self._user_dir.glob("*.json")) if self._user_dir is not None else []):
            try:
                profile = self._load_file(path)
                self._cache[profile["name"]] = profile
                profile["_user_defined"] = True
            except Exception as exc:
                logger.warning("Failed to load user profile %s: %s", path.name, exc)

        logger.info("Loaded %d profiles (%d defaults, %d user)",
                    len(self._cache),
                    sum(1 for p in self._cache.values() if not p.get("_user_defined")),
                    sum(1 for p in self._cache.values() if p.get("_user_defined")))

    def _load_file(self, path: Path) -> dict:
        with open(path, "r", encoding="utf-8") as f:
            profile = fast_loads(f.read())
        if not isinstance(profile, dict):
            # A list or a number is no profile (11-20: it raised TypeError).
            raise ValueError(f"{path.name}: not a profile (the JSON root is not an object)")
        profile["_source_path"] = str(path)
        return self._validate_profile(profile)

    def reload(self) -> None:
        """Reload all profiles from disk."""
        self._load_all()

    # ── Validation ─────────────────────────────────────────────────────────────

    @staticmethod
    def _validate_profile(profile: dict) -> dict:
        """Ensure required fields exist with correct types."""
        required = {
            "name": str,
            "description": str,
            "event_ids": list,
            "sources": list,
        }
        for field, typ in required.items():
            if field not in profile:
                if typ is list:
                    profile[field] = []
                elif typ is str:
                    profile[field] = ""
            elif not isinstance(profile[field], typ):
                profile[field] = typ(profile[field]) if typ is str else []

        if not str(profile.get("name", "")).strip():
            raise ValueError("A profile needs a name")      # 11-20: "" was accepted

        # Normalize event_ids to int
        # BUG 20 fix: also handle float values (e.g. 4624.0 from JSON quirks)
        # and numeric strings; skip only values that truly cannot be converted.
        normalized_ids = []
        for e in profile["event_ids"]:
            if isinstance(e, (int, float)):
                normalized_ids.append(int(e))
            elif isinstance(e, str):
                # rstrip(".0") turned "0" into "" and dropped Event ID 0
                # (Gemini audit 3-02).  A value that is not a whole number is
                # logged, not dropped silently.
                try:
                    f = float(e.strip())
                    if not f.is_integer():
                        raise ValueError(e)
                    normalized_ids.append(int(f))
                except (ValueError, TypeError, OverflowError):
                    logger.warning("Profile %r: Event ID %r is not a number; ignored",
                                   profile.get("name"), e)
        profile["event_ids"] = normalized_ids

        # Ensure optional fields
        profile.setdefault("version", "1.0")
        profile.setdefault("author", "")
        profile.setdefault("tags", [])
        profile.setdefault("target_logs", [])
        profile.setdefault("keywords", [])
        profile.setdefault("severity_overrides", {})
        profile.setdefault("correlation_rules", [])
        # Extended filter fields (user-customisable)
        profile.setdefault("channels", [])
        profile.setdefault("computers", [])
        profile.setdefault("users", [])
        profile.setdefault("levels", [])
        profile.setdefault("conditions", [])
        profile.setdefault("case_sensitive", False)

        return profile

    # ── CRUD ───────────────────────────────────────────────────────────────────

    def list_profiles(self) -> list[dict]:
        """Return all profiles sorted by name."""
        return sorted(self._cache.values(), key=lambda p: p["name"])

    def list_names(self) -> list[str]:
        return sorted(self._cache.keys())

    def get(self, name: str) -> dict | None:
        return self._cache.get(name)

    def get_by_partial_name(self, partial: str) -> list[dict]:
        """Find profiles whose name contains partial (case-insensitive)."""
        pl = partial.lower()
        return [p for n, p in self._cache.items() if pl in n.lower()]

    def create(self, profile: dict) -> dict:
        """Create a new user profile. Raises ValueError if name taken."""
        profile = self._validate_profile(profile)
        name = profile["name"]
        if name in self._cache:
            raise ValueError(f"Profile '{name}' already exists. Use update() to modify it.")
        filepath = self._user_path(name)
        self._save_file(profile, filepath)
        profile["_source_path"] = str(filepath)
        profile["_user_defined"] = True
        self._cache[name] = profile
        logger.info("Created profile: %s", name)
        return profile

    def update(self, name: str, updates: dict) -> dict:
        """Update an existing profile. Saves to user dir (never overwrites defaults)."""
        existing = self._cache.get(name)
        if existing is None:
            raise KeyError(f"Profile '{name}' not found.")
        merged = {**existing, **updates}
        merged["name"] = name  # name is immutable
        merged = self._validate_profile(merged)
        filepath = (Path(existing["_source_path"]) if existing.get("_user_defined") and existing.get("_source_path")
                    else self._user_path(name))
        self._save_file(merged, filepath)
        merged["_source_path"] = str(filepath)
        merged["_user_defined"] = True
        self._cache[name] = merged
        logger.info("Updated profile: %s", name)
        return merged

    def delete(self, name: str) -> bool:
        """Delete a user profile. Returns False if it's a default (not deletable)."""
        profile = self._cache.get(name)
        if profile is None:
            return False
        if not profile.get("_user_defined"):
            logger.warning("Cannot delete built-in profile: %s", name)
            return False
        path = Path(profile.get("_source_path", ""))
        if path.exists():
            path.unlink()
        del self._cache[name]
        logger.info("Deleted profile: %s", name)
        return True

    # ── Import / Export ─────────────────────────────────────────────────────────

    def export_profile(self, name: str, dest_path: str) -> None:
        """Export a profile to a JSON file."""
        profile = self._cache.get(name)
        if profile is None:
            raise KeyError(f"Profile '{name}' not found.")
        export_profile = {k: v for k, v in profile.items() if not k.startswith("_")}
        os.makedirs(os.path.dirname(dest_path) or ".", exist_ok=True)
        with open(dest_path, "w", encoding="utf-8") as f:
            f.write(fast_dumps(export_profile, indent=2))
        logger.info("Exported profile '%s' → %s", name, dest_path)

    def import_profile(self, src_path: str, overwrite: bool = False) -> dict:
        """Import a profile from a JSON file. Saves to user dir."""
        path = Path(src_path)
        if not path.exists():
            raise FileNotFoundError(f"Profile file not found: {src_path}")
        profile = self._load_file(path)
        name = profile["name"]
        if name in self._cache and not overwrite:
            raise ValueError(f"Profile '{name}' already exists. Use overwrite=True to replace.")
        old = self._cache.get(name)
        dest = (Path(old["_source_path"]) if old and old.get("_user_defined") and old.get("_source_path")
                else self._user_path(name))
        self._save_file(profile, dest)
        profile["_source_path"] = str(dest)
        profile["_user_defined"] = True
        self._cache[name] = profile
        logger.info("Imported profile '%s' from %s", name, src_path)
        return profile

    def export_all(self, dest_dir: str) -> int:
        """Export all profiles to a directory. Returns number exported."""
        dest = Path(dest_dir)
        dest.mkdir(parents=True, exist_ok=True)
        count = 0
        used: set = set()
        for name, profile in self._cache.items():
            export_profile = {k: v for k, v in profile.items() if not k.startswith("_")}
            out_path = dest / self._name_to_filename(name)
            # "C6:A" and "C6/A" have one safe file name: the second replaced
            # the first, 2 reported, 1 written (Codex audit 4, C6-01).
            if out_path.name.lower() in used:
                import hashlib
                h = hashlib.sha256(name.encode("utf-8")).hexdigest()[:8]
                out_path = dest / (out_path.stem + f"_{h}.json")
            used.add(out_path.name.lower())
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(fast_dumps(export_profile, indent=2))
            count += 1
        logger.info("Exported %d profiles to %s", count, dest_dir)
        return count

    # ── Filter generation ──────────────────────────────────────────────────────

    def build_filter(self, profile_names: list[str], base_filter: dict | None = None,
                     strict: bool = False) -> dict:
        """
        Build a combined filter dict for the given profiles (see
        core.filters.build_combined_filter).  Each entry is a profile name or
        the path of a profile JSON file.  With *strict*, an entry that is
        neither raises ProfileNotFoundError instead of being left out (the CLI:
        a missing profile silently meant no profile, Codex C6-1).
        """
        from evtx_tool.core.filters import empty_filter, build_combined_filter

        profiles = []
        missing = []
        for name in profile_names:
            if str(name).lower().endswith(".json") and os.path.isfile(name):
                try:
                    profiles.append(self._load_file(Path(name)))
                except Exception as exc:                       # noqa: BLE001
                    if strict:
                        raise ProfileNotFoundError([f"{name} ({exc})"]) from exc
                    missing.append(name)
                continue
            p = self._cache.get(name)
            if p is None:
                # A partial name must name ONE profile: it took the first of
                # several, and "" matched every one (Gemini audit 11-17).
                matches = self.get_by_partial_name(name) if str(name).strip() else []
                if len(matches) == 1:
                    profiles.append(matches[0])
                elif matches:
                    missing.append(f"{name!r} matches {len(matches)} profiles: "
                                   + ", ".join(sorted(m["name"] for m in matches)))
                else:
                    missing.append(repr(name) if not str(name).strip() else name)
            else:
                profiles.append(p)

        if missing:
            logger.warning("Profiles not found: %s", ", ".join(missing))
            if strict:
                raise ProfileNotFoundError(missing)

        bf = base_filter if base_filter is not None else empty_filter()
        return build_combined_filter(bf, profiles)

    # ── Helpers ────────────────────────────────────────────────────────────────

    _RESERVED = frozenset({"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
                           *(f"LPT{i}" for i in range(1, 10))})

    @classmethod
    def _name_to_filename(cls, name: str) -> str:
        """Convert profile name to a safe filename (a reserved Windows device
        name gets a "_" in front -- 13-07)."""
        safe = "".join(c if c.isalnum() or c in "- _" else "_" for c in name)[:80]
        if safe.split(".")[0].strip().upper() in cls._RESERVED:
            safe = "_" + safe
        return safe + ".json"

    def _user_path(self, name: str) -> Path:
        """The file for profile *name*: its safe name, or with a short hash
        when another profile's file already has it ("RDP:Inbound" and
        "RDP/Inbound" were one file, so one replaced the other; 11-10/13-07)."""
        if self._user_dir is None:
            raise OSError("No writable profile folder: the profile cannot be saved")
        p = self._user_dir / self._name_to_filename(name)
        if p.exists():
            try:
                with open(p, encoding="utf-8") as fh:
                    other = fast_loads(fh.read())
            except Exception:
                other = None
            if not (isinstance(other, dict) and other.get("name") == name):
                import hashlib
                h = hashlib.sha256(name.encode("utf-8")).hexdigest()[:8]
                p = self._user_dir / (p.stem + f"_{h}.json")
        return p

    @staticmethod
    def _save_file(profile: dict, path: Path) -> None:
        export = {k: v for k, v in profile.items() if not k.startswith("_")}
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(fast_dumps(export, indent=2))

    def __len__(self) -> int:
        return len(self._cache)

    def __contains__(self, name: str) -> bool:
        return name in self._cache
