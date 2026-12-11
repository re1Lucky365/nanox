pip install jsonschema pyyaml
python3 validate_security_policy.py policy.yaml --schema security-policy.schema.json
#!/usr/bin/env python3
"""Validate security policy / guardrail configs (JSON or YAML) against schema and invariants."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

try:
    import yaml  # type: ignore[import-untyped]
except ImportError:
    yaml = None

DURATION_RE = re.compile(r"^([1-9][0-9]*)([hmd])$")
VALID_VLANS = {10, 20, 30, 40, 50}


def parse_duration_hours(value: str) -> float:
    """Convert duration strings (e.g. '8h', '90d', '365d') to hours; 'm' = 30 days."""
    match = DURATION_RE.fullmatch(value.strip())
    if not match:
        raise ValueError(f"invalid duration format: {value!r}")
    amount = int(match.group(1))
    unit = match.group(2)
    if unit == "h":
        return float(amount)
    if unit == "d":
        return float(amount * 24)
    if unit == "m":
        return float(amount * 24 * 30)
    raise ValueError(f"unsupported duration unit: {unit!r}")


def load_document(path: Path) -> Any:
    raw = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        if yaml is None:
            raise RuntimeError("PyYAML is required to load .yaml/.yml files (or pass JSON)")
        return yaml.safe_load(raw)
    return json.loads(raw)


def check_vlan_value(val: Any, loc: str, errors: list[str]) -> None:
    if isinstance(val, bool) or not isinstance(val, int):
        errors.append(f"{loc}: VLAN must be an integer, got {val!r}")
        return
    if not (1 <= val <= 4094):
        errors.append(f"{loc}: VLAN {val} outside 802.1Q valid range 1..4094")
    elif val not in VALID_VLANS:
        errors.append(f"{loc}: VLAN {val} not in allowed homelab set {sorted(VALID_VLANS)}")


def validate_invariants(doc: dict[str, Any]) -> list[str]:
    errors: list[str] = []

    # 1. Unique rule IDs
    seen_ids: set[str] = set()
    rules = doc.get("rules", [])
    for idx, rule in enumerate(rules):
        rule_id = rule.get("id")
        if rule_id in seen_ids:
            errors.append(f"rules[{idx}].id: duplicate rule id {rule_id!r}")
        elif isinstance(rule_id, str):
            seen_ids.add(rule_id)

        # 3. VLAN invariants inside rule `when` conditions
        when = rule.get("when", {})
        if isinstance(when, dict):
            for key, val in when.items():
                if "vlan" in key.lower():
                    if isinstance(val, list):
                        for item in val:
                            check_vlan_value(item, f"rules[{idx}].when.{key}", errors)
                    else:
                        check_vlan_value(val, f"rules[{idx}].when.{key}", errors)

            # Enforce that VLAN 30 rules cannot be `allow` actions
            if when.get("source_vlan") == 30 and rule.get("action") == "allow":
                errors.append(
                    f"rules[{idx}] ({rule_id}): source_vlan 30 cannot have action 'allow'"
                )

    # 2. Duration bounds across roles and key max_age
    roles = doc.get("roles", {})
    for role_name, spec in roles.items():
        ttl_str = spec.get("max_session_ttl")
        if isinstance(ttl_str, str):
            try:
                hours = parse_duration_hours(ttl_str)
                if not (1.0 <= hours <= 168.0):
                    errors.append(
                        f"roles.{role_name}.max_session_ttl ({ttl_str}): must be between 1h and 168h"
                    )
            except ValueError as exc:
                errors.append(f"roles.{role_name}.max_session_ttl: {exc}")

    guest = roles.get("guest", {})
    max_grant_days = guest.get("max_grant_days")
    if isinstance(max_grant_days, int) and max_grant_days > 30:
        errors.append(
            f"roles.guest.max_grant_days ({max_grant_days}): exceeds 30-day guest limit"
        )

    max_age = doc.get("keys", {}).get("max_age", {})
    expected_bounds_hours: dict[str, tuple[float, float]] = {
        "master": (24.0, 8760.0),       # 1d .. 365d
        "vault": (24.0, 8760.0),        # 1d .. 365d
        "per_service": (1.0, 4320.0),   # 1h .. 180d
        "token": (1.0, 2160.0),         # 1h .. 90d
    }
    for key_name, (min_h, max_h) in expected_bounds_hours.items():
        val = max_age.get(key_name)
        if isinstance(val, str):
            try:
                hours = parse_duration_hours(val)
                if not (min_h <= hours <= max_h):
                    errors.append(
                        f"keys.max_age.{key_name} ({val}): {hours}h outside allowed [{min_h}h, {max_h}h]"
                    )
            except ValueError as exc:
                errors.append(f"keys.max_age.{key_name}: {exc}")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate security policy config.")
    parser.add_argument("policy", type=Path, help="Path to policy YAML or JSON file")
    parser.add_argument(
        "--schema",
        type=Path,
        default=Path("security-policy.schema.json"),
        help="Path to JSON Schema file (Draft 2020-12)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit machine-readable validation result as JSON",
    )
    args = parser.parse_args()

    try:
        schema = json.loads(args.schema.read_text(encoding="utf-8"))
        doc = load_document(args.policy)
    except Exception as exc:
        if args.json_output:
            print(json.dumps({"valid": False, "error": str(exc)}))
        else:
            print(f"Error loading files: {exc}", file=sys.stderr)
        return 2

    validator = Draft202012Validator(schema)
    schema_errors = [
        f"{'/'.join(str(p) for p in err.path) or '<root>'}: {err.message}"
        for err in sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    ]

    invariant_errors = validate_invariants(doc) if not schema_errors and isinstance(doc, dict) else []
    all_errors = schema_errors + invariant_errors

    if args.json_output:
        print(
            json.dumps(
                {
                    "valid": len(all_errors) == 0,
                    "schema_errors": schema_errors,
                    "invariant_errors": invariant_errors,
                },
                indent=2,
            )
        )
    elif all_errors:
        print(f"INVALID ({len(all_errors)} issue(s)):")
        for item in all_errors:
            print(f"  - {item}")
    else:
        print(f"VALID: {args.policy}")

    return 0 if not all_errors else 1


if __name__ == "__main__":
    sys.exit(main())
Robert Edward Evans 
# nanox

Sometimes you just want to read a file without leaving the terminal — without squinting at raw Markdown or jumping into a full editor. **`nanox` is built for that.**

![nanox rendering Markdown inside Ghostty](docs/preview-markdown.png)

## Why

When you're working in the shell, opening a file is usually a five-second detour: check a `README.md`, inspect a config on a remote server, skim a diff, or tweak a few lines and get back to your prompt.

You don't want to spin up an IDE for that. But reaching for `cat`, `less`, or `nano` drops you straight into a grid of monospace cells where prose is tiring to read, Markdown tables fall apart, and long files feel cramped.

Ghostty and Kitty can render real GPU frames directly inside the terminal via the Kitty Graphics Protocol. `nanox` uses Zed's GPUI (through [GPUIX](https://gpuix.dev/#run-in-a-terminal)) so reading and quick edits feel like a native app, right where your cursor already is:

- **Readable by default.** Markdown opens rendered with real typography, tables, and clickable links. Code opens syntax-highlighted. Diffs open structured.
- **Edit when you need to.** Hit `^E` to edit or `^P` for a live split preview, with the `nano` shortcuts you already know (`^W` to search, `^O` to save, `^X` to leave).
- **Works where your shell is.** Runs inline in Ghostty and Kitty locally or over SSH from a remote Linux box, and falls back to a native desktop window (`-w`) anywhere else.

| Code (`nanox src/cli.tsx`) | Live Split Markdown (`nanox -s README.md`) |
| --- | --- |
| ![nanox code view in Ghostty](docs/preview-code.png) | ![nanox split Markdown editing in Ghostty](docs/preview-split.png) |

## Quick Start

Requires [Ghostty](https://ghostty.org/) or [Kitty](https://sw.kovidgoyal.net/kitty/) for inline terminal rendering (pass `-w` in any other terminal to open a native window instead).

```bash
# Try it with Bun
bunx nanox README.md
bunx nanox src/app.ts

# Or build & install a standalone binary from source (~/.local/bin/nanox)
git clone https://github.com/IsakWesterlund/nanox.git
cd nanox
bun install
bun run install-global
```

## Reference

<details>
<summary><strong>Keybindings</strong> (nano-compatible)</summary>

| Shortcut | Action |
| --- | --- |
| `^X` / `Cmd+Q` / `q` | Exit (prompts to save if modified) |
| `^O` / `Cmd+S` | Write Out (Save / Save As) |
| `^W` / `Cmd+F` / `/` | Where Is (live search with highlights) |
| `^\` / `Alt+R` | Find & Replace |
| `^_` / `Cmd+G` / `:` | Go To Line |
| `^E` / `e` / `i` | Toggle Edit / View |
| `^P` / `s` | Toggle Split live preview |
| `^M` | Toggle Markdown Rendered / Source |
| `^R` / `Cmd+O` | Open another file |
| `^T` | Toggle Dark / Light theme |
| `^N` / `l` | Toggle line numbers |
| `^V` / `^Y` | Page Down / Page Up |
| `^G` / `?` | Toggle Help overlay |

</details>

<details>
<summary><strong>CLI Options</strong></summary>

```text
nanox [options] [+LINE] [file]

Options:
  +LINE                 Start at line number LINE (nano-compatible)
  -v, --view            Open in read-only view mode
  -e, --edit            Start directly in edit mode
  -s, --split           Start in side-by-side edit + live preview mode
  --source              Start markdown/diff files in syntax-highlighted source view
  -w, --window          Open in a native GPUI desktop window instead of inline terminal
  -t, --terminal        Force inline terminal mode (default)
  --theme <dark|light>  Color theme (default: dark)
  --lang <language>     Override syntax highlighting language
  -l, --linenumbers     Show line numbers (default: on)
  --no-linenumbers      Hide line numbers
  -h, --help            Show help
  -V, --version         Show version
```

</details>

<details>
<summary><strong>Development</strong></summary>

```bash
bun run start README.md   # Run from source
bun run build:cli         # Build bunx/npm bundle (dist/cli.mjs)
bun run install-global    # Compile standalone binary to ~/.local/bin/nanox
bun run typecheck         # Type-check
bun test                  # Run test suite
```

</details>
