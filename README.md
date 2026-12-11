module secpolicy-validate

go 1.22

require (
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.1
	gopkg.in/yaml.v3 v3.0.1
)
1.2
github.com/santhosh-tekuri/jsonschema/v6
6.0.
gopkg.in/yaml.v3
3.0.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"
)

const (
	ExitOK               = 0
	ExitValidationFailed = 1
	ExitUsageOrIOError   = 2
)

var (
	durationRE = regexp.MustCompile(`^([1-9][0-9]*)([hmd])$`)
	validVLANs = map[int]bool{10: true, 20: true, 30: true, 40: true, 50: true}
)

type ValidationReport struct {
	Valid           bool     `json:"valid"`
	PolicyPath      string   `json:"policy_path"`
	SchemaErrors    []string `json:"schema_errors"`
	InvariantErrors []string `json:"invariant_errors"`
	Error           string   `json:"error,omitempty"`
}

func parseDurationHours(val string) (float64, error) {
	m := durationRE.FindStringSubmatch(strings.TrimSpace(val))
	if m == nil {
		return 0, fmt.Errorf("invalid duration format %q", val)
	}
	amount, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, fmt.Errorf("invalid duration magnitude in %q: %w", val, err)
	}
	switch m[2] {
	case "h":
		return float64(amount), nil
	case "d":
		return float64(amount * 24), nil
	case "m":
		return float64(amount * 24 * 30), nil
	default:
		return 0, fmt.Errorf("unsupported duration unit %q", m[2])
	}
}

func loadInstance(path string) (any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".yaml" || ext == ".yml" {
		var yamlObj any
		if err := yaml.Unmarshal(raw, &yamlObj); err != nil {
			return nil, fmt.Errorf("failed to parse YAML: %w", err)
		}
		// Normalize to JSON-compatible primitive/map/slice types for jsonschema.Validate
		b, err := json.Marshal(yamlObj)
		if err != nil {
			return nil, fmt.Errorf("failed to normalize YAML to JSON: %w", err)
		}
		return jsonschema.UnmarshalJSON(bytes.NewReader(b))
	}
	return jsonschema.UnmarshalJSON(bytes.NewReader(raw))
}

func checkVLANValue(val any, loc string, errs *[]string) {
	num, ok := val.(float64)
	if !ok || num != float64(int(num)) {
		*errs = append(*errs, fmt.Sprintf("%s: VLAN must be an integer, got %v", loc, val))
		return
	}
	iv := int(num)
	if iv < 1 || iv > 4094 {
		*errs = append(*errs, fmt.Sprintf("%s: VLAN %d outside 802.1Q valid range 1..4094", loc, iv))
		return
	}
	if !validVLANs[iv] {
		*errs = append(*errs, fmt.Sprintf("%s: VLAN %d not in allowed VLAN set [10 20 30 40 50]", loc, iv))
	}
}

func validateInvariants(doc any) []string {
	var errs []string
	root, ok := doc.(map[string]any)
	if !ok {
		return []string{"<root>: document must be a JSON object"}
	}

	// 1. Unique rule IDs & 3. VLAN / VLAN 30 invariants
	seenIDs := make(map[string]bool)
	if rules, ok := root["rules"].([]any); ok {
		for i, item := range rules {
			rule, ok := item.(map[string]any)
			if !ok {
				continue
			}
			ruleID, _ := rule["id"].(string)
			if ruleID != "" {
				if seenIDs[ruleID] {
					errs = append(errs, fmt.Sprintf("rules[%d].id: duplicate rule id %q", i, ruleID))
				}
				seenIDs[ruleID] = true
			}

			action, _ := rule["action"].(string)
			if when, ok := rule["when"].(map[string]any); ok {
				for k, v := range when {
					if strings.Contains(strings.ToLower(k), "vlan") {
						loc := fmt.Sprintf("rules[%d].when.%s", i, k)
						if arr, isSlice := v.([]any); isSlice {
							for _, elem := range arr {
								checkVLANValue(elem, loc, &errs)
							}
						} else {
							checkVLANValue(v, loc, &errs)
						}
					}
				}
				if srcVLAN, ok := when["source_vlan"].(float64); ok && int(srcVLAN) == 30 && action == "allow" {
					errs = append(errs, fmt.Sprintf("rules[%d] (%s): source_vlan 30 cannot have action 'allow'", i, ruleID))
				}
			}
		}
	}

	// 2. Duration bounds across roles and key max_age
	if roles, ok := root["roles"].(map[string]any); ok {
		roleNames := make([]string, 0, len(roles))
		for r := range roles {
			roleNames = append(roleNames, r)
		}
		sort.Strings(roleNames)

		for _, rName := range roleNames {
			spec, ok := roles[rName].(map[string]any)
			if !ok {
				continue
			}
			if ttlStr, ok := spec["max_session_ttl"].(string); ok {
				hrs, err := parseDurationHours(ttlStr)
				if err != nil {
					errs = append(errs, fmt.Sprintf("roles.%s.max_session_ttl: %v", rName, err))
				} else if hrs < 1.0 || hrs > 168.0 {
					errs = append(errs, fmt.Sprintf("roles.%s.max_session_ttl (%s): must be between 1h and 168h", rName, ttlStr))
				}
			}
			if rName == "guest" {
				if days, ok := spec["max_grant_days"].(float64); ok && int(days) > 30 {
					errs = append(errs, fmt.Sprintf("roles.guest.max_grant_days (%d): exceeds 30-day guest limit", int(days)))
				}
			}
		}
	}

	if keysObj, ok := root["keys"].(map[string]any); ok {
		if maxAge, ok := keysObj["max_age"].(map[string]any); ok {
			bounds := map[string][2]float64{
				"master":      {24.0, 8760.0}, // 1d .. 365d
				"vault":       {24.0, 8760.0}, // 1d .. 365d
				"per_service": {1.0, 4320.0},  // 1h .. 180d
				"token":       {1.0, 2160.0},  // 1h .. 90d
			}
			keyNames := make([]string, 0, len(bounds))
			for k := range bounds {
				keyNames = append(keyNames, k)
			}
			sort.Strings(keyNames)

			for _, kName := range keyNames {
				rawVal, ok := maxAge[kName].(string)
				if !ok {
					continue
				}
				hrs, err := parseDurationHours(rawVal)
				if err != nil {
					errs = append(errs, fmt.Sprintf("keys.max_age.%s: %v", kName, err))
					continue
				}
				minH, maxH := bounds[kName][0], bounds[kName][1]
				if hrs < minH || hrs > maxH {
					errs = append(errs, fmt.Sprintf("keys.max_age.%s (%s): %.0fh outside allowed [%.0fh, %.0fh]", kName, rawVal, hrs, minH, maxH))
				}
			}
		}
	}

	return errs
}

func emitReport(rep ValidationReport, asJSON bool) {
	if asJSON {
		enc, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(enc))
		return
	}
	if rep.Error != "" {
		fmt.Fprintf(os.Stderr, "Error: %s\n", rep.Error)
		return
	}
	total := len(rep.SchemaErrors) + len(rep.InvariantErrors)
	if total == 0 {
		fmt.Printf("VALID: %s\n", rep.PolicyPath)
		return
	}
	fmt.Printf("INVALID (%d issue(s)): %s\n", total, rep.PolicyPath)
	for _, e := range rep.SchemaErrors {
		fmt.Printf("  - [schema] %s\n", e)
	}
	for _, e := range rep.InvariantErrors {
		fmt.Printf("  - [invariant] %s\n", e)
	}
}

func run(args []string) int {
	fs := flag.NewFlagSet("secpolicy-validate", flag.ContinueOnError)
	schemaPath := fs.String("schema", "security-policy.schema.json", "Path to Draft 2020-12 JSON Schema file")
	jsonOut := fs.Bool("json", false, "Emit structured JSON report")

	if err := fs.Parse(args); err != nil {
		return ExitUsageOrIOError
	}
	if fs.NArg() != 1 {
		rep := ValidationReport{
			Valid:      false,
			Error:      "usage: secpolicy-validate [--schema path] [--json] <policy.yaml|policy.json>",
			SchemaErrors:    []string{},
			InvariantErrors: []string{},
		}
		emitReport(rep, *jsonOut)
		return ExitUsageOrIOError
	}

	policyPath := fs.Arg(0)
	rep := ValidationReport{
		Valid:           false,
		PolicyPath:      policyPath,
		SchemaErrors:    []string{},
		InvariantErrors: []string{},
	}

	compiler := jsonschema.NewCompiler()
	sch, err := compiler.Compile(*schemaPath)
	if err != nil {
		rep.Error = fmt.Sprintf("failed to compile schema %q: %v", *schemaPath, err)
		emitReport(rep, *jsonOut)
		return ExitUsageOrIOError
	}

	doc, err := loadInstance(policyPath)
	if err != nil {
		rep.Error = fmt.Sprintf("failed to load policy %q: %v", policyPath, err)
		emitReport(rep, *jsonOut)
		return ExitUsageOrIOError
	}

	if err := sch.Validate(doc); err != nil {
		var valErr *jsonschema.ValidationError
		if errors.As(err, &valErr) {
			detailed := valErr.DetailedOutput()
			if len(detailed.Errors) > 0 {
				for _, child := range detailed.Errors {
					loc := child.InstanceLocation
					if loc == "" {
						loc = "<root>"
					}
					msg := child.Error.String()
					rep.SchemaErrors = append(rep.SchemaErrors, fmt.Sprintf("%s: %s", loc, msg))
				}
			}
			if len(rep.SchemaErrors) == 0 {
				rep.SchemaErrors = append(rep.SchemaErrors, valErr.Error())
			}
		} else {
			rep.SchemaErrors = append(rep.SchemaErrors, err.Error())
		}
	}

	if len(rep.SchemaErrors) == 0 {
		rep.InvariantErrors = validateInvariants(doc)
	}

	rep.Valid = len(rep.SchemaErrors) == 0 && len(rep.InvariantErrors) == 0
	emitReport(rep, *jsonOut)

	if rep.Valid {
		return ExitOK
	}
	return ExitValidationFailed
}

func main() {
	os.Exit(run(os.Args[1:]))
}
github.com/santhosh-tekuri/jsonschema/v6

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
