"""MOCK of the Terraform plan service (Spacelift).

In production, plans are NOT run by the scanner. Spacelift already runs
`terraform plan` for every PR in its own isolated runner with its own scoped
cloud credentials and state access; the bot only fetches the resulting plan JSON
for the PR's commit over Spacelift's API with a read-only token.

This mock returns the same shape as `terraform show -json` (`resource_changes`
with create / update / delete actions) so the consumer does not change when the
real client is swapped in. It builds the "plan" by parsing the base and head
`.tf` files and diffing resource blocks. That means, unlike a real plan, it has
no state, no refresh, no variable or module resolution and no provider defaults:
it can show what the configuration asks for, not what the cloud will actually do.
"""
from __future__ import annotations

import re

_BLOCK = re.compile(r'^\s*(resource|module)\s+"([^"]+)"(?:\s+"([^"]+)")?\s*\{', re.M)


def _body(text: str, start: int) -> str:
    depth, i, quote = 1, start, None
    while i < len(text) and depth:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = None
        elif ch == '"':
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        i += 1
    return text[start:i - 1]


def _attributes(body: str, prefix: str = "") -> dict[str, str]:
    """Flatten `key = value` and nested `block { ... }` into {"block.key": "value"}."""
    out, i, lines = {}, 0, body.split("\n")
    while i < len(lines):
        line = lines[i].strip()
        m = re.match(r'^([\w-]+)\s*=\s*(.*)$', line)
        nested = re.match(r'^([\w-]+)(?:\s+"[^"]*")*\s*\{\s*$', line)
        if m:
            value = m.group(2)
            while value.count("[") + value.count("{") + value.count("(") > value.count("]") + value.count("}") + value.count(")") and i + 1 < len(lines):
                i += 1
                value += " " + lines[i].strip()
            out[prefix + m.group(1)] = re.sub(r"\s+", " ", value).strip()
        elif nested:
            depth, j = 1, i + 1
            while j < len(lines) and depth:
                depth += lines[j].count("{") - lines[j].count("}")
                j += 1
            out.update(_attributes("\n".join(lines[i + 1:j - 1]), f"{prefix}{nested.group(1)}."))
            i = j - 1
        i += 1
    return out


def _resources(files: dict[str, str]) -> dict[str, dict]:
    found = {}
    for path, text in files.items():
        for m in _BLOCK.finditer(text or ""):
            kind, a, b = m.groups()
            address = f"module.{a}" if kind == "module" else f"{a}.{b}"
            found[address] = {"type": "module" if kind == "module" else a, "file": path,
                              "attributes": _attributes(_body(text, m.end()))}
    return found


def get_plan(base_files: dict[str, str], head_files: dict[str, str]) -> dict:
    """Plan for the change between two sets of .tf files ({path: content})."""
    before, after = _resources(base_files), _resources(head_files)
    changes = []
    for address in sorted(set(before) | set(after)):
        b, a = before.get(address), after.get(address)
        if b and a and b["attributes"] == a["attributes"]:
            continue
        actions = ["create"] if not b else ["delete"] if not a else ["update"]
        changes.append({"address": address, "type": (a or b)["type"], "file": (a or b)["file"],
                        "change": {"actions": actions, "before": b["attributes"] if b else None,
                                   "after": a["attributes"] if a else None}})
    return {"format_version": "mock-1", "source": "spacelift (mock)", "resource_changes": changes}
