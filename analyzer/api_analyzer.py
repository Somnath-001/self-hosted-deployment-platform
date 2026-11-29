"""API compatibility analyzer for DeployHub.

Compares the API contract of the running release with the contract of a
new release and reports changes that would break existing clients.

Supports OpenAPI 3.x and Swagger 2.0 JSON contracts, including local
"$ref" references (#/components/schemas/..., #/definitions/...),
allOf composition, nested objects and arrays.

Result format (stable; used by the controller and the dashboard):

    {
      "breaking_changes":     [{"type", "method", "path", "message", ...}],
      "non_breaking_changes": [{"type", "method", "path", "message", ...}],
      "added_endpoints":      [{"method", "path"}]
    }

Rules, from the point of view of an existing client:

Breaking
  removed_endpoint            operation removed (path, or one method on it)
  removed_required_field      required request field no longer accepted
  changed_field_type          request field type changed (number -> integer
                              narrows; integer -> number is allowed)
  new_required_field          request field that clients don't send yet is
                              now required (new, or previously optional)
  request_body_now_required   request body became mandatory
  removed_enum_value          request field/parameter no longer accepts a value
  new_required_parameter      required query/header/cookie parameter added,
                              or an optional one became required
  changed_parameter_type      parameter type changed incompatibly
  removed_response_status     a documented 2xx status is no longer returned
  removed_response_field      success response no longer contains a field
  response_field_now_optional success response field no longer guaranteed
  changed_response_field_type response field type changed (integer -> number
                              widens and breaks; number -> integer is allowed)

Non-breaking (reported for information)
  added_endpoint, added_optional_field, request_field_now_optional,
  removed_optional_field, removed_parameter, added_optional_parameter,
  added_enum_value, added_response_field, added_response_status,
  deprecated_endpoint, unresolved_ref, response_schema_undocumented
"""

import json
import re
import sys

HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
PARAMETER_LOCATIONS = ("query", "header", "cookie")
MAX_SCHEMA_DEPTH = 8

# Type changes that are safe in each direction.
SAFE_REQUEST_WIDENING = {("integer", "number")}
SAFE_RESPONSE_NARROWING = {("number", "integer")}


# ---------------------------------------------------------------------------
# Contract helpers
# ---------------------------------------------------------------------------

def load_contract(file_path):
    with open(file_path, "r") as file:
        return json.load(file)


def normalize_path(path):
    """/users/{id} and /users/{userId} are the same endpoint for clients."""
    return re.sub(r"\{[^}/]+\}", "{}", path)


class Contract:
    def __init__(self, document):
        if not isinstance(document, dict):
            raise ValueError("API contract must be a JSON object")
        paths = document.get("paths", {})
        if not isinstance(paths, dict):
            raise ValueError("API contract 'paths' must be an object")
        self.document = document
        self.paths = paths
        self.is_swagger2 = str(document.get("swagger", "")).startswith("2")
        self.unresolved_refs = set()

    def resolve(self, node, seen=()):
        """Follow local $ref pointers; unresolvable refs become {}."""
        while isinstance(node, dict) and "$ref" in node:
            ref = node["$ref"]
            if ref in seen or not isinstance(ref, str) or not ref.startswith("#/"):
                self.unresolved_refs.add(str(ref))
                return {}
            seen = seen + (ref,)
            target = self.document
            for part in ref[2:].split("/"):
                part = part.replace("~1", "/").replace("~0", "~")
                if not isinstance(target, dict) or part not in target:
                    self.unresolved_refs.add(ref)
                    return {}
                target = target[part]
            node = target
        return node if isinstance(node, dict) else {}

    # -- operations ---------------------------------------------------------

    def operations(self):
        """{(METHOD, normalized path): (path, operation, path_item)}"""
        result = {}
        for path, path_item in self.paths.items():
            path_item = self.resolve(path_item)
            for method, operation in path_item.items():
                if method.lower() in HTTP_METHODS and isinstance(operation, dict):
                    result[(method.upper(), normalize_path(path))] = (
                        path, operation, path_item
                    )
        return result

    def parameters(self, operation, path_item):
        """{(location, name): parameter} for query/header/cookie parameters."""
        merged = {}
        for source in (path_item.get("parameters", []), operation.get("parameters", [])):
            for parameter in source or []:
                parameter = self.resolve(parameter)
                location = parameter.get("in")
                name = parameter.get("name")
                if location in PARAMETER_LOCATIONS and name:
                    merged[(location, name)] = parameter
        return merged

    def parameter_schema(self, parameter):
        if self.is_swagger2 or "schema" not in parameter:
            return parameter
        return self.resolve(parameter.get("schema", {}))

    # -- request / response bodies -------------------------------------------

    def request_body(self, operation, path_item):
        """(schema or None, body required?)"""
        if self.is_swagger2:
            for parameter in operation.get("parameters", []) + path_item.get("parameters", []):
                parameter = self.resolve(parameter)
                if parameter.get("in") == "body":
                    return self.resolve(parameter.get("schema", {})), bool(parameter.get("required"))
            return None, False

        body = self.resolve(operation.get("requestBody", {}))
        if not body:
            return None, False
        schema = json_schema_from_content(body.get("content", {}))
        return (self.resolve(schema) if schema is not None else None), bool(body.get("required"))

    def responses(self, operation):
        """{status code: schema or None} for 2xx responses."""
        result = {}
        for code, response in (operation.get("responses") or {}).items():
            code = str(code)
            if not (code.startswith("2") and len(code) == 3 or code == "2XX"):
                continue
            response = self.resolve(response)
            if self.is_swagger2:
                schema = response.get("schema")
            else:
                schema = json_schema_from_content(response.get("content", {}))
            result[code] = self.resolve(schema) if schema is not None else None
        return result

    # -- schema flattening ---------------------------------------------------

    def fields(self, schema):
        """Flatten a schema to {"a.b[]": {"type", "required", "enum"}}."""
        flat = {}
        self._collect(schema, "", True, flat, 0, ())
        return flat

    def _merge_all_of(self, schema, seen, expanding=()):
        # `expanding` holds the refs whose allOf is being merged right now,
        # so schemas that include each other (A allOf [B], B allOf [A])
        # stop instead of recursing forever.
        if isinstance(schema, dict) and "$ref" in schema:
            if schema["$ref"] in expanding:
                return {}
            expanding = expanding + (schema["$ref"],)
        schema = self.resolve(schema)
        if "allOf" not in schema:
            return schema
        merged = {k: v for k, v in schema.items() if k != "allOf"}
        properties = dict(merged.get("properties", {}))
        required = list(merged.get("required", []))
        for part in schema["allOf"]:
            part = self._merge_all_of(part, seen, expanding)
            properties.update(part.get("properties", {}))
            required.extend(part.get("required", []))
            merged.setdefault("type", part.get("type"))
        merged["properties"] = properties
        merged["required"] = required
        return merged

    def _collect(self, schema, prefix, required, flat, depth, seen):
        if depth > MAX_SCHEMA_DEPTH:
            return
        if isinstance(schema, dict) and "$ref" in schema:
            if schema["$ref"] in seen:
                return
            seen = seen + (schema["$ref"],)
        schema = self._merge_all_of(schema, seen)

        if prefix:
            flat[prefix] = {
                "type": schema_type(schema),
                "required": required,
                "enum": schema.get("enum"),
            }

        if "properties" in schema or schema.get("type") == "object":
            required_names = set(schema.get("required", []))
            for name, child in (schema.get("properties") or {}).items():
                child_prefix = f"{prefix}.{name}" if prefix else name
                self._collect(child, child_prefix, name in required_names,
                              flat, depth + 1, seen)
        elif schema.get("type") == "array" and isinstance(schema.get("items"), dict):
            self._collect(schema["items"], f"{prefix}[]" if prefix else "[]",
                          True, flat, depth + 1, seen)


def json_schema_from_content(content):
    if not isinstance(content, dict) or not content:
        return None
    for media_type in ("application/json", "application/*+json", "*/*"):
        if media_type in content:
            return content[media_type].get("schema", {})
    for media_type, entry in content.items():
        if "json" in media_type:
            return entry.get("schema", {})
    return None


def schema_type(schema):
    if "type" in schema:
        value = schema["type"]
        if isinstance(value, list):  # OpenAPI 3.1: ["string", "null"]
            non_null = [t for t in value if t != "null"]
            return non_null[0] if len(non_null) == 1 else "|".join(sorted(value))
        return value
    if "properties" in schema:
        return "object"
    if "oneOf" in schema or "anyOf" in schema:
        return "mixed"
    return None


def type_change_is_safe(old_type, new_type, direction):
    if old_type == new_type or old_type is None or new_type is None:
        return True
    pair = (old_type, new_type)
    if direction == "request":
        return pair in SAFE_REQUEST_WIDENING
    return pair in SAFE_RESPONSE_NARROWING


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

class Report:
    def __init__(self):
        self.breaking = []
        self.non_breaking = []

    def add(self, breaking, change_type, method, path, message, **extra):
        change = {"type": change_type, "method": method, "path": path,
                  "message": message, **extra}
        (self.breaking if breaking else self.non_breaking).append(change)


def compare_enums(report, method, path, field, old_enum, new_enum, what):
    if old_enum is None and new_enum is None:
        return
    if new_enum is None:
        return  # restriction lifted: every old value still accepted
    if old_enum is None:
        report.add(True, "removed_enum_value", method, path,
                   f"{what} '{field}' is now limited to {new_enum}",
                   field=field, allowed=new_enum)
        return
    removed = [v for v in old_enum if v not in new_enum]
    added = [v for v in new_enum if v not in old_enum]
    if removed:
        report.add(True, "removed_enum_value", method, path,
                   f"{what} '{field}' no longer accepts {removed}",
                   field=field, removed_values=removed)
    if added:
        report.add(False, "added_enum_value", method, path,
                   f"{what} '{field}' also accepts {added}",
                   field=field, added_values=added)


def compare_request_body(report, method, path, old, new, old_op, new_op):
    old_schema, old_required = old.request_body(*old_op)
    new_schema, new_required = new.request_body(*new_op)

    if new_required and not old_required:
        report.add(True, "request_body_now_required", method, path,
                   "Request body is now required")

    if old_schema is not None and new_schema is not None:
        old_root = schema_type(old._merge_all_of(old_schema, ()))
        new_root = schema_type(new._merge_all_of(new_schema, ()))
        if not type_change_is_safe(old_root, new_root, "request"):
            report.add(True, "changed_field_type", method, path,
                       f"Request body changed type {old_root} -> {new_root}",
                       field="(body)", old_type=old_root, new_type=new_root)
            return

    old_fields = old.fields(old_schema) if old_schema is not None else {}
    new_fields = new.fields(new_schema) if new_schema is not None else {}

    for field in sorted(set(old_fields) | set(new_fields)):
        before = old_fields.get(field)
        after = new_fields.get(field)

        if after is None:
            if not parent_in(field, new_fields):
                continue
            if before["required"]:
                report.add(True, "removed_required_field", method, path,
                           f"Required request field '{field}' was removed", field=field)
            else:
                report.add(False, "removed_optional_field", method, path,
                           f"Optional request field '{field}' was removed", field=field)
            continue

        if before is None:
            if not parent_in(field, old_fields):
                continue
            if after["required"]:
                report.add(True, "new_required_field", method, path,
                           f"New required request field '{field}'", field=field)
            else:
                report.add(False, "added_optional_field", method, path,
                           f"New optional request field '{field}'", field=field)
            continue

        if after["required"] and not before["required"]:
            report.add(True, "new_required_field", method, path,
                       f"Request field '{field}' is now required", field=field)
        elif before["required"] and not after["required"]:
            report.add(False, "request_field_now_optional", method, path,
                       f"Request field '{field}' is now optional", field=field)

        if not type_change_is_safe(before["type"], after["type"], "request"):
            report.add(True, "changed_field_type", method, path,
                       f"Request field '{field}' changed type "
                       f"{before['type']} -> {after['type']}",
                       field=field, old_type=before["type"], new_type=after["type"])

        compare_enums(report, method, path, field, before["enum"], after["enum"],
                      "Request field")


def parent_of(field):
    """'a.b' -> 'a', 'tags[]' -> 'tags', 'a' -> None."""
    if field.endswith("[]"):
        return field[:-2] or None
    if "." in field:
        return field.rsplit(".", 1)[0]
    return None


def parent_in(field, fields):
    """True for top-level fields, or when the field's parent is in fields.

    Changes below a parent that was itself added or removed are covered
    by the parent's own entry, so they are not reported again.
    """
    parent = parent_of(field)
    return parent is None or parent in fields


def compare_parameters(report, method, path, old, new, old_op, new_op):
    old_params = old.parameters(*old_op)
    new_params = new.parameters(*new_op)

    for key in sorted(set(old_params) | set(new_params)):
        location, name = key
        label = f"{location} parameter '{name}'"
        before = old_params.get(key)
        after = new_params.get(key)

        if after is None:
            report.add(False, "removed_parameter", method, path,
                       f"The {label} was removed", field=name, location=location)
            continue
        if before is None:
            if after.get("required"):
                report.add(True, "new_required_parameter", method, path,
                           f"New required {label}", field=name, location=location)
            else:
                report.add(False, "added_optional_parameter", method, path,
                           f"New optional {label}", field=name, location=location)
            continue

        if after.get("required") and not before.get("required"):
            report.add(True, "new_required_parameter", method, path,
                       f"The {label} is now required", field=name, location=location)

        old_schema = old.parameter_schema(before)
        new_schema = new.parameter_schema(after)
        old_type, new_type = schema_type(old_schema), schema_type(new_schema)
        if not type_change_is_safe(old_type, new_type, "request"):
            report.add(True, "changed_parameter_type", method, path,
                       f"The {label} changed type {old_type} -> {new_type}",
                       field=name, location=location,
                       old_type=old_type, new_type=new_type)

        compare_enums(report, method, path, name, old_schema.get("enum"),
                      new_schema.get("enum"), f"{location.capitalize()} parameter")


def compare_responses(report, method, path, old, new, old_operation, new_operation):
    old_responses = old.responses(old_operation)
    new_responses = new.responses(new_operation)

    for code in sorted(set(new_responses) - set(old_responses)):
        report.add(False, "added_response_status", method, path,
                   f"Now also returns {code}", status=code)

    for code in sorted(old_responses):
        if code not in new_responses:
            report.add(True, "removed_response_status", method, path,
                       f"No longer returns {code}", status=code)
            continue

        old_schema, new_schema = old_responses[code], new_responses[code]
        if old_schema is None:
            continue
        if new_schema is None:
            # Undocumented is not the same as removed; don't guess.
            report.add(False, "response_schema_undocumented", method, path,
                       f"{code} response schema is no longer documented; "
                       "its fields were not compared", status=code)
            continue
        old_root = schema_type(old._merge_all_of(old_schema, ()))
        new_root = schema_type(new._merge_all_of(new_schema, ()))
        if not type_change_is_safe(old_root, new_root, "response"):
            report.add(True, "changed_response_field_type", method, path,
                       f"{code} response body changed type {old_root} -> {new_root}",
                       field="(body)", status=code,
                       old_type=old_root, new_type=new_root)
            continue
        old_fields = old.fields(old_schema)
        new_fields = new.fields(new_schema)

        for field in sorted(set(old_fields) | set(new_fields)):
            before = old_fields.get(field)
            after = new_fields.get(field)
            if before is None:
                if parent_in(field, old_fields):
                    report.add(False, "added_response_field", method, path,
                               f"{code} response has new field '{field}'",
                               field=field, status=code)
                continue
            if after is None:
                if parent_in(field, new_fields):
                    report.add(True, "removed_response_field", method, path,
                               f"{code} response no longer contains '{field}'",
                               field=field, status=code)
                continue
            if before["required"] and not after["required"]:
                report.add(True, "response_field_now_optional", method, path,
                           f"{code} response field '{field}' is no longer guaranteed",
                           field=field, status=code)
            if not type_change_is_safe(before["type"], after["type"], "response"):
                report.add(True, "changed_response_field_type", method, path,
                           f"{code} response field '{field}' changed type "
                           f"{before['type']} -> {after['type']}",
                           field=field, status=code,
                           old_type=before["type"], new_type=after["type"])


def analyze_changes(old_contract, new_contract):
    old = Contract(old_contract)
    new = Contract(new_contract)
    report = Report()

    old_operations = old.operations()
    new_operations = new.operations()
    new_paths = {}
    for method, normalized in new_operations:
        new_paths.setdefault(normalized, []).append(method)

    for key in sorted(set(old_operations) - set(new_operations)):
        method, normalized = key
        path = old_operations[key][0]
        remaining = sorted(new_paths.get(normalized, []))
        message = f"{method} {path} was removed"
        extra = {}
        if remaining:
            message += f"; the path still supports {', '.join(remaining)}"
            extra["available_methods"] = remaining
        report.add(True, "removed_endpoint", method, path, message, **extra)

    added = []
    for key in sorted(set(new_operations) - set(old_operations)):
        method, normalized = key
        path = new_operations[key][0]
        added.append({"method": method, "path": path})
        report.add(False, "added_endpoint", method, path, f"New endpoint {method} {path}")

    for key in sorted(set(old_operations) & set(new_operations)):
        method = key[0]
        old_path, old_operation, old_item = old_operations[key]
        new_path, new_operation, new_item = new_operations[key]
        path = new_path

        if new_operation.get("deprecated") and not old_operation.get("deprecated"):
            report.add(False, "deprecated_endpoint", method, path,
                       f"{method} {path} is now deprecated")

        compare_parameters(report, method, path, old, new,
                           (old_operation, old_item), (new_operation, new_item))
        compare_request_body(report, method, path, old, new,
                             (old_operation, old_item), (new_operation, new_item))
        compare_responses(report, method, path, old, new, old_operation, new_operation)

    for ref in sorted(old.unresolved_refs | new.unresolved_refs):
        report.add(False, "unresolved_ref", None, None,
                   f"Could not resolve {ref}; that schema was not compared",
                   ref=ref)

    return {
        "breaking_changes": report.breaking,
        "non_breaking_changes": report.non_breaking,
        "added_endpoints": added,
    }


def main():

    if len(sys.argv) != 3:
        print(
            "Usage: python api_analyzer.py "
            "<old_contract.json> <new_contract.json>"
        )
        sys.exit(1)

    old_contract = load_contract(sys.argv[1])
    new_contract = load_contract(sys.argv[2])

    result = analyze_changes(
        old_contract,
        new_contract
    )

    print(json.dumps(result, indent=2))

    if result["breaking_changes"]:
        print("\n❌ Breaking API changes detected!")
        sys.exit(1)

    print("\n✅ No breaking API changes detected.")


if __name__ == "__main__":
    main()
