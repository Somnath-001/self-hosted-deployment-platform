"""Before/after contract tests for the extended analyzer (audit issue R2)."""

import copy
import json
from pathlib import Path

import pytest

from analyzer.api_analyzer import analyze_changes


# ---------------------------------------------------------------------------
# A FastAPI-style OpenAPI 3 contract using components/$ref
# ---------------------------------------------------------------------------

BASE = {
    "openapi": "3.0.2",
    "info": {"title": "Shop", "version": "1.0"},
    "paths": {
        "/orders": {
            "get": {
                "parameters": [
                    {"name": "status", "in": "query", "required": False,
                     "schema": {"type": "string", "enum": ["open", "closed"]}},
                    {"name": "limit", "in": "query", "required": False,
                     "schema": {"type": "integer"}},
                ],
                "responses": {"200": {"content": {"application/json": {"schema": {
                    "type": "array", "items": {"$ref": "#/components/schemas/Order"}}}}}},
            },
            "post": {
                "requestBody": {"required": True, "content": {"application/json": {
                    "schema": {"$ref": "#/components/schemas/OrderCreate"}}}},
                "responses": {"201": {"content": {"application/json": {
                    "schema": {"$ref": "#/components/schemas/Order"}}}}},
            },
        },
        "/orders/{order_id}": {
            "get": {
                "parameters": [{"name": "order_id", "in": "path", "required": True,
                                "schema": {"type": "integer"}}],
                "responses": {"200": {"content": {"application/json": {
                    "schema": {"$ref": "#/components/schemas/Order"}}}}},
            },
            "delete": {"responses": {"204": {"description": "deleted"}}},
        },
    },
    "components": {"schemas": {
        "OrderCreate": {
            "type": "object",
            "required": ["item", "quantity"],
            "properties": {
                "item": {"type": "string"},
                "quantity": {"type": "integer"},
                "note": {"type": "string"},
                "priority": {"type": "string", "enum": ["low", "high"]},
                "price": {"type": "integer"},
                "tags": {"type": "array", "items": {"type": "string"}},
                "address": {"$ref": "#/components/schemas/Address"},
            },
        },
        "Address": {
            "type": "object",
            "required": ["zip"],
            "properties": {"zip": {"type": "string"}, "city": {"type": "string"}},
        },
        "Order": {
            "type": "object",
            "required": ["id", "item", "total"],
            "properties": {
                "id": {"type": "integer"},
                "item": {"type": "string"},
                "total": {"type": "number"},
                "status": {"type": "string"},
            },
        },
    }},
}


def changed(mutate):
    new = copy.deepcopy(BASE)
    mutate(new)
    return analyze_changes(BASE, new)


def types(result, key="breaking_changes"):
    return sorted({change["type"] for change in result[key]})


def only_breaking(result, change_type, **match):
    hits = [c for c in result["breaking_changes"] if c["type"] == change_type
            and all(c.get(k) == v for k, v in match.items())]
    assert hits, result["breaking_changes"]
    for change in result["breaking_changes"]:
        assert change["message"]
    return hits[0]


def schemas(contract):
    return contract["components"]["schemas"]


def test_identical_contract_reports_nothing():
    result = analyze_changes(BASE, copy.deepcopy(BASE))
    assert result == {"breaking_changes": [], "non_breaking_changes": [], "added_endpoints": []}


# ---------------------------------------------------------------------------
# Breaking changes
# ---------------------------------------------------------------------------

def test_removed_method_names_remaining_methods():
    result = changed(lambda c: c["paths"]["/orders/{order_id}"].pop("delete"))
    change = only_breaking(result, "removed_endpoint", method="DELETE")
    assert change["available_methods"] == ["GET"]


def test_changed_method_is_breaking():
    def mutate(c):
        c["paths"]["/orders/{order_id}"]["patch"] = c["paths"]["/orders/{order_id}"].pop("delete")
    result = changed(mutate)
    only_breaking(result, "removed_endpoint", method="DELETE")
    assert {"method": "PATCH", "path": "/orders/{order_id}"} in result["added_endpoints"]


def test_new_required_request_field():
    def mutate(c):
        schemas(c)["OrderCreate"]["properties"]["currency"] = {"type": "string"}
        schemas(c)["OrderCreate"]["required"].append("currency")
    only_breaking(changed(mutate), "new_required_field", field="currency")


def test_optional_request_field_becomes_required():
    only_breaking(changed(lambda c: schemas(c)["OrderCreate"]["required"].append("note")),
                  "new_required_field", field="note")


def test_request_body_becomes_required():
    def mutate(c):
        c["paths"]["/orders"]["get"]["requestBody"] = {"required": True, "content": {
            "application/json": {"schema": {"type": "object"}}}}
    only_breaking(changed(mutate), "request_body_now_required", method="GET")


def test_request_enum_value_removed():
    only_breaking(changed(lambda c: schemas(c)["OrderCreate"]["properties"]["priority"].update(enum=["high"])),
                  "removed_enum_value", field="priority")


def test_request_enum_added_where_none_existed():
    only_breaking(changed(lambda c: schemas(c)["OrderCreate"]["properties"]["note"].update(enum=["gift"])),
                  "removed_enum_value", field="note")


def test_new_required_query_parameter():
    def mutate(c):
        c["paths"]["/orders"]["get"]["parameters"].append(
            {"name": "tenant", "in": "query", "required": True, "schema": {"type": "string"}})
    only_breaking(changed(mutate), "new_required_parameter", field="tenant")


def test_query_parameter_becomes_required():
    only_breaking(changed(lambda c: c["paths"]["/orders"]["get"]["parameters"][1].update(required=True)),
                  "new_required_parameter", field="limit")


def test_parameter_type_change():
    only_breaking(changed(lambda c: c["paths"]["/orders"]["get"]["parameters"][1]["schema"].update(type="string")),
                  "changed_parameter_type", field="limit")


def test_parameter_enum_narrowed():
    only_breaking(changed(lambda c: c["paths"]["/orders"]["get"]["parameters"][0]["schema"].update(enum=["open"])),
                  "removed_enum_value", field="status")


def test_success_status_removed():
    def mutate(c):
        responses = c["paths"]["/orders"]["post"]["responses"]
        responses["200"] = responses.pop("201")
    result = changed(mutate)
    only_breaking(result, "removed_response_status", status="201")
    assert "added_response_status" in types(result, "non_breaking_changes")


def test_response_field_removed_through_ref():
    result = changed(lambda c: schemas(c)["Order"]["properties"].pop("status"))
    # Order is used by three operations; each one is reported.
    hits = [c for c in result["breaking_changes"] if c["type"] == "removed_response_field"]
    assert {(c["method"], c["path"]) for c in hits} == {
        ("GET", "/orders"), ("POST", "/orders"), ("GET", "/orders/{order_id}")}
    assert {c["field"] for c in hits} == {"status", "[].status"}


def test_response_field_no_longer_guaranteed():
    only_breaking(changed(lambda c: schemas(c)["Order"]["required"].remove("total")),
                  "response_field_now_optional", field="total")


@pytest.mark.parametrize("old,new", [("integer", "string"), ("integer", "number")])
def test_response_field_type_change(old, new):
    only_breaking(changed(lambda c: schemas(c)["Order"]["properties"]["id"].update(type=new)),
                  "changed_response_field_type", field="id")


def test_nested_request_field_type_change_through_ref():
    change = only_breaking(changed(lambda c: schemas(c)["Address"]["properties"]["zip"].update(type="integer")),
                           "changed_field_type", field="address.zip")
    assert (change["old_type"], change["new_type"]) == ("string", "integer")


def test_array_item_type_change():
    only_breaking(changed(lambda c: schemas(c)["OrderCreate"]["properties"]["tags"]["items"].update(type="integer")),
                  "changed_field_type", field="tags[]")


def test_request_number_narrowed_to_integer():
    old = copy.deepcopy(BASE)
    schemas(old)["OrderCreate"]["properties"]["price"]["type"] = "number"
    # number -> integer: clients sending 9.99 are now rejected.
    only_breaking(analyze_changes(old, BASE), "changed_field_type", field="price")


def test_response_root_shape_change():
    def mutate(c):
        c["paths"]["/orders"]["get"]["responses"]["200"]["content"]["application/json"]["schema"] = {
            "$ref": "#/components/schemas/Order"}
    result = changed(mutate)
    change = only_breaking(result, "changed_response_field_type", field="(body)")
    assert (change["old_type"], change["new_type"]) == ("array", "object")


def test_all_of_composition():
    old = {"openapi": "3.0.0", "paths": {"/x": {"post": {"requestBody": {"content": {"application/json": {
        "schema": {"allOf": [{"$ref": "#/components/schemas/Base"},
                             {"type": "object", "properties": {"extra": {"type": "string"}}}]}}}},
        "responses": {"200": {"description": "ok"}}}}},
        "components": {"schemas": {"Base": {"type": "object", "required": ["name"],
                                            "properties": {"name": {"type": "string"}}}}}}
    new = copy.deepcopy(old)
    new["components"]["schemas"]["Base"] = {"type": "object", "properties": {}}
    result = analyze_changes(old, new)
    assert types(result) == ["removed_required_field"]


def test_swagger2_body_parameter_and_definitions():
    old = {
        "swagger": "2.0",
        "paths": {"/users": {"post": {
            "parameters": [{"in": "body", "name": "body", "required": True,
                            "schema": {"$ref": "#/definitions/User"}}],
            "responses": {"200": {"schema": {"$ref": "#/definitions/User"}}},
        }}},
        "definitions": {"User": {"type": "object", "required": ["email"],
                                 "properties": {"email": {"type": "string"},
                                                "age": {"type": "integer"}}}},
    }
    new = copy.deepcopy(old)
    del new["definitions"]["User"]["properties"]["email"]
    new["definitions"]["User"]["required"] = []
    result = analyze_changes(old, new)
    assert "removed_required_field" in types(result)
    assert "removed_response_field" in types(result)


# ---------------------------------------------------------------------------
# Not breaking
# ---------------------------------------------------------------------------

def test_renamed_path_parameter_is_same_endpoint():
    def mutate(c):
        item = c["paths"].pop("/orders/{order_id}")
        item["get"]["parameters"][0]["name"] = "id"
        c["paths"]["/orders/{id}"] = item
    result = changed(mutate)
    assert result["breaking_changes"] == []
    assert result["added_endpoints"] == []


@pytest.mark.parametrize("mutate,expected", [
    (lambda c: schemas(c)["OrderCreate"]["properties"].update(gift={"type": "boolean"}), "added_optional_field"),
    (lambda c: schemas(c)["OrderCreate"]["required"].remove("quantity"), "request_field_now_optional"),
    (lambda c: schemas(c)["OrderCreate"]["properties"].pop("note"), "removed_optional_field"),
    (lambda c: schemas(c)["Order"]["properties"].update(created={"type": "string"}), "added_response_field"),
    (lambda c: c["paths"].update({"/health": {"get": {"responses": {"200": {"description": "ok"}}}}}), "added_endpoint"),
    (lambda c: c["paths"]["/orders"]["get"].update(deprecated=True), "deprecated_endpoint"),
    (lambda c: c["paths"]["/orders"]["get"]["parameters"].pop(1), "removed_parameter"),
    (lambda c: c["paths"]["/orders"]["get"]["parameters"].append(
        {"name": "page", "in": "query", "schema": {"type": "integer"}}), "added_optional_parameter"),
    (lambda c: schemas(c)["OrderCreate"]["properties"]["priority"].update(enum=["low", "high", "urgent"]), "added_enum_value"),
    (lambda c: schemas(c)["OrderCreate"]["properties"]["price"].update(type="number"), None),
    (lambda c: schemas(c)["Order"]["properties"]["total"].update(type="integer"), None),
    (lambda c: schemas(c)["OrderCreate"]["properties"]["priority"].pop("enum"), None),
])
def test_compatible_changes(mutate, expected):
    result = changed(mutate)
    assert result["breaking_changes"] == []
    if expected:
        assert expected in types(result, "non_breaking_changes")


def test_removed_nested_object_is_reported_once():
    result = changed(lambda c: schemas(c)["OrderCreate"]["properties"].pop("address"))
    fields = [c["field"] for c in result["non_breaking_changes"] if c.get("path") == "/orders"]
    assert fields == ["address"]
    assert result["breaking_changes"] == []


def test_removed_array_field_is_reported_once():
    result = changed(lambda c: schemas(c)["OrderCreate"]["properties"].pop("tags"))
    assert [c["field"] for c in result["non_breaking_changes"]] == ["tags"]


def test_new_optional_object_with_required_child_is_not_breaking():
    def mutate(c):
        schemas(c)["OrderCreate"]["properties"]["billing"] = {"$ref": "#/components/schemas/Address"}
    result = changed(mutate)
    assert result["breaking_changes"] == []
    assert [c["field"] for c in result["non_breaking_changes"]] == ["billing"]


# ---------------------------------------------------------------------------
# Robustness
# ---------------------------------------------------------------------------

def test_cyclic_refs_terminate():
    old = {"openapi": "3.0.0", "paths": {"/n": {"get": {"responses": {"200": {"content": {
        "application/json": {"schema": {"$ref": "#/components/schemas/Node"}}}}}}}},
        "components": {"schemas": {"Node": {"type": "object", "properties": {
            "value": {"type": "string"},
            "child": {"$ref": "#/components/schemas/Node"}}}}}}
    assert analyze_changes(old, copy.deepcopy(old))["breaking_changes"] == []


def test_unresolvable_ref_is_reported_not_fatal():
    old = {"openapi": "3.0.0", "paths": {"/x": {"get": {"responses": {"200": {"content": {
        "application/json": {"schema": {"$ref": "other.json#/Thing"}}}}}}}}}
    result = analyze_changes(old, copy.deepcopy(old))
    assert result["breaking_changes"] == []
    assert types(result, "non_breaking_changes") == ["unresolved_ref"]


@pytest.mark.parametrize("bad", [[], {"paths": []}, "text"])
def test_invalid_contract_raises(bad):
    with pytest.raises(ValueError):
        analyze_changes(bad, BASE)


def test_ci_contracts_stay_compatible():
    contracts = Path(__file__).resolve().parents[1] / "contracts"
    old = json.loads((contracts / "old.json").read_text())
    new = json.loads((contracts / "new.json").read_text())
    assert analyze_changes(old, new)["breaking_changes"] == []


def test_undocumented_response_schema_is_not_treated_as_removed():
    def mutate(c):
        c["paths"]["/orders/{order_id}"]["get"]["responses"]["200"] = {"description": "ok"}
    result = changed(mutate)
    assert result["breaking_changes"] == []
    assert types(result, "non_breaking_changes") == ["response_schema_undocumented"]


def test_mutually_recursive_all_of_is_analysed():
    contract = {"openapi": "3.0.0", "paths": {"/x": {"post": {"requestBody": {"content": {
        "application/json": {"schema": {"$ref": "#/components/schemas/A"}}}}}}},
        "components": {"schemas": {
            "A": {"allOf": [{"$ref": "#/components/schemas/B"},
                            {"type": "object", "properties": {"a": {"type": "string"}}}]},
            "B": {"allOf": [{"$ref": "#/components/schemas/A"},
                            {"type": "object", "properties": {"b": {"type": "integer"}}}]}}}}
    assert analyze_changes(contract, copy.deepcopy(contract))["breaking_changes"] == []

    changed_contract = copy.deepcopy(contract)
    changed_contract["components"]["schemas"]["B"]["allOf"][1]["properties"]["b"]["type"] = "string"
    result = analyze_changes(contract, changed_contract)
    assert [(c["type"], c["field"]) for c in result["breaking_changes"]] == [("changed_field_type", "b")]
