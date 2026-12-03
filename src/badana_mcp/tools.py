"""Small, framework-independent tool registry and conservative schema inference."""
from dataclasses import dataclass
from copy import deepcopy
import inspect
import types
from typing import Any, Literal, Union, get_args, get_origin, get_type_hints
from collections.abc import Callable

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry
from .config import TOOL_NAME
from .jsonutil import canonical, reserved
from .errors import InvalidInput


def permission_names(values):
    if isinstance(values, str):
        raise ValueError("Permissions must be a collection")
    result = frozenset(values)
    if not result or any(not isinstance(x, str) or not x.strip() or len(x) > 160 for x in result):
        raise ValueError("Nonempty permission names required")
    return result


def type_schema(annotation):
    if annotation in (str, int, float, bool, type(None)):
        return {"type": {str:"string", int:"integer", float:"number", bool:"boolean",
                         type(None):"null"}[annotation]}
    origin, args = get_origin(annotation), get_args(annotation)
    if origin is list and len(args) == 1:
        return {"type":"array", "items":type_schema(args[0])}
    if origin is dict and len(args) == 2 and args[0] is str:
        return {"type":"object", "additionalProperties":type_schema(args[1])}
    if origin in (Union, types.UnionType):
        return {"anyOf":[type_schema(x) for x in args]}
    if origin is Literal and args and all(type(x) in (str,int,float,bool,type(None)) for x in args):
        return {"enum":list(args)}
    raise ValueError("Unsupported type hint; supply explicit input_schema")


def infer_schema(handler):
    params = list(inspect.signature(handler).parameters.values())
    if not params or params[0].kind not in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD):
        raise ValueError("First parameter must accept ToolContext")
    hints = get_type_hints(handler)
    properties, required = {}, []
    for p in params[1:]:
        if p.kind not in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY):
            raise ValueError("Explicit named tool parameters required")
        if p.name not in hints:
            raise ValueError("Type hints or explicit input_schema required")
        schema = type_schema(hints[p.name])
        if p.default is inspect.Parameter.empty:
            required.append(p.name)
        else:
            canonical(p.default)
            Draft202012Validator(schema, registry=Registry()).validate(p.default)
            schema["default"] = p.default
        properties[p.name] = schema
    return {"type":"object","properties":properties,"required":required,"additionalProperties":False}


def validate_schema(schema):
    if not isinstance(schema, dict) or schema.get("type") != "object":
        raise ValueError("Object input schema required")
    if len(canonical(schema)) > 65536:
        raise ValueError("Schema too large")
    if any(reserved(k) for k in schema.get("properties", {})):
        raise ValueError("Reserved tool argument")
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(deepcopy(schema), registry=Registry(), format_checker=FormatChecker())


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    read_only: bool
    permissions: frozenset[str]
    validator: Draft202012Validator
    handler: Callable

    def manifest(self):
        return {"name":self.name, "description":self.description, "read_only":self.read_only,
                "permissions":sorted(self.permissions), "input_schema":deepcopy(self.validator.schema)}

    def descriptor(self):
        return {"name":self.name, "description":self.description, "inputSchema":deepcopy(self.validator.schema),
                "annotations":{"readOnlyHint":self.read_only, "destructiveHint":not self.read_only,
                               "idempotentHint":self.read_only, "openWorldHint":False}}

    def validate(self, arguments):
        try:
            self.validator.validate(arguments)
            inspect.signature(self.handler).bind(None, **arguments)
        except Exception as exc:
            raise InvalidInput() from exc


class ToolRegistry:
    def __init__(self, product_slug: str):
        self._tools = {}
        self._product_slug = product_slug
        self._frozen = False

    def freeze(self):
        self._frozen = True

    def tool(self, *, name=None, description=None, permissions: list[str] | tuple[str, ...],
             read_only: bool, input_schema=None):
        def decorate(handler):
            if self._frozen:
                raise RuntimeError("Tool registry is frozen")
            n = name if name is not None else handler.__name__
            desc = description if description is not None else inspect.getdoc(handler)
            if (not isinstance(n, str) or not TOOL_NAME.fullmatch(n) or len(n)+len(self._product_slug)+1 > 128
                    or n in self._tools or len(self._tools) >= 200
                    or not isinstance(desc, str) or not desc.strip() or len(desc) > 8000
                    or type(read_only) is not bool or not inspect.iscoroutinefunction(handler)):
                raise ValueError("Invalid, duplicate or non-async tool")
            perms = permission_names(permissions)
            validator = validate_schema(infer_schema(handler) if input_schema is None else input_schema)
            self._tools[n] = Tool(n, desc, read_only, perms, validator, handler)
            return handler
        return decorate

    def register(self, *, name, description, permissions, read_only, input_schema, handler):
        """Register a dynamically constructed handler with explicit schema."""
        return self.tool(name=name, description=description, permissions=permissions,
                         read_only=read_only, input_schema=input_schema)(handler)

    def get(self, name):
        return self._tools.get(name) if isinstance(name, str) else None

    def all(self):
        return tuple(self._tools[k] for k in sorted(self._tools))
