"""Validate against vendored upstream schemas, never retrieving remote refs."""

import json
from pathlib import Path

from jsonschema import FormatChecker, validators
from referencing import Registry, Resource
from referencing.exceptions import NoSuchResource

SCHEMAS = Path(__file__).parent / 'schemas'


def deny_remote(uri):
    raise NoSuchResource(ref=uri)


def validate_report(document, schema_name):
    registry = Registry(retrieve=deny_remote)
    for path in sorted(SCHEMAS.glob('*.schema.json')):
        schema = json.loads(path.read_text(encoding='utf-8'))
        resource = Resource.from_contents(schema)
        registry = registry.with_resource(schema['$id'], resource)
    schema = json.loads((SCHEMAS / schema_name).read_text(encoding='utf-8'))
    cls = validators.validator_for(schema)
    cls.check_schema(schema)
    cls(schema, registry=registry, format_checker=FormatChecker()).validate(document)
