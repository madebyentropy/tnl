# OpenAPI documentation

The HTTP contracts are also the API reference on tnl.dev. Edit the source
`openapi.yaml`, `paths/`, and `schemas/` files, then regenerate.

- Use block-style YAML mappings and sequences. Reserve `{}` and `[]` for empty
  values so descriptions are not followed by inline-mapping commas.
- Start each API with a short explanation of what it does and who uses it.
- Give every operation a short action summary: “Create a service,” “List teams,”
  or “Renew a relay lease.” Use the description for behavior and requirements.
- Give each operation one declared tag. Use `x-displayName` for readable sidebar
  labels while keeping tag identifiers stable.
- Describe each schema, parameter, header, and property. Shared `$ref` descriptions
  may supply the explanation; add local context when its meaning differs.
- Explain units, defaults, omission, and `null` when they affect the request.
  Put encoding details beside the field, rather than in the API introduction.
- Prefer short sentences and concrete actions. Explain a technical term when it
  first matters. Use paragraphs, lists, and examples for multi-step behavior.
- Keep credential requirements, expiry, retry rules, and update conditions exact.
  Check the handler when existing prose conflicts with the schema.
- Use documentation titles for readable names. Preserve paths, `operationId`,
  schema identifiers, JSON keys, enum values, and validation behavior.
- Examples must satisfy their schemas. Use `examples` on OpenAPI 3.1 schemas and
  `example` on OpenAPI 3.0 schemas.

Run `mise exec -- task openapi:lint` for standards, consistency, example, and
documentation checks. Run `mise exec -- task generate:test` for tooling tests.
