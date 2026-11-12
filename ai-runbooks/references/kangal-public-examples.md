# Public examples and test fixtures

Use these checks before publishing examples, fixtures, or generated files.
Follow the existing [documentation guidance](../skills/kangal-document-module/SKILL.md):
use real live-test records, anonymize personal data, and preserve structure and types.

## Keep changes limited

- Keep existing made-up values, timestamps, public constants, and protocol IDs.
  Do not replace a value only because it looks realistic.
- Use `john-mac` for replacement hostnames and `john.doe` for replacement
  usernames. Use example domains, such as `example.org`, for replacement URLs
  and email addresses.
- Remove real credentials, private keys, session cookies, internal service
  details, and private links. Replace personal or environment identifiers when
  evidence shows they belong to a real user or system. If their origin is
  uncertain, record the location for human review without copying the value.

## Keep examples consistent

- Check nested fields, raw output, comments, assertions, and image metadata.
  Decode encoded or compressed data before checking its contents.
- Update linked values together, including paths and raw/normalized forms.
  Recalculate lengths and hashes when bytes change. Preserve parser formats,
  address classifications, and failure cases.
- Label replaced values as anonymized. Label invented records or bytes as
  synthetic; they do not prove that live testing passed. Keep original live-test
  evidence private and do not change module maturity based on example edits.

## Verify the result

- Validate sample formats and run affected tests.
- Check the exact source export and generated documentation, including hidden
  files, copied pages, and search data. Check release binaries and debug metadata
  for local paths; use `-trimpath` for public Go builds.
- Keep sensitive scan results private. A clean credential scan does not prove
  that internal information is absent.
