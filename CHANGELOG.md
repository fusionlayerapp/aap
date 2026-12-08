# Changelog

All notable changes to the Agent Action Protocol (AAP) specification, schemas, and validator are documented in this file.

## [0.2.0] - 2026-12-08

### Changed
- Schema `$id` base moved from the hn2 owner to fusionlayerapp. The old identifiers remain valid for the previous version.
- Added `spec/v0.2/AAP.md` and `schema/v0.2/action-descriptor.schema.json` (`$id`: `https://github.com/fusionlayerapp/aap/spec/v0.2/action-descriptor.schema.json`, `aap_version`: `"0.2"`), while preserving `v0.1` spec and schema files unchanged.
- Updated `package.json`, `tools/aap-validate/package.json`, `README.md`, `examples/`, and `aap-validate` defaults to `0.2` / `fusionlayerapp`.

## [0.1.0] - 2026-05-21

### Added
- Initial AAP v0.1 specification (`spec/v0.1/AAP.md`), JSON Schema (`schema/action-descriptor.schema.json`), example descriptors, and `aap-validate` conformance validator.
