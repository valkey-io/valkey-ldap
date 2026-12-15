# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- New config variable `exclude_users` holding a comma separated list of user
  name patterns (`*` and `?` supported) that are never authenticated against
  LDAP. Accounts that only exist in the Valkey ACL, like health checks or
  metrics exporters, no longer cause an LDAP search and an authentication
  failure log entry on every `AUTH`. (Issue #67)

### Changed

- Upgrade `valkey-module` crate to 0.1.15 and use its `HANDLE_ATOMIC_SLOT_MIGRATION`
  module option (set only when running on Valkey 9 or later)

### Fixed

- Module memory allocations with an alignment above 8 bytes are now always
  aligned as requested. The previous allocator relied on Valkey being built
  with jemalloc; with other allocators (for example ASAN or `MALLOC=libc`
  builds) tokio could receive a misaligned block, which made debug builds of
  the module abort Valkey and is undefined behaviour in release builds.

## [1.1.1] - 2026-06-29

### Changed

- Fixed CHANGELOG entry for 1.1.0 release

- Add module flag for atomic slot migration

## [1.1.0] - 2026-05-21

### Added

- We can now return the actual authentication error as the response of
  AUTH command, when the new config variable `return_auth_errors` is
  enabled.
  When `return_auth_errors` is disabled, the default behavior of 
  returning `WRONGPASS` error is kept. (PR #65)

### Changed

- Fixed bug in CONFIG REWRITE that would always re-write the `ldap.search_bind_passwd`
  config with an obfuscated value (PR #54)

- Fixed connection pool reconstruction to continue after a failed connection in pool (PR #60)

- Fixed NULL bytes in logging messages that may cause the module to crash (PR #63)

- Improve failure reason logging on LDAP connection failures (PR #60)

## [1.0.0] - 2025-06-13

### Changed

- Fixed module unload that was causing spurious illegal memory accesses

## [1.0.0-rc1] - 2025-06-12

### Added

- Initial version of an LDAP authentication module for Valkey 7.2.X or above


[unreleased]: https://github.com/valkey-io/valkey-ldap/compare/1.1.1...HEAD
[1.1.1]: https://github.com/valkey-io/valkey-ldap/releases/tag/1.1.1
[1.1.0]: https://github.com/valkey-io/valkey-ldap/releases/tag/1.1.0
[1.0.0]: https://github.com/valkey-io/valkey-ldap/releases/tag/1.0.0
[1.0.0_rc1]: https://github.com/valkey-io/valkey-ldap/releases/tag/v1.0.0-rc1
