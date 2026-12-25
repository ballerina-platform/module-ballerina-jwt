# Change Log
This file contains all the notable changes done to the Ballerina JWT package through the releases.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- [[#9709] Return a `jwt:Error` instead of panicking when the JWT header or payload has unexpected JSON types](https://github.com/ballerina-platform/ballerina-library/issues/9709)
- [[#9710] Fix the panic when validating a JWT without a signature segment and without a `signatureConfig`](https://github.com/ballerina-platform/ballerina-library/issues/9710)
- [[#9714] Return a `jwt:Error` instead of panicking for a non-array JWKS `keys` member or an invalid JWKS URL](https://github.com/ballerina-platform/ballerina-library/issues/9714)

## [2.15.3] - 2026-12-23

### Added

- [Add a message, a hint and metadata to each static code analysis rule, and name the code of each issue with scan tool 1.0.0 or later](https://github.com/ballerina-platform/module-ballerina-jwt/pull/1524)

## [2.15.2] - 2026-10-08

### Added

- Add six static code analysis rules for `jwt`, covering weak or unsuitable algorithms, validation without a signature configuration, validation without issuer and audience checks, long expiry times, large clock skew allowances, and disabled TLS certificate validation for JWKS endpoints

### Changed

- [[#9132] Updated Keywords and Reformat README for Connector Store Discoverability](https://github.com/ballerina-platform/ballerina-library/issues/9132)
- Narrow the exceptions thrown by the SSL context, key store and trust store handling of the JWKS client to `GeneralSecurityException` and `IOException`
- Upgrade Gradle to 9.5.1 and the Ballerina Gradle plugin to 4.0.0

## [2.15.1] - 2025-10-03

### Added

- [Add support for scan rule to detect 'NONE' algorithm type](https://github.com/ballerina-platform/ballerina-library/issues/7918)
- [Add support to directly provide `crypto:PrivateKey` and `crypto:PublicKey` in JWT signature configurations](https://github.com/ballerina-platform/ballerina-library/issues/6514)

## [2.12.1] - 2024-06-14

## Changed
- [Revert support to directly provide `crypto:PrivateKey` and `crypto:PublicKey` in JWT signature configurations](https://github.com/ballerina-platform/ballerina-library/issues/6628)

## [2.12.0] - 2024-05-31

### Added
- [Add support to directly provide `crypto:PrivateKey` and `crypto:PublicKey` in JWT signature configurations](https://github.com/ballerina-platform/ballerina-library/issues/6514)

## [2.5.0] - 2022-11-29

### Changed
- [API Docs Updated](https://github.com/ballerina-platform/ballerina-standard-library/issues/3463)

## [2.3.0] - 2022-05-30

### Changed
- [Append the scheme of the HTTP client URL (JWKs) based on the client configurations](https://github.com/ballerina-platform/ballerina-standard-library/issues/2816)

## [2.0.0] - 2021-10-10

### Added
- [Add HMAC signature support for JWT](https://github.com/ballerina-platform/ballerina-standard-library/issues/1645)

## [1.1.0-beta2] - 2021-07-06

### Added
- [Improve JWT validation for all the fields of JWT issuer configuration](https://github.com/ballerina-platform/ballerina-standard-library/issues/1240)

## [1.1.0-alpha8] - 2021-04-22

### Changed
- [Improve error messages and log messages](https://github.com/ballerina-platform/ballerina-standard-library/issues/1242)

## [1.1.0-alpha6] - 2021-04-02

### Changed
- Remove usages of `checkpanic` for type narrowing

## [1.1.0-alpha5] - 2021-03-19

### Added
- [Add cert file and mTLS support for JDK11 client](https://github.com/ballerina-platform/ballerina-standard-library/issues/936)
- [Add jti claim as a user input](https://github.com/ballerina-platform/ballerina-standard-library/issues/1210)

### Changed
- [Replace base64 URL encode/decode APIs](https://github.com/ballerina-platform/ballerina-standard-library/issues/1212)
- Update error types and log API
- Update for Time API changes

### Fixed
- Fix nbf/exp claim validation

## [1.1.0-alpha4] - 2021-02-20

### Changed
- [Refactor JWT validating API](https://github.com/ballerina-platform/ballerina-standard-library/issues/1213)
- Refactor JWT issue/validate test cases
- Update for crypto API changes
- [Extend private key/public cert support for JWT signature generation/validation](https://github.com/ballerina-platform/ballerina-standard-library/issues/822)
