# FTL Nav Outpost

[简体中文](README.zh-CN.md)

Outpost is a Rust service that manages its proxy endpoints, local Hub grants, and client credentials. It uses Hysteria2 for UDP and Xray VLESS with REALITY for TCP. It starts independently and admits clients only when their authorization applies.

## Quick start

Install the checked Linux x86_64 candidate, then run `ftlnav-outpost init`. Choose Hysteria2 for UDP, VLESS with REALITY for TCP, or both. Each named instance can manage its own verified cores, certificate and user service. Pair with a Hub to grant proxy access.

## Design

- [Product design overview](docs/design.md)
- [Linux x86_64 installation and operations](docs/install.md)
- [Shared federation v1 contract](https://github.com/ftlnav/ftlnav-spec/blob/main/docs/federation-v1.md)

Choose an authorized external REALITY target or a managed loopback Beacon during setup. Preview endpoint changes with `endpoint plan` and inspect both cores with `status --json`. The optional Console reads the local service through a versioned, read-only snapshot.

## License

[Apache-2.0](LICENSE).
