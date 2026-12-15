# FTL Nav Outpost

[简体中文](README.zh-CN.md)

Outpost is a Rust service that manages its proxy endpoints, local Hub grants, and client credentials. It uses Hysteria2 for UDP and Xray VLESS with REALITY for TCP. It starts independently and admits clients only when their authorization applies.

## Design

- [Product design overview](docs/design.md)
- [Linux x86_64 installation and operations](docs/install.md)
- [Shared federation v1 contract](https://github.com/ftlnav/ftlnav-spec/blob/main/docs/federation-v1.md)

## License

[Apache-2.0](LICENSE).
