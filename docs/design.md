# Outpost design overview

Go with mature proxy engines. Xray and Hysteria2 are the initial adapter candidates. An Outpost starts independently and can pair with one or more Hubs. It owns its proxy endpoints, configuration, credentials, and resources.

## Responsibilities

- Own the lifecycle and runtime configuration of the local proxy resources and endpoints.
- Own local credentials and decide which resources each paired Hub may use.
- Keep engine-specific concerns inside Outpost adapters. An Outpost can start independently of Hub and Console.

## Development entry point

Start with the local runtime and adapter boundaries in this repository. Discuss cross-product grants and pairing semantics in the public Spec repository.

[Public architecture draft](https://github.com/ftlnav/ftlnav-spec/blob/main/docs/architecture.md).
