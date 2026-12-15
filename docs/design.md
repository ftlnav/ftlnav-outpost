# Outpost design overview

The Rust service owns a single instance's endpoints, proxy engines, local grants, and client admission. It can start without any Hub and use the same control-plane contract for each relationship.

## Responsibilities

- Own the lifecycle and runtime configuration of the local proxy resources and endpoints.
- Own local credentials and decide which resources each paired Hub may use.
- Keep engine-specific concerns inside Outpost adapters. An Outpost can start independently of Hub and Console.

## Development entry point

The protected local socket is the management entry for CLI and the inline terminal interface. The service owns the SQLite state. It receives the desired state from each Hub over verified HTTPS and enforces the current grant and lease locally. Outpost starts proxy engines with no active authorizations, then applies only eligible persisted credentials. Core health and a client's successful authentication are separate observations.

Use one private directory per instance. A restored database whose watermark is stale starts without trusted access until it synchronizes. Keep the watermark and local revocation journal out of any database rollback. Engine updates stay scoped to the owned process and refuse to leave uncertain authorization state live.

Read the [installation guide](install.md) and the [public federation v1 contract](https://github.com/ftlnav/ftlnav-spec/blob/main/docs/federation-v1.md).

[Public architecture draft](https://github.com/ftlnav/ftlnav-spec/blob/main/docs/architecture.md).
