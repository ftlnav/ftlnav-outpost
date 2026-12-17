# Install FTL Nav Outpost on Linux

FTL Nav Outpost targets GNU/Linux x86_64. Use an unprivileged service account and a distinct state directory for each instance. Install only the core binaries required by the instance. Keep the operating system's CA certificates and OpenSSL CLI available for TLS verification. The archive contains the Outpost, documentation, its license, and a systemd user service template.

## Verified archive installer

The public download channel is not open. Obtain the exact archive, full SHA-256 and byte count from a trusted handoff. The package contains `install.py`. Python 3, GNU/Linux x86_64 and an unprivileged account are required. The installer verifies the archive structure, digest, size, BUILD-INFO, executable version and license. An existing binary requires `--replace`, which retains the previous executable in `~/.local/bin/.ftlnav-outpost.previous`. It does not initialize an instance or start a service.

```sh
python3 packaging/install.py --version 0.1.0-rc.6 \
  --archive /path/to/ftlnav-outpost-linux-x86_64-COMMIT.tar.gz \
  --sha256 FULL_64_HEX_DIGEST --bytes ARCHIVE_SIZE
```

The local test feed uses `--feed-file /path/to/feed.json` with an absolute `archive_path` and exact product, version, target, digest and size. An HTTPS feed is usable only after a reviewed feed is actually published. The public site currently serves no feed or archive. SHA-256 and a same-host feed alone do not establish publisher identity.

To build from a clean source commit, install Rust 1.100.1 for x86_64 GNU/Linux, a C compiler, GNU linker, GNU tar, gzip and Python 3.11 or newer. Run `bash packaging/package.sh OUTPUT_DIRECTORY`. BUILD-INFO records the exact source, lockfile digest, pinned Git dependencies, toolchain and CI run/attempt. The package contains third-party license texts and inventory.

## Backup and rollback boundaries

`update --rollback` restores the previous executable while preserving current instance state and recent authorization revocations. Check the version, identity, certificate and Grant state. Verify valid and revoked credentials with new connections. A protected configuration backup and `backup restore` create a new instance identity and require fresh pairing. An old database snapshot may restore revoked access and must not overwrite current authorization state. Full disaster recovery requires separate qualification.

## Local Admin v1

The optional Console reads this Outpost through its local `admin.sock` as the same operating-system user. The versioned request uses `operation: local_snapshot`, `version: 1`, `product: outpost`, the instance ID read from `status --json`, and bounded `offset` and `limit` fields. It reports local endpoints, core and Beacon state, certificates, pair and Grant summaries, and observations. The socket is local and has no public proxy management route. The Console receives no proxy credentials, subscription URL, token, private key or general admin command channel. Existing CLI and machine JSON responses retain their fields and types. A failed or unavailable observation is reported as such and does not prove the endpoint can serve authenticated traffic.

## Guided setup

Secret inputs display a star for each entered character. The configuration review reports a fixed mask. If you cancel during DNS-01, the wizard waits for the backend to finish challenge cleanup within its configured deadline before closing. A cancelled operation does not activate the certificate.

On the first interactive run, choose English or Simplified Chinese. Both products share the language preference in `$XDG_CONFIG_HOME/ftlnav/preferences.toml` (normally `~/.config/ftlnav/preferences.toml`). Run `ftlnav-outpost language zh-CN` to change it, or use `--lang en-US` for one invocation. `FTLNAV_LANG` also overrides the saved preference. For a slow SSH connection, add `--no-animation`; when output is redirected or `--json` is used, the CLI uses static output.

To review configuration without provisioning, run `ftlnav-outpost --instance NAME config inspect` or add `--json` for machine-readable sources. Shared defaults are loaded first. When supplied, `--profile FILE` replaces the automatically selected instance profile. CLI values take precedence, and the interactive wizard allows edits before applying. A chezmoi-managed profile uses the same optional files and requires the same authorization prompts.

From an interactive terminal, run ftlnav-outpost init after installing the verified archive. Choose a named instance, enter its local listener and public address, and review the plan before provisioning. Run init again with the same name for service and certificate operations.

For Cloudflare DNS-01, enter a token with Zone Read and DNS Edit scoped to the corresponding zone. The wizard hides the input, verifies read access, and stores the token with private permissions. DNS Edit is exercised during the authorized challenge. Native cert rotate-credential updates a saved token. Revoke the previous token after its other consumers have moved.

For RFC2136 use the DNSUPDATE_NAMESERVER, DNSUPDATE_TSIG_KEY and DNSUPDATE_TSIG_SECRET private file bindings. DNSUPDATE_TSIG_ALGORITHM defaults to hmac-sha256. DNSUPDATE_ZONES can name the authorized zones. The adapter inserts and removes only the challenge TXT value. Use a direct update name without a CNAME. HTTP-01 needs a domain pointed at this server and authorized public inbound TCP port 80. DNS-01 works when port 80 is unavailable. Import external PEM when another system manages certificates or when using a manual DNS challenge. Re-import after external renewal.

Read the displayed CA subscriber agreement before confirming ACME. Staging certificates are stored separately from active certificates. Approving a named systemd user service also schedules managed renewal checks when the service starts. Unattended boot depends on the host's user manager and linger settings.

### Resolve the instance before upgrading

Run `ftlnav-outpost instances --json` first. An unnamed instance uses `default`. The legacy default may have its identity directly under `$XDG_STATE_HOME/ftlnav-outpost/`. Older named instances may use `~/.local/share/ftlnav-outpost/<instance>`. If multiple locations contain the same instance, automatic selection fails. Check the identity and specify `--instance NAME --data-dir /absolute/path`. No state moves or merges automatically. Never initialize over an old identity.

Use absolute `XDG_STATE_HOME`, `XDG_CONFIG_HOME` and `XDG_CACHE_HOME` or leave them unset. Relative values fall back to `~/.local/state`, `~/.config` and `~/.cache` respectively. The shared cache is under `ftlnav/` in the cache root. Keep the user manager and shell environments consistent. Shell examples assume unset or absolute XDG values. After interrupted RFC2136 cleanup keep the pending record and retry with the original server and challenge name.

## Configure a named instance

Use `ftlnav-outpost --instance edge init` for guided setup. The default state directory is `~/.local/state/ftlnav-outpost/edge`. `--data-dir` selects an existing directory explicitly. `instances --json` lists configured and legacy instances. Installation and management assume the same unprivileged Linux account.

Optional defaults in `~/.config/ftlnav/setup.toml` and `~/.config/ftlnav/profiles/edge.toml` use this layout. CLI flags override both. Configuration can be relocated with XDG variables or `--profile`.

```toml
[outpost.init]
name = "Edge"
advertise_host = "edge.example.test"
protocols = ["hysteria2", "reality"]
hysteria_bind = "127.0.0.1:28443"
xray_bind = "127.0.0.1:28443"
reality_target = "edge-tls.example.test:443"
reality_server_name = "edge-tls.example.test"
```

When executable paths are omitted with `--protocols`, Outpost downloads the selected Linux release, verifies its fixed checksum and caches the executable. `core list` checks the cache, `core install reality --archive FILE` imports the original verified upstream archive, `core use reality` switches the selected instance to the managed version, and `core rollback reality` restores its previous executable. The Hysteria2 selector is `hysteria2`.

To use existing TLS material, supply `--tls-cert` and `--tls-key`, or import it into the instance first. Importing assigns renewal to the external issuer. After the issuer renews the certificate, run `cert import` again to activate the new pair. An existing FTL Nav renewal timer skips the imported pair until you run `cert issue`.

```sh
ftlnav-outpost --instance edge cert import --host edge.example.test \
  --certificate /path/to/fullchain.pem --key /path/to/privkey.pem
ftlnav-outpost --instance edge init --yes --install-service
```

For managed DNS-01, configure the following settings in the instance profile. Use the CA staging environment with its trust bundle for a rehearsal. Staging material stays separate from the active service. Each referenced credential file must grant owner-only access. Change the example paths and domain for the instance.

```toml
[outpost.cert]
method = "dns"
provider = "cloudflare"
domain = "edge.example.test"
email = "operator@example.test"
accept_terms = true

[outpost.cert.secret_files]
CLOUDFLARE_DNS_API_TOKEN = "/home/operator/.config/ftlnav/secrets/edge-dns"
```

Use `cert issue --staging --trust-ca /path/to/staging-ca.pem` on a staging instance first and `cert schedule` after installing the managed user service for a production certificate. HTTP-01 accepts `--http-address` when the public challenge can already reach the chosen listener. Other supported Lego DNS providers accept their documented credential file bindings.

## Prepare endpoint credentials

- Use `hysteria-linux-amd64` from [Hysteria 2 v2.14.0](https://github.com/HyNetworks/hysteria/releases/tag/app/v2.14.0). Its SHA-256 is `fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2`. Hysteria requires a TLS certificate valid for the DNS name clients use, its complete chain, and a matching private key. The Outpost service account must be able to read both. For a privately trusted CA, give Outpost `--tls-ca` during validation and configure the client to trust the same CA.
- Install Xray from its [upstream releases](https://github.com/XTLS/Xray-core/releases). Check the candidate's version notes for the Xray/Mihomo compatibility pair. REALITY uses its own locally generated keys plus a TLS 1.3 target you operate or are authorized to use. Set the target and server name to values that match its real certificate. An operator-supplied CA is explicit via `--reality-ca` when the target uses a private trust chain.
- Keep the certificate files, engine executables, and state accessible to the account that runs `serve`. Restrict private keys and the Outpost instance directory to that account. Leave certificate renewal to the system that originally issued and manages the certificate.

No bind or advertise configuration changes firewall rules or opens a port on external gateways. The bind address is local. The advertised host and port must be reachable as seen by the intended clients. TCP and UDP may share a port.

## Initialize and run a single instance

Launch `ftlnav-outpost --instance home --data-dir "$state"` in a terminal for the guided menu, or supply options explicitly. The following example uses an independently authorized external REALITY TLS target and deliberately uses loopback binds. Use address and certificate material appropriate to the intended deployment. Only the protocol-specific option group for an enabled protocol is required.

```sh
state="${XDG_STATE_HOME:-$HOME/.local/state}/ftlnav-outpost/home"
ftlnav-outpost --instance home --data-dir "$state" init \
  --name Home --advertise-host outpost.example.test \
  --hysteria /opt/hysteria/bin/hysteria \
  --tls-cert "$HOME/pki/outpost-fullchain.pem" \
  --tls-key "$HOME/pki/outpost-key.pem" \
  --tls-server-name outpost.example.test \
  --hysteria-bind 127.0.0.1:18443 --hysteria-port 18443 \
  --xray /opt/xray/bin/xray \
  --reality-mode external \
  --reality-target edge.example.test:443 --reality-server-name edge.example.test \
  --xray-bind 127.0.0.1:18443 --xray-port 18443 \
  --yes
ftlnav-outpost --instance home --data-dir "$state" serve
```

For a managed local target, choose `--reality-mode managed`, supply a DNS hostname with `--beacon-host`, and optionally choose a loopback port with `--beacon-port`. Provide an independent certificate and key with `--beacon-cert` and `--beacon-key`, plus `--beacon-ca` if the issuer needs an explicit trust anchor. The hostname and REALITY SNI must agree. The managed mode rejects `--reality-target` and binds its TLS target only to loopback. Hysteria2 continues to use its own certificate and key. A certificate profile under `[outpost.beacon]` can drive a separately authorized ACME order when explicit Beacon PEM files are omitted. Review the profile source and CA terms before confirming. Existing external instances keep their original target until an explicit migration is applied. Verify TLS 1.3 and ALPN h2, then test authenticated REALITY forwarding with a compatible client; a successful ordinary TLS handshake alone is insufficient.

Run status and local administration in a second terminal as the same operating-system user.

```sh
state="${XDG_STATE_HOME:-$HOME/.local/state}/ftlnav-outpost/home"
ftlnav-outpost --instance home --data-dir "$state" status --json
ftlnav-outpost --instance home --data-dir "$state" doctor
ftlnav-outpost --instance home --data-dir "$state" endpoint list
```

A listening core or a healthy local invocation confirms local operation. Test external reachability and successful authentication and forwarding from an authorized client separately. A provisioned Outpost requires an effective grant before a Hub can use it to serve users.

## Pair with Hub and approve a grant

Keep the invitation in a file readable only by the operator. Obtain its value and the Hub instance ID through a trusted channel. The example names the source file but does not place the secret in command arguments, shell history, or logs.

```sh
state="${XDG_STATE_HOME:-$HOME/.local/state}/ftlnav-outpost/home"
ftlnav-outpost --instance home --data-dir "$state" hub join \
  --origin https://hub.example.test \
  --hub-id "$hub_id" --invite-file "$invite_file"
ftlnav-outpost --instance home --data-dir "$state" hub list
ftlnav-outpost --instance home --data-dir "$state" endpoint list
ftlnav-outpost --instance home --data-dir "$state" hub grant "$local_key" \
  --endpoints "$endpoint_ids" --quota 32
```

Use the local pairing key returned by Outpost and the comma-separated endpoint IDs obtained from `endpoint list`. For a Hub on a private CA, add `--ca-file "$hub_ca_file"` to `hub join`. Verify the pairing code through the trusted channel and approve the pending Outpost at Hub. Check the resulting pair status and remove the invitation file according to its owner-approved handling procedure.

Revoke a single relationship with `ftlnav-outpost --instance home --data-dir "$state" hub revoke "$local_key"`. Check the local grant state and the Hub's acknowledgement before assuming that revocation has reached both sides. Test new authentication separately from any connections already in progress.

## Optional systemd user service

Stop the foreground process before starting the same instance under systemd. Run this example from the public Outpost source checkout, which contains the unit template under `packaging/`. The packaged service runs without root and uses the data directory `~/.local/state/ftlnav-outpost/<instance>`. Use a distinct instance name and its own ports for each required instance.

```sh
install -D -m 0644 "packaging/ftlnav-outpost@.service" \
  "$HOME/.config/systemd/user/ftlnav-outpost@.service"
systemctl --user daemon-reload
systemctl --user enable --now ftlnav-outpost@home.service
systemctl --user status ftlnav-outpost@home.service
```

## Manage or recover a named instance

```sh
ftlnav-outpost --instance edge service install --enable --start
ftlnav-outpost --instance edge service status --json
ftlnav-outpost --instance edge service restart
ftlnav-outpost --instance edge backup create --output "$HOME/edge-settings.json"
ftlnav-outpost --instance rebuilt backup restore --input "$HOME/edge-settings.json"
ftlnav-outpost --instance edge update --archive "$candidate_archive" --sha256 "$trusted_sha"
ftlnav-outpost --instance edge update --rollback
ftlnav-outpost --instance edge uninstall --yes
```

The backup contains private configuration and must be protected. Restore uses a fresh directory, creates new instance and endpoint identities, and requires new federation grants. Keep external certificate files and required cores accessible. Use distinct listeners when restoring alongside a running instance. The managed unit uses the resolved state path. System-wide user-manager linger is controlled by the host administrator.

`endpoint edit ENDPOINT_ID --bind ADDR --advertise-host NAME --advertise-port PORT` validates an updated listener and keeps its endpoint identity. Use `status --json` for per-core health, PID and resource readings.

## Manual rollback or uninstall

Stop the selected service or exit its foreground process before replacing the binary. Verify the previous archive and its checksum, then install its executable and service template using the steps above. Preserve the live state directory and check compatibility with the previous binary before starting it. If compatibility or authorization freshness is uncertain, bring up a fresh isolated instance, establish a new pair, and verify its grants. Restoring older authorization storage can reintroduce previously revoked credentials.

Disable and stop only the selected service when decommissioning an instance.

```sh
systemctl --user disable --now ftlnav-outpost@home.service
```

If no other Outpost instance uses the shared service template or executable, remove those two installed files and run `systemctl --user daemon-reload`. Keep state and certificates until their retention or removal is separately decided. Removing the Outpost binary does not remove shared upstream cores or other instances' state.

## Change a single endpoint

Use the endpoint ID from `endpoint list`. For example, review a TCP listener change, then pass the returned `plan.config_digest` as `$digest`. A changed configuration invalidates that digest. A plan checks local conflicts without reserving the port. The running service checks again before stopping the target.

```sh
ftlnav-outpost --instance edge --json endpoint plan "$id" --bind 127.0.0.1:28446
ftlnav-outpost --instance edge endpoint edit "$id" --bind 127.0.0.1:28446 --if-digest "$digest"
ftlnav-outpost --instance edge core use reality --archive "$archive" --plan
ftlnav-outpost --instance edge core use reality --archive "$archive"
ftlnav-outpost --instance edge core rollback reality --plan
ftlnav-outpost --instance edge core rollback reality
```

Use a listener reachable by the intended clients. This loopback example is for local testing. Set `--advertise-host` and `--advertise-port` separately when the published address changes. An edit to the label or published address alone preserves both processes. Wait for Hub catalog synchronization and refresh the client subscription. Check an authenticated request with a fresh connection. Core plans can populate the verified cache. Core use and rollback also accept `--if-digest`. Running an explicit edit or switch without an interactive terminal applies it directly unless a preview was requested.

A bind or executable change can interrupt the target's connections. On failure, Outpost attempts to restore that endpoint using the current authorizations. If recovery remains pending, inspect `status --json` and the service log, repair the target's files or listener conflict, and restart the affected instance to recover the recorded configuration. Keep the private transaction records and current authorization database together. Never substitute an older database. Recheck the target, its neighbor, the Hub catalog and a real client request. A local process check cannot establish public reachability.

## Maintain independent TLS material

The managed Beacon runs inside Outpost on 127.0.0.1, port 28445 by default. It shares the service's process lifetime. Keep different private keys for Hysteria2 and Beacon. When initializing with local Beacon files, Outpost imports a private copy. After the external issuer replaces the files, import the new pair for the same hostname. Add `--trust-ca` only for an explicitly trusted private CA. For a managed ACME order, use the dedicated renewal command and schedule after installing the user service.

```sh
ftlnav-outpost --instance edge beacon status
ftlnav-outpost --instance edge beacon import --certificate "$chain" --key "$key"
# For an ACME-managed Beacon only
ftlnav-outpost --instance edge beacon renew
ftlnav-outpost --instance edge beacon schedule
```

Use `cert` for the main managed Hysteria2 certificate. An activated replacement can restart Hysteria2 alone. Direct file paths given with `--tls-cert` and `--tls-key` remain under external management. Beacon reloads a verified TLS generation in memory. If its listener cannot start, REALITY stays unavailable. Check the hostname, chain, file permissions and loopback port. Repair the fault and retry the certificate operation or start the service again. Verify both TLS and authenticated forwarding. No additional public TLS listener or system trust change is required.
