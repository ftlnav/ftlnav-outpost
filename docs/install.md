# Install FTL Nav Outpost on Linux

FTL Nav Outpost targets GNU/Linux x86_64. Use an unprivileged service account and a distinct state directory for each instance. Install only the core binaries required by the instance. Keep the operating system's CA certificates and OpenSSL CLI available for TLS verification. The archive contains the Outpost, documentation, its license, and a systemd user service template.

## Verify and install the candidate

Download the archive and its matching `.sha256` file from the same candidate release or trusted build artifacts. Run the following in the download directory, using the actual archive filename.

```sh
archive='ftlnav-outpost-linux-x86_64-REPLACE_WITH_COMMIT.tar.gz'
sha256sum --check --strict "$archive.sha256"
mkdir -m 0700 outpost-extract
tar -xzf "$archive" -C outpost-extract
candidate="outpost-extract/${archive%.tar.gz}"
cat "$candidate/BUILD-INFO.txt"
"$candidate/ftlnav-outpost" --version
install -D -m 0755 "$candidate/ftlnav-outpost" "$HOME/.local/bin/ftlnav-outpost"
```

Keep the previous archive and checksum if replacing a deployed candidate. Use `"$HOME/.local/bin/ftlnav-outpost"` where the examples say `ftlnav-outpost` if that directory is outside your `PATH`.

A source build requires Git, GNU tar, gzip, the GNU linker and C compiler, and Rust 1.100.1 with its GNU/Linux x86_64 host toolchain. Start from the exact clean Git commit you intend to package.

```sh
bash packaging/package.sh ../outpost-artifacts
```

The archive name and BUILD-INFO record the checked-out source commit. Use the accompanying SHA-256 to verify the artifact's bytes. The archive normalizes file timestamps and ownership. Byte-for-byte rebuilds also depend on the host linker and native build inputs.

## Guided setup

Secret inputs display a star for each entered character. The configuration review reports a fixed mask. If you cancel during DNS-01, the wizard waits for the backend to finish challenge cleanup within its configured deadline before closing. A cancelled operation does not activate the certificate.

On the first interactive run, choose English or Simplified Chinese. Both products share the language preference in `$XDG_CONFIG_HOME/ftlnav/preferences.toml` (normally `~/.config/ftlnav/preferences.toml`). Run `ftlnav-outpost language zh-CN` to change it, or use `--lang en-US` for one invocation. `FTLNAV_LANG` also overrides the saved preference. For a slow SSH connection, add `--no-animation`; when output is redirected or `--json` is used, the CLI uses static output.

To review configuration without provisioning, run `ftlnav-outpost --instance NAME config inspect` or add `--json` for machine-readable sources. Shared defaults are loaded first. When supplied, `--profile FILE` replaces the automatically selected instance profile. CLI values take precedence, and the interactive wizard allows edits before applying. A chezmoi-managed profile uses the same optional files and requires the same authorization prompts.

From an interactive terminal, run ftlnav-outpost init after installing the verified archive. Choose a named instance, enter its local listener and public address, and review the plan before provisioning. Run init again with the same name for service and certificate operations.

For Cloudflare DNS-01, enter a token with Zone Read and DNS Edit scoped to the corresponding zone. The wizard hides the input, verifies read access, and stores the token with private permissions. DNS Edit is exercised during the authorized challenge. Native cert rotate-credential updates a saved token. Revoke the previous token after its other consumers have moved.

For RFC2136 use the DNSUPDATE_NAMESERVER, DNSUPDATE_TSIG_KEY and DNSUPDATE_TSIG_SECRET private file bindings. DNSUPDATE_TSIG_ALGORITHM defaults to hmac-sha256. DNSUPDATE_ZONES can name the authorized zones. The adapter inserts and removes only the challenge TXT value. Use a direct update name without a CNAME. HTTP-01 needs a domain pointed at this server and authorized public inbound TCP port 80. DNS-01 works when port 80 is unavailable. Import external PEM when another system manages certificates or when using a manual DNS challenge. Re-import after external renewal.

Read the displayed CA subscriber agreement before confirming ACME. Staging certificates are stored separately from active certificates. Approving a named systemd user service also schedules managed renewal checks when the service starts. Unattended boot depends on the host's user manager and linger settings.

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

Launch `ftlnav-outpost --data-dir "$state"` in a terminal for the guided menu, or supply options explicitly. The following example deliberately uses loopback binds. Use address and certificate material appropriate to the intended deployment. Only the protocol-specific option group for an enabled protocol is required.

```sh
state="$HOME/.local/share/ftlnav-outpost/home"
ftlnav-outpost --data-dir "$state" init \
  --name Home --advertise-host outpost.example.test \
  --hysteria /opt/hysteria/bin/hysteria \
  --tls-cert "$HOME/pki/outpost-fullchain.pem" \
  --tls-key "$HOME/pki/outpost-key.pem" \
  --tls-server-name outpost.example.test \
  --hysteria-bind 127.0.0.1:18443 --hysteria-port 18443 \
  --xray /opt/xray/bin/xray \
  --reality-target edge.example.test:443 --reality-server-name edge.example.test \
  --xray-bind 127.0.0.1:18443 --xray-port 18443 \
  --yes
ftlnav-outpost --data-dir "$state" serve
```

Run status and local administration in a second terminal as the same operating-system user.

```sh
state="$HOME/.local/share/ftlnav-outpost/home"
ftlnav-outpost --data-dir "$state" status --json
ftlnav-outpost --data-dir "$state" doctor
ftlnav-outpost --data-dir "$state" endpoint list
```

A listening core or a healthy local invocation confirms local operation. Test external reachability and successful authentication and forwarding from an authorized client separately. A provisioned Outpost requires an effective grant before a Hub can use it to serve users.

## Pair with Hub and approve a grant

Keep the invitation in a file readable only by the operator. Obtain its value and the Hub instance ID through a trusted channel. The example names the source file but does not place the secret in command arguments, shell history, or logs.

```sh
state="$HOME/.local/share/ftlnav-outpost/home"
ftlnav-outpost --data-dir "$state" hub join \
  --origin https://hub.example.test \
  --hub-id "$hub_id" --invite-file "$invite_file"
ftlnav-outpost --data-dir "$state" hub list
ftlnav-outpost --data-dir "$state" endpoint list
ftlnav-outpost --data-dir "$state" hub grant "$local_key" \
  --endpoints "$endpoint_ids" --quota 32
```

Use the local pairing key returned by Outpost and the comma-separated endpoint IDs obtained from `endpoint list`. For a Hub on a private CA, add `--ca-file "$hub_ca_file"` to `hub join`. Verify the pairing code through the trusted channel and approve the pending Outpost at Hub. Check the resulting pair status and remove the invitation file according to its owner-approved handling procedure.

Revoke a single relationship with `ftlnav-outpost --data-dir "$state" hub revoke "$local_key"`. Check the local grant state and the Hub's acknowledgement before assuming that revocation has reached both sides. Test new authentication separately from any connections already in progress.

## Optional systemd user service

Stop the foreground process before starting the same instance under systemd. The packaged service runs without root and uses the data directory `~/.local/share/ftlnav-outpost/<instance>`. Use a distinct instance name and its own ports for each required instance.

```sh
install -D -m 0644 "$candidate/ftlnav-outpost@.service" \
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
