# Install FTL Nav Outpost on Linux

The first-flight candidate targets GNU/Linux x86_64. Use an unprivileged service account and a distinct state directory for each instance. Install only the core binaries required by the instance. The Outpost archive contains the Outpost, documentation, its license, and an optional systemd user service template.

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

## Roll back or uninstall

Stop the selected service or exit its foreground process before replacing the binary. Verify the previous archive and its checksum, then install its executable and service template using the steps above. Preserve the live state directory and check compatibility with the previous binary before starting it. If compatibility or authorization freshness is uncertain, bring up a fresh isolated instance, establish a new pair, and verify its grants. Restoring older authorization storage can reintroduce previously revoked credentials.

Disable and stop only the selected service when decommissioning an instance.

```sh
systemctl --user disable --now ftlnav-outpost@home.service
```

If no other Outpost instance uses the shared service template or executable, remove those two installed files and run `systemctl --user daemon-reload`. Keep state and certificates until their retention or removal is separately decided. Removing the Outpost binary does not remove shared upstream cores or other instances' state.
