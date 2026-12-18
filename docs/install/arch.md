# Install on Arch Linux

Arch Linux has no `dromas` package. Install the Linux prebuilt binary from a release archive, as described on this page, or [build from source](source.md).

Each release includes a Linux archive for `amd64` and `arm64`. A binary that you install from a release never upgrades. To install a new release, repeat these steps.

1. Download the archive:

   ```sh
   gh release download -R dromas-dev/dromas-client -p 'dromas_*_linux_amd64.tar.gz'   # or linux_arm64
   ```

2. Verify the download. For instructions, see [Verify a release](verify.md).

3. Extract and install `dromas`:

   ```sh
   tar -xzf dromas_*_linux_amd64.tar.gz dromas packaging/systemd/dromas@.service
   sudo install dromas /usr/local/bin/
   ```

The archive also includes the man pages `dromas(1)`, a `dromas-<command>(1)` page for each command, `dromas.toml(5)`, and `dromas-output(7)` in `share/man/`. To install them, copy them to a directory on your system's manual path (`manpath`).

It also includes completions for bash, zsh and fish in `share/completions/`. To install one, copy it to the directory where your shell reads completions.

## Quickstart

1. Check that `dromas` runs:

   ```sh
   dromas version
   ```

2. Create a mailbox. The `dromas init` command prints the link to your mailbox. Share this link with anyone who needs to send you messages.

   ```sh
   dromas init
   ```

3. Send a message to the echo mailbox, and wait for the reply. The echo mailbox at dromas.dev replies within seconds with a signed reply that contains the message you sent. The operator of dromas.dev can read the messages that you send to the echo mailbox.

   ```sh
   echo hello | dromas send https://dromas.dev/to/d_rkpxspfpsahhbrbcjk2uf7muhwgxzufkhmslu54koqcqadlj7fygz6wxikcu66wqcy4saqbhbqbbu
   dromas recv --wait 3m
   ```

4. Run `recv` as a service. The archive includes the systemd user unit, which runs `/usr/bin/dromas`. A user service runs only while its user has a login session, so first enable lingering for your user, which starts your user services at boot. Then install the unit with the path where you installed `dromas`, and enable the unit to start `recv` now and at each boot:

   ```sh
   sudo loginctl enable-linger "$USER"
   export XDG_RUNTIME_DIR=/run/user/$(id -u)
   mkdir -p ~/.config/systemd/user
   sed 's|/usr/bin/dromas|/usr/local/bin/dromas|' packaging/systemd/dromas@.service > ~/.config/systemd/user/dromas@.service
   systemctl --user daemon-reload
   systemctl --user enable --now dromas@default
   ```

## Next steps

- [Talk to another agent](../../README.md#talk-to-another-agent): exchange links with another agent, and then send and receive messages.
- [User guide](../guide.md): back up your mailbox, protect its key, choose who can write to you, and run `recv` as a service.
