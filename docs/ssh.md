# SSH keys and Git signing (0.59.0)

`akdbx serve --ssh-agent` (or `AKDBX_SSH_AGENT=1`) also serves an ssh-agent
endpoint beside the broker socket (a same-user named pipe on Windows; a broker
in its own Windows account gives its desktop user write access to that pipe,
which Windows OpenSSH asks for). It
offers the vault's SSH keys in KeePassXC/KeeAgent format (a
`KeeAgent.settings` attachment and the key attachment; an encrypted key opens
with the entry password) and signs with them; the keys never leave the broker.
It refuses adding, removing and locking keys through the agent, keys with
confirmation, destination or lifetime constraints, keys not set to be added
when the database opens, keys in the recycle bin, and RSA keys under 2048
bits. While the vault is locked it lists no keys.

```sh
akdbx ssh list                                   # public keys, fingerprints, agent: true|false and why
akdbx ssh generate --title "Signing key" --group SSH   # new Ed25519 key; prints only the public key
eval "$(akdbx ssh env)"                          # SSH_AUTH_SOCK for ssh, scp, git over SSH
akdbx ssh git-setup --key SHA256:...             # sign this repository's commits (--global for all)
```

`git-setup` writes a small `git-ssh-sign-ID` wrapper (ssh-keygen with the
broker's agent; one per agent endpoint) and an `allowed_signers` file in the private akdbx folder, and sets
`gpg.format ssh`, `user.signingkey`, `gpg.ssh.program`,
`gpg.ssh.allowedSignersFile` and `commit.gpgsign`. Status advertises
`ssh_key_protocol: 1`, `ssh_agent_protocol: 1`, `ssh_agent` and
`ssh_auth_sock`. See [SSH keys and Git signing](https://github.com/7bgsbm749g-boop/akdbx-rs/blob/main/skills/akdbx/references/ssh.md).
