# SSH keys and Git commit signing (0.59.0)

The broker can serve the vault's SSH keys through a standard ssh-agent
endpoint. `ssh`, `git`, `ssh-keygen -Y sign` and every other OpenSSH client
use it through `SSH_AUTH_SOCK`. The private key stays in the broker: clients
get the public key and signatures, never the key or its passphrase.

Require from `akdbx status`: `ssh_key_protocol: 1`, `ssh_agent_protocol: 1`,
and `ssh_agent: true` with `ssh_auth_sock` (the endpoint). `ssh_agent: false`
means the broker runs without the endpoint: it starts only with
`akdbx serve --ssh-agent` (or `AKDBX_SSH_AGENT=1`). Ask the user before you
change a broker service; the endpoint signs for every process of this OS user.

## Which keys the agent offers

A key is an entry in the format that KeePassXC and KeeAgent use: a
`KeeAgent.settings` attachment and the private key as a second attachment
(OpenSSH or PEM). An encrypted key opens with the entry's password, as in
KeePassXC. The agent offers a key only when:

- "Allow use of the SSH key" (`AllowUseOfSshKey`) is on, and so is "Add key
  to agent when database is opened" (`AddAtDatabaseOpen`): akdbx has no
  manual "add to agent" step;
- the entry is not in the recycle bin;
- the key is an attachment, not an external file;
- it has no confirmation, destination or lifetime constraint (the broker cannot
  show a confirmation or enforce destinations or lifetimes, so it does not
  offer such keys);
- it is Ed25519, ECDSA (P-256, P-384, P-521) or RSA of 2048 bits or more.

`akdbx ssh list` shows every key entry with `agent: true|false`, the public key,
the fingerprint and, for a key that is not offered, the `reason`. It prints no
private data.

While the vault is locked the agent lists no keys and refuses every signature.
A signature counts as vault activity (it extends the lock timeout); listing
keys does not. The agent refuses `ssh-add`, `ssh-add -d/-D` and agent locking:
the vault decides which keys exist.

## Create a key

```bash
akdbx ssh generate --title "GitHub signing key" --group "SSH" [--username git] [--type ed25519|ecdsa-p256|rsa-4096]
```

The broker generates the key, saves it in a new entry as KeeAgent attachments
(through the verified encrypted save; private writes must be available) and
prints only the public key and fingerprint. Add the public key to the service
yourself (for example GitHub's SSH or signing keys page), or give it to the
user.

## Use it with ssh

```bash
eval "$(akdbx ssh env)"                    # POSIX shell; --shell fish or powershell
ssh -T git@github.com
```

Many keys in one agent can exceed a server's authentication attempts. For one
host, write the public key to a file and use
`IdentityAgent <ssh_auth_sock>`, `IdentityFile ~/.ssh/KEY.pub` and
`IdentitiesOnly yes` in `~/.ssh/config`.

## Sign Git commits

```bash
akdbx ssh git-setup --key SHA256:FINGERPRINT [--repo PATH | --global] [--no-sign-commits] [--sign-tags] [--email EMAIL]
```

`--key` takes the fingerprint or the exact title from `ssh list`; the agent
must offer that key. The command:

- writes `git-ssh-sign-ID` in the private akdbx folder (`~/.config/akdbx`, or
  `%LOCALAPPDATA%\akdbx` on Windows): a small script that runs `ssh-keygen`
  with `SSH_AUTH_SOCK` set to the broker's agent. `ID` comes from the agent
  endpoint, so repositories set up for different brokers keep their own
  script. It refuses to replace a file of that name that akdbx did not write;
- appends `EMAIL namespaces="git" PUBLIC_KEY` to `allowed_signers` in the same
  folder, so `git log --show-signature` and `git verify-commit` work. If Git
  already names another allowed-signers file (in this repository, or globally
  for `--global`), akdbx leaves that file and setting as they are and prints
  the line to add (`note`). `--global` also sets none when the global or
  system config has a conditional include (`includeIf`), because such a file
  can apply in some folders only;
- sets `gpg.format ssh`, `user.signingkey key::PUBLIC_KEY`, `gpg.ssh.program`,
  `gpg.ssh.allowedSignersFile` (only for its own file) and `commit.gpgsign true`
  (`false` with `--no-sign-commits`; and `tag.gpgsign` with `--sign-tags`) in
  the repository (default: the current one) or globally.

It changes only those Git settings and files. Your own `SSH_AUTH_SOCK` stays as
it is. When the vault is locked, a commit fails with a hint to run
`akdbx status`; follow [When the vault is locked](../SKILL.md#when-the-vault-is-locked)
and commit again after the unlock.

Windows: the agent is a named pipe beside the broker pipe; `git-setup` uses the
Windows OpenSSH client's `ssh-keygen.exe` (install the "OpenSSH Client" optional
feature if it is missing), because Git for Windows' own `ssh-keygen` cannot
reach a named pipe. For `ssh` itself, use the Windows OpenSSH `ssh.exe` with
`akdbx ssh env --shell powershell`.
