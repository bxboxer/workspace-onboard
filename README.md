# workspace-onboard

- **What it does:** creates Google Workspace users and hands them their first sign-in from the command line, with no admin console clicks.
- **Every write is read back:** after a create or a password reset it reads the user fresh from Google until the state it wrote is the state Google reports. A `200` from the write is not treated as proof.
- **Narrow access:** a service account with domain-wide delegation for one scope, `admin.directory.user`. It can create, suspend and reset users, and it cannot read anyone's mail.
- **Nothing is sent for you:** `welcome` writes a ready-to-send `.eml` (mode 0600) and never prints the password. A person sends it.
- **Plans by default:** `create` and `welcome` only describe what they would do until you add `--live`. `create` adds a paid seat.
- **Honest exit codes:** 0 ok, 1 a failure, 2 could not check (no key, no delegation, no network). "Could not check" never reads as a pass.
- **No dependencies:** one file, Node 18+. It signs the service account token with `node:crypto`.
- **Open question for you:** which org unit new users belong in. This tool leaves them in the root (`/`), and you can move them in the admin console.

## Use

```sh
export GWS_SA_KEY_FILE=/path/to/service-account.json   # or GWS_SA_KEY_BASE64
export GWS_ADMIN=admin@example.com                     # the Workspace admin the service account acts as
export GWS_DOMAINS=example.com                         # optional: limits `check` to these domains

node workspace-onboard.mjs check
node workspace-onboard.mjs create jdoe@example.com --first Jane --last Doe          # plan
node workspace-onboard.mjs create jdoe@example.com --first Jane --last Doe --live   # creates, reads back
node workspace-onboard.mjs welcome jdoe@example.com --to jane@personal.example --cc manager@example.com --org "Example Co" --live
```

`welcome --live` sets a temporary password, requires a change at first sign-in, reads that state back, and writes
`welcome-jdoe.eml` for you to send. Outlook and Apple Mail open it as a draft. In Gmail, copy its text into a new
message. Delete the file once it is sent, because it holds the temporary password.

Without `--live`, `welcome` writes `welcome-jdoe-preview.eml` with a placeholder password and changes nothing.

`read <email>` prints one user as Google holds it right now.

## Set up (once)

1. In a Google Cloud project, enable the **Admin SDK API**.
2. Create a service account with **no project role**, and create one JSON key for it. Keep the key out of git.
3. In **admin.google.com > Security > Access and data control > API controls > Domain-wide delegation**, add the
   service account's client ID with exactly this scope:
   `https://www.googleapis.com/auth/admin.directory.user`
4. Run `node workspace-onboard.mjs check`. It lists users only if the delegation is granted. If not, it exits 2 and
   prints the client ID and scope to grant.

## What it refuses

- Creating an address that already exists (exit 1).
- Resetting a Workspace administrator. Do that in the admin console, where a mistake cannot lock everyone out.

## What it does not check

- [ ] That the new user received the welcome. You send it, so read your Sent folder.
- [ ] Licence assignment, if your Workspace does not auto-assign licences to new users.
- [ ] Group membership, org unit and aliases. Set those in the admin console.

## How it was tested

The `create` and password-reset calls are the same Directory API calls used to onboard staff on a 40-plus-user,
multi-domain Workspace. In this repository's own tests, `check`, `read`, the plan modes, the preview `.eml`, the
"already exists" refusal, a missing key (exit 2) and a wrong admin address (exit 1) were run against a live
Workspace. The `--live` paths of this exact file were not run there, because each one creates a paid seat or resets
a real person's password.

## License

MIT
