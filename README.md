# ActionGate (working name)

A facade that sits in front of an admin console or API. People keep the tools they have. Ordinary calls pass
straight through. A **critical action** is held until the right people have signed exactly that action with a
security key. Then the gate runs it, with a credential that no person holds.

Based on [OSA pattern SP-071, Critical Role Separation](https://www.opensecurityarchitecture.org/patterns/sp-071)
(draft 0.3, CC BY-SA 4.0). The idea it follows: *a gate belongs to the action, whoever asks*.

```
 browser / script / AI agent ──► facade ──────────────► Keycloak (or another HTTP admin API)
                                   │ reads, sign-in: pass, caller's own credential
                                   │ critical or unknown write: held
                                   ▼
                              approval console ──► security key ──► cap ──► hold ──► run ──► undo
```

There are two ways to run it: **one gate** (the picture above, for trying it out), or **[three sites](#three-sites-the-checker-and-openbao)**
with a separate checker and OpenBao, where the part that people reach has no rights.

## Status (29 December 2026)

A pilot that passes its own tests. **Not ready for production.**

| Part | State |
|---|---|
| Gate with Keycloak | Tested with Keycloak 26.4.7 and its console |
| Gate with Kubernetes | Tested with plain Kubernetes 1.33. Not on OpenShift |
| Three sites | Failure tests pass, all on one machine |
| Server installation | Packages installed on AlmaLinux 9 without systemd, SELinux or firewalld. USB stick not tried |
| Kimi and Opus pipeline | Written, not run yet |
| Other products | Not started: Entra ID, vCenter, AD, IPA, NetApp, NetBackup, Nutanix AHV, Zscaler |

The work is tracked in [issues](https://github.com/WolframKluge/ActionGate/issues): `P1` first, `P2` before production, `P3` later; `agent` can go to the
pipeline, `human` needs a person. Start with the [P1 list](https://github.com/WolframKluge/ActionGate/issues?q=is%3Aissue+is%3Aopen+label%3AP1).

Contents: [What happens to a call](#what-happens-to-a-call) · [Try it](#try-it) · [Kubernetes](#openshift-and-kubernetes) ·
[Three sites](#three-sites-the-checker-and-openbao) · [Deploy](#provision-and-deploy-the-servers) ·
[Pipeline](#build-with-kimi-and-opus-on-github) · [Roles](#roles) · [Security](#how-it-holds-up) · [Limits](#what-it-does-not-do-yet)

## What happens to a call

| Call | Result |
|---|---|
| Read, or on the `allow` list | Passes with the caller's own rights |
| Matches a `gate` rule | Held for the signatures that the rule asks for |
| Any other write | Held as "Unlisted change". A new API does not open a hole |
| Path that two servers could read differently | Refused |

In the example, disabling a user needs only the requester's own key. Deleting one needs a second person, and
deleting a realm needs two others and a 24-hour hold. Past 20 actions an hour or 60 a day, each action needs
more approvals, counted over everybody's requests together.

## Try it

Needs Node 22.19 or later, Java, and an unpacked [Keycloak](https://github.com/keycloak/keycloak/releases) (tested: 26.4.7).

```sh
npm install
dev/keycloak-up.sh /path/to/keycloak &         # throw-away server, admin/admin
node dev/keycloak-seed.mjs                      # demo realm "acme"
cp gate.config.example.json gate.config.json
export GATE_KEY=$(openssl rand -hex 32) KEYCLOAK_GATE_SECRET=dev-only-secret   # keep GATE_KEY: it decrypts data/
npm start
npm run invite -- "Ana" requester,approver      # in a second shell with the same variables; open the link
npm run invite -- "Ben" requester,approver      # use another browser profile or device
```

Open Keycloak at <http://localhost:4000/admin>, and delete a user in the realm `acme`. The approval console is at
<http://localhost:4100>.

Use a hardware security key, or a passkey that stays on one device. Passkeys that a cloud account copies are refused,
unless you set `allowSyncedPasskeys`.

`npm test` attacks the gate with a software key. `npm run test:e2e` drives Keycloak's own console (needs Playwright).

## OpenShift and Kubernetes

`gate.openshift.example.json` puts the facade in front of the cluster's API, and adds an **admission webhook**: the API
server asks the gate about each critical change, so an administrator who goes around the facade is stopped as well. Both
use the same rules. The gate's own token opens nothing either, except for the signed action that is running.

1. Set the addresses and certificates in the configuration. Set `KUBE_WEBHOOK_SECRET=$(openssl rand -hex 32)`.
2. `npm run -s gate -- kube-manifests | oc apply -f -` creates the gate's account and the webhook. Create the account
   first and put its token in `certs/gate-token`. The gate reads the file again for each use, so it can be rotated.
3. **Leave the webhook on `"mode": "audit"` for some weeks.** It then only warns. Look for `bypass-seen` in the record, and add
   the cluster's own operators to `trusted`. Enforcing too early can stop the cluster's controllers.
4. Take `cluster-admin` from people. Give them `cluster-reader`, and `edit` in their own projects only. Do not bind `edit`
   to the whole cluster: it can act as system service accounts.
5. Change to `"mode": "enforce"`. Keep one emergency certificate in a safe, and practise with it.

People use `oc --server https://gate.example:4443`, with the token they have already. Held commands print a link, and run from
there. Kubernetes does not let a webhook protect itself, so the gate checks every 10 seconds, raises an alert and puts
it back. Shells in system namespaces, tokens of system accounts, impersonation and the nodes' own API are refused.

Tested with Kubernetes 1.33, its real controllers and `kubectl`: `KUBE_BIN=/dir/with/binaries npm run test:kube`. The three sites: `sudo -E BAO=/path/to/bao npm run test:sites`. **Not tested on
OpenShift**: its own resources (projects, SCC, OAuth, machine configs), web console and operators need a test cluster.
Needs `matchConditions`, so OpenShift 4.15 or later.

## Three sites: the checker and OpenBao

With one gate, whoever takes over the gate has its rights. With separate checkers, the part that people reach (the **front**) has no rights:

    administrator -> front -> checker -> cluster
                                 |
                              OpenBao (shared memory of all sites, makes 10-minute logins)

- The **checker** has its own rules and its own list of approvers. It works out again what is being asked, checks every signature and only then acts. A hacked front can hide or delay actions. It cannot run, change or invent one.
- **OpenBao** runs on three servers, one per site, and needs two of them. It holds the freeze, the caps and a record of every action, so an action runs once even if all three checkers get it.
- A checker that dies in the middle of an action leaves it as `unknown`. It is never sent again. Look at the system by hand.
- With only one of three sites left, critical actions wait. Daily work through the front goes on.

## Provision and deploy the servers

You need three small physical servers, one per site (4 cores, 16 GB, a mirrored disk is plenty), and one administration computer with Linux, Node.js 22.19 or newer, `rpm-build`, `openssl` and `lorax` (it brings `mkksiso`). Keep the servers outside vCenter, AHV and NetApp, because ActionGate is going to guard those. The servers install themselves from a USB stick and have no login over the network.

**1. Packages.** Get the Node.js archive with its `SHASUMS256.txt` from nodejs.org, and the OpenBao package from its GitHub releases. Check OpenBao against its checksums and its signing key (`rpm -K`).

    deploy/build-rpm.sh node-v22.x-linux-x64.tar.xz SHASUMS256.txt rpms/
    cp openbao_*.rpm rpms/

**2. Site file.** Copy `deploy/site.example.json` to `site.json` and fill it in. `disk` is **erased**. Leave `webhookMode` on `audit`: it warns and blocks nothing.

- `publicUrl` and `gateName` point to the front at site 1. If site 1 is lost, point them to site 2.
- The name in `webhookUrl` points to all three servers, or to a load balancer.

**3. Accounts in the cluster**, once, as cluster administrator:

    node deploy/make.ts site.json cluster > cluster.json
    oc apply -f cluster.json
    oc get secret openbao-token -n actiongate -o 'jsonpath={.data.token}' | base64 -d > openbao-token
    oc get secret front-token -n actiongate -o 'jsonpath={.data.token}' | base64 -d > front-token
    # and save the certificate authority of the cluster's API address as cluster-ca.crt
    # keep the three files next to site.json

**4. USB sticks.** This makes keys, certificates and settings, and prints one `mkksiso` command per server. Use the DVD image of RHEL, AlmaLinux or Rocky 9 or 10.

    node deploy/make.ts site.json out rpms

The sticks and `out/` hold secrets. Wipe the sticks afterwards and lock away `out/ca.key`.

**5. Install.** Start each server from its stick. It asks for a disk passphrase and does the rest.

**6. Start OpenBao**, at the console of the first server as root (`sudo -i`):

    bao operator init                       # five keys and a root token: write down, store apart
    bao operator unseal                     # three times, on all three servers
    actiongate-openbao-setup https://api.ocp.example.internal:6443
    BAO_TOKEN=... bao token revoke -self    # the root token is not needed again

**7. People.** On the front: `sudo actiongate-front invite "Ana Ruiz" requester,approver`. After they have registered their key, at a checker: `sudo actiongate-checker proposals`, compare, then `accept CODE`.

**8. Watch, then switch on.** Read the warnings with `journalctl -u actiongate-checker`. When only expected ones are left, set `webhook.mode` to `enforce` in `/etc/actiongate/checker.json` on all three servers and restart `actiongate-checker`.

**Update:** one site at a time. `rpm -U` the new package, check `systemctl status`, go on with the next.
**After a restart** a person types the disk passphrase and three OpenBao keys. The two other sites carry on meanwhile.
**A dead server:** write its stick again from the same `out/` folder, remove the old one with `bao operator raft remove-peer NAME`, install, unseal. Practise this once: it has not been tried yet.

Not done yet: a run on real hardware or OpenShift. The packages were installed and started as three AlmaLinux 9 systems without systemd, SELinux and firewalld. The installation file was only checked for its syntax. In this small set-up, front and checker share a server at two sites; for full separation, give the front its own servers (role `front` only).

## Build with Kimi and Opus on GitHub

The workflow `.github/workflows/build.yml` lets two models work on this repository through [Requesty](https://www.requesty.ai): Kimi writes the code, Opus reviews and fixes it, and you get a pull request. It only starts when the owner starts it. It runs the type check
and unit tests only, so run the other suites yourself before you merge ([#15](https://github.com/WolframKluge/ActionGate/issues/15)). To work on a ticket, paste its
text as the task.

1. In Requesty, make an API key **with a spending limit**.
2. On GitHub: Settings > Secrets and variables > Actions > New repository secret: `REQUESTY_API_KEY`.
3. Settings > Actions > General > allow GitHub Actions to create pull requests.
4. Actions > "Build with Kimi and Opus" > Run workflow, and describe the task.

Variables, if needed: `BUILD_MODEL`, `REVIEW_MODEL`, `REQUESTY_URL` (`https://router.eu.requesty.ai` for the EU, with EU models).
The code goes to Requesty and the model providers. The agents can run commands on the GitHub runner while the key is there, so keep the limit low and give tasks only from text you trust.

## Roles

With three sites, keys are accepted at a checker's console (step 7 above). With one gate:
`requester` and `approver` can go together, but nobody approves their own request. `engineer` confirms new keys, and
`duty` watches. Neither combines with anything else. Anyone can freeze, and two *other* people lift the freeze.
Until a second engineer has enrolled, new keys work at once. After that, two engineers confirm each one, so
**enrol two engineers first** in a real installation.

## How it holds up

- The signature covers the exact call, its body and the target's state. Change any of them and nothing runs.
- Before each run, all signatures are checked again. Editing a row in the database runs nothing.
- One action runs at a time, so parallel requests cannot race past the cap. A batch stops at its first failure.
- A caller must be signed in to the system behind, and approvers see who that is. Strangers cannot place a request.
- Keys, roles and the record carry a keyed hash. A key planted in the database is refused.
- A freeze does not stop containment, such as disabling a user. So a stolen key cannot use it to protect an attacker.
- Bodies and old values are encrypted at rest. Passwords and tokens are hidden from approvers and the record.
- If the gate fails, critical actions stop. So do the passed-through ones: keep an emergency way in. ([#39](https://github.com/WolframKluge/ActionGate/issues/39))

## What it does not do yet

With three sites, these gaps matter most:

- After 100 key registrations, no new key can be registered ([#17](https://github.com/WolframKluge/ActionGate/issues/17)).
- Root on one checker can accept a new approver key alone ([#18](https://github.com/WolframKluge/ActionGate/issues/18)), or change rules and webhook mode there ([#19](https://github.com/WolframKluge/ActionGate/issues/19)).
- No backup of OpenBao ([#22](https://github.com/WolframKluge/ActionGate/issues/22)), and no health alerts ([#23](https://github.com/WolframKluge/ActionGate/issues/23)).
- The checker's record stays in the server's journal, where root can change it ([#21](https://github.com/WolframKluge/ActionGate/issues/21)).
- One critical action runs at a time, across all clusters ([#28](https://github.com/WolframKluge/ActionGate/issues/28)).

Also:

- Each front has its own list of waiting requests. If a front is lost, people send those again. What was signed and handed to a checker is safe. ([#26](https://github.com/WolframKluge/ActionGate/issues/26))
- **It protects nothing that can be reached another way.** Put the system behind it on a network where only the
  gate can connect, and take critical rights from people's accounts. Only the Kubernetes webhook
  notices a bypass. ([#38](https://github.com/WolframKluge/ActionGate/issues/38))
- HTTP only. No LDAP, RDP, SSH or database protocols. WebSockets pass or are refused, but cannot be held. ([#42](https://github.com/WolframKluge/ActionGate/issues/42), [#43](https://github.com/WolframKluge/ActionGate/issues/43))
- Only Keycloak and plain Kubernetes are tested. Other systems need their own rules in the configuration. ([#34](https://github.com/WolframKluge/ActionGate/issues/34), [#40](https://github.com/WolframKluge/ActionGate/issues/40))
- A deleted Keycloak user comes back with the same ID, groups and realm roles, but without password, second
  factor or client roles. ([#44](https://github.com/WolframKluge/ActionGate/issues/44))
- Without separate checkers: whoever controls the gate's host controls the gate: its code, rules, key list and upstream credential. Protect it
  like a domain controller. The freeze lives in the gate too, so also practise disabling its account in Keycloak.
- It refuses synced passkeys, but believes what the key says about itself. It does not check the maker's certificate. ([#41](https://github.com/WolframKluge/ActionGate/issues/41))
- Without separate checkers: whoever can write the database still can delete rows, such as the count for the cap or the freeze.
- One stolen key can disable up to 20 accounts an hour. There is no list of accounts that need more signatures yet. ([#32](https://github.com/WolframKluge/ActionGate/issues/32))
- An approver on a compromised computer can be shown something false. Use separate computers for approvals. ([#45](https://github.com/WolframKluge/ActionGate/issues/45))
- Without separate checkers: one process, one SQLite file, no high availability. ([#40](https://github.com/WolframKluge/ActionGate/issues/40))
- With checkers: whoever takes over a checker's server can act on the cluster until its login is taken away. ([#20](https://github.com/WolframKluge/ActionGate/issues/20))
- `auditWebhook` sends the record to monitoring. Without it, someone on the host can cut off the end unseen.
