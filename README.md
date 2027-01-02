# AshTrace

<p align="center">
  <img src="ashtrace-screenshot.png" alt="AshTrace password exposure lookup web UI" width="440">
</p>

Check passwords against the Have I Been Pwned breach data, fully offline, from a
web UI, a [command-line client](src/client/README.md), or any tool that speaks
the [HIBP range API](#4-use-it-from-other-tools) (for example an authentik
policy).

## 1. Pick a deployment

The breach data needs about **141 GiB of disk in about 2.1 million files** for
both formats (SHA1 78 GiB, NTLM 63 GiB), so plan storage first. The Docker
Compose deployments download both; the Helm chart downloads **SHA1 only** unless
you add NTLM. With S3, the download is staged on local disk before upload, so
the host needs that much disk as well as the bucket.

With Docker Compose, keep the data on the host's disk or in an S3 bucket you
already run:

| Folder | Use it for |
| --- | --- |
| [`deploy/standalone`](deploy/standalone/) | Docker Compose, data on the host's disk. The simplest option. |
| [`deploy/external-s3`](deploy/external-s3/) | Docker Compose, data in an S3 bucket you provide (AWS or compatible). |
| [`deploy/helm/ashtrace`](deploy/helm/ashtrace/) | Kubernetes: a Helm chart, data on a PVC or NFS (default) or in an S3 bucket you provide. |

## 2. Start it

```sh
cd deploy/<folder>
cp .env.example .env               # fill in what it asks for
docker compose up -d               # web UI on https://localhost
id=$(docker compose run -d ingest) # download the breach data; takes a few hours
docker logs -f "$id"               # watch progress
```

The folder's README has the exact steps.
Lookups work while the data loads, but "not found" is only conclusive once it
finishes. Until a format's data exists, the web UI, API and CLI do not offer it.

On Kubernetes, install the chart from GitHub Container Registry instead; see the
[chart README](deploy/helm/ashtrace/README.md) for storage, NFS, S3 and proxy
options:

```sh
helm install ashtrace oci://ghcr.io/chainfirelabs/ashtrace/charts/ashtrace \
  --version 1.4.0 -n ashtrace --create-namespace -f my-values.yaml
```

Images are published to `ghcr.io/chainfirelabs/ashtrace/` as `pwned-api`,
`pwned-api-s3` and `pwned-downloader`, tagged `vX.Y.Z`, `X.Y.Z` and `latest`.
Pin a release tag in production.

## 3. Open it to your network

By default the web UI only answers on this machine, with a self-signed
certificate. In the deployment folder:

1. Put your certificate's `fullchain.pem` and `privkey.pem` in `proxy/certs/`,
   readable by UID 65532.
2. Copy `proxy/tls.yaml.example` to `proxy/dynamic/tls.yaml`.
3. Set `PWNED_WEB_BIND` in `.env` to the address to listen on, then run
   `docker compose up -d` again.

## 4. Use it from other tools

The API checks plaintext passwords or hashes (`POST /check`), and also answers
the same k-anonymity range queries as the public Have I Been Pwned API:

```sh
# First 5 hex characters of the SHA1 hash; lines are SUFFIX:COUNT.
curl https://ashtrace.example.com/range/5BAA6
curl https://ashtrace.example.com/range/8846F?mode=ntlm   # NTLM, if loaded
```

`Add-Padding: true` pads the answer with fake zero-count entries, as HIBP does.
`X-Pwned-Data-Complete: false` means the data is still loading, so a miss is not
conclusive. `GET /api/info` lists `available_formats`; a format without data
answers 404 here and 400 from `/check`.

### authentik

authentik's built-in Have I Been Pwned policy only calls the public API. To use
your own server instead, create an **Expression Policy** and select it as a
validation policy on each prompt stage where users set a password. Replace
`ashtrace.example.com` with your server, and change `password` if your prompt's
**Field Key** is different:

```python
import hashlib

password = request.context.get("prompt_data", {}).get("password")
if not password:
    return True
digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
try:
    resp = requests.get(
        f"https://ashtrace.example.com/range/{digest[:5]}",
        headers={"Add-Padding": "true"},
        timeout=5,
    )
    resp.raise_for_status()
except Exception as exc:
    ak_logger.warning("AshTrace lookup failed", error=str(exc))
    ak_message("Password could not be checked right now; try again later.")
    return False  # fail closed; return True to fail open
for line in resp.text.splitlines():
    suffix, _, count = line.partition(":")
    if suffix.strip().upper() == digest[5:] and int(count) > 0:
        ak_message("This password has appeared in a data breach. Choose a different one.")
        return False
return True
```

Only the first 5 characters of the hash leave authentik, and they only go to
your server.

The authentik server must be able to reach that URL and trust its certificate;
with AshTrace's default self-signed certificate every lookup fails. Use the
prompt stage, not the password stage, which only handles login. The names below
are authentik's defaults; yours may differ.

#### Change password

1. In the admin interface, open **Flows and Stages > Stages** and edit
   `default-password-change-prompt`.
2. Under **Validation Policies**, move the AshTrace policy to **Selected
   Policies**, keep the policies already there, and save.
3. Test as a normal user: changing the password to `Password123!` should be
   refused.

#### Create recovery link

Recovery links, whether created or emailed by an admin, run the brand's recovery
flow, so the policy goes on that flow's prompt stage.

1. Open **System > Brands**, edit your brand and note its **Recovery flow**. If
   none is set, select one; without it authentik cannot create recovery links.
2. Open that flow under **Flows and Stages > Flows** and find its prompt stage
   under **Stage Bindings**. In authentik's example recovery flow it is
   `Change your password`.
3. Edit that stage and select the AshTrace policy under **Validation Policies**,
   as above. If the flow reuses `default-password-change-prompt`, it is already
   covered.
4. Test: open a test user under **Directory > Users**, click **Create recovery
   link**, and open the link in a private window. `Password123!` should be
   refused.

#### Set password (admin)

**The policy cannot check this.** The **Set password** button on a user's page
saves the password directly, without running a flow or any policy. Instead:

- Prefer **Create recovery link**, so the user picks a password that is checked.
- If you must set one yourself, look it up in the AshTrace web UI or CLI first,
  and force the user to replace it at their next login, as below.

#### Force a change after "Set password"

This makes users replace an admin-set password when they next log in. The new
password goes through the prompt stage from [Change password](#change-password),
so AshTrace checks it.

1. Under **Customization > Policies**, create an **Expression Policy** named
   `force-change-after-admin-set`. It passes only while the user's latest
   password change came from **Set password**, so there is nothing to reset:

   ```python
   from authentik.events.models import Event

   user = request.context.get("pending_user")
   if not user or not user.pk:
       return False

   last = (
       Event.objects.filter(action="password_set", user__pk=user.pk)
       .order_by("-created")
       .first()
   )
   if not last:
       return False

   path = last.context.get("http_request", {}).get("path", "")
   return path.endswith("/set_password/")
   ```

2. Under **Flows and Stages > Flows**, open `default-authentication-flow`. On
   **Stage Bindings**, bind these existing stages, after the password and MFA
   stages (20 and 30) and before the login stage (100):

   | Order | Stage |
   | --- | --- |
   | 40 | `default-password-change-prompt` |
   | 41 | `default-password-change-write` |

3. Expand **each** new binding and bind `force-change-after-admin-set` to it.
   Until both have it, everyone is asked for a new password at every login, so
   keep an admin session open while you work.
4. Edit both stage bindings: turn **Evaluate when stage is run** on and
   **Evaluate when flow is planned** off.
5. Test: use **Set password** on a test user and log in as them in a private
   window. You should be asked for a new password, `Password123!` should be
   refused, and the next login should not ask again.

The policy reads authentik's internal event log (written against 2026.11), so
retest after upgrades. If the event has expired or been deleted, the user is not
prompted. Existing sessions and logins through other flows are not affected.

## Upgrading from 1.0

- 1.4.0 renames the images, the Helm chart and the Compose projects from
  `testpassword` to `ashtrace`. Volumes and claims get new names too, so migrate
  existing data or set the chart's `nameOverride`/`fullnameOverride`.
- The CLI now reads only `ASHTRACE_PASSWORD` and `ASHTRACE_TLS_INSECURE`; the
  `TESTPASSWORD_` variables are gone.
- New: a Helm chart for Kubernetes, the HIBP-compatible `GET /range` endpoint,
  and an optional HTTP(S) proxy for the chart's ingest job (`ingest.proxy`).
- The chart downloads SHA1 only by default; set `ingest.formats: [sha1, ntlm]`
  for NTLM too. The compose deployments still download both.
- `POST /check` without `formats` checks every format the server has data for.
  It answers 503 while no data is loaded at all, and 400 if you name a format
  whose data is missing.
- The CLI's `--formats` now defaults to `available`; pass `both` to require
  both formats as before.
- The Docker Compose deployments are now `standalone` (local disk) and
  `external-s3` (your bucket). `standalone-s3` (bundled SeaweedFS) and
  `split` are gone. To serve from a second host, run `external-s3` there with
  read-only keys and skip the ingest step.
- The Helm chart is versioned with the app: chart `1.4.0` deploys AshTrace
  1.4.0. Earlier chart versions (0.5.x) shipped with 1.3.0. The chart's default
  ingest time limit is now 48h.
- A first download that was stopped part-way no longer makes every later run
  fail with "Output directory ... already exists and is not empty": the next
  run downloads it again from the start.
- Third-party images are pinned by their most specific version tag instead of
  a digest, so rebuilding picks up base-image security patches.

## More

- [Operating it](docs/operations.md): data jobs, S3 storage, limits.
- [Building the images](docs/building.md): CI, proxies, mirrors, development.

## Licence

AshTrace is [MIT licensed](LICENSE). The `pwned-downloader` image bundles the
BSD-3-Clause [Pwned Passwords downloader](https://github.com/HaveIBeenPwned/PwnedPasswordsDownloader);
its notice ships in the image and is reproduced in
[`src/database/THIRD-PARTY-NOTICES`](src/database/THIRD-PARTY-NOTICES). The breach data is
downloaded from Have I Been Pwned at runtime and is not redistributed by this project.
AshTrace is not affiliated with or endorsed by Have I Been Pwned.
