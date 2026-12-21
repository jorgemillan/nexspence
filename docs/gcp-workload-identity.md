# Google Cloud identity for proxy repositories

A proxy repository can authenticate to Google Artifact Registry with the
server's own Google identity instead of a stored password. Nexspence takes an
access token from the process's Application Default Credentials (ADC) and
sends it to the upstream as HTTP Basic `oauth2accesstoken:<token>`. Nothing
secret is stored in the repository configuration, the database or a backup.

The identity is whatever ADC finds in the server's environment:

- **GKE:** Workload Identity, through the metadata server.
- **Other clusters (EKS with IRSA, any cluster with an OIDC issuer):** workload
  identity federation, with an `external_account` configuration file pointed at
  by `GOOGLE_APPLICATION_CREDENTIALS`.
- **A workstation:** `gcloud auth application-default login`.

The same identity, under the same switch and host list, also authenticates
Google Cloud Storage blob stores; see [Blob storage (GCS)](#blob-storage-gcs).

The recommended deployment is Workload Identity on GKE or workload identity
federation elsewhere: neither involves a key. A service account key file
pointed at by `GOOGLE_APPLICATION_CREDENTIALS` also works, but keeping that key
is the operator's decision and responsibility; Nexspence never asks for it and
never stores it.

## Server configuration

The provider is off until the operator turns it on, and the token only goes to
the hosts listed here:

```yaml
outbound:
  cloud_auth:
    gcp:
      enabled: true
      allowed_hosts: ["*.pkg.dev"]
```

| Key | Env | Default | Meaning |
| --- | --- | --- | --- |
| `outbound.cloud_auth.gcp.enabled` | `NEXSPENCE_OUTBOUND_CLOUD_AUTH_GCP_ENABLED` | `false` | Allow `remote_auth: "gcp"` on proxy repositories |
| `outbound.cloud_auth.gcp.allowed_hosts` | `NEXSPENCE_OUTBOUND_CLOUD_AUTH_GCP_ALLOWED_HOSTS` (comma-separated) | `["*.pkg.dev"]` | Hosts the token may be sent to |

Each `allowed_hosts` entry is an exact host name (`europe-west1-docker.pkg.dev`)
or `*.<suffix>` with at least two labels in the suffix (`*.pkg.dev`). Entries
are compared in lower case. `*.pkg.dev` matches `europe-west1-docker.pkg.dev`
but not `pkg.dev` itself. An IP address, a scheme, a port, `*` or a one-label
wildcard such as `*.dev` is refused and the server does not start. A wildcard
outside `pkg.dev` and `googleapis.com` starts with a warning in the log, since
it lets the token leave Google. An empty list allows nothing; an empty
environment variable is an empty list.

With the Helm chart, set `config.outbound.cloudAuth.gcp.enabled` and
`config.outbound.cloudAuth.gcp.allowedHosts` (see the chart README). An empty
`allowedHosts` there keeps the server default.

The token is requested with the `https://www.googleapis.com/auth/cloud-platform`
scope, cached in memory and renewed before it expires. Each server instance
gets its own token; nothing is shared between nodes.

## Proxy repository

Create or edit the proxy with `remote_auth: "gcp"` and the Artifact Registry
URL. In the UI, pick **Google Cloud (ADC)** under *Upstream authentication*.

For Docker, `remote_url` is the registry host alone; the project and the
repository are part of the image name. A path in a Docker proxy's `remote_url`
is put in front of `/v2/`, which Artifact Registry does not serve.

```bash
curl -u "$ADMIN_USER" -X POST \
  "https://nexspence.example.com/service/rest/v1/repositories/docker/proxy" \
  -H 'Content-Type: application/json' \
  -d '{
        "name": "gar-docker",
        "online": true,
        "proxyConfig": {
          "remote_url": "https://europe-west1-docker.pkg.dev",
          "remote_auth": "gcp"
        }
      }'

docker pull nexspence.example.com/gar-docker/my-project/my-docker/my-image:1.0
```

A Maven proxy, by contrast, points at the repository itself:
`https://europe-west1-maven.pkg.dev/my-project/my-maven`.

The request is refused with `400` when the provider is off, when the host of
`remote_url` is not in `allowed_hosts`, when `remote_url` is not `https` on the
default port, has a user name or is an IP address, and when the proxy still
has `remote_username` or `remote_password`. To switch a proxy from a password
to `gcp`, send `remote_password: ""` and leave `remote_username` out. A `PUT`
whose `proxyConfig` leaves `remote_auth` out turns it off again.

When no token can be obtained, a request for an artifact that is not cached
answers `502` with `upstream authentication failed` (inside the Docker error
envelope on `/v2/`), and no request is sent upstream. The reason is in the
server log. A failure is remembered for a few seconds, and obtaining a token
gives up after 5 seconds.

## IAM

Grant `roles/artifactregistry.reader` on the repositories the server proxies,
to the identity it runs as:

```bash
gcloud artifacts repositories add-iam-policy-binding my-docker \
  --project=my-project \
  --location=europe-west1 \
  --member="$MEMBER" \
  --role=roles/artifactregistry.reader
```

`$MEMBER` depends on how the identity is set up, below.

## GKE Workload Identity

Enable Workload Identity on the cluster and its node pool, then either grant
the Kubernetes ServiceAccount directly or link it to a Google service account.

Direct grant: the member is the Kubernetes ServiceAccount of the release.

```bash
PROJECT_NUMBER=$(gcloud projects describe my-project --format='value(projectNumber)')
MEMBER="principal://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/my-project.svc.id.goog/subject/ns/nexspence/sa/nexspence"
```

Linked Google service account: grant the reader role to the service account,
allow the Kubernetes ServiceAccount to use it, and annotate it through the
chart.

```bash
MEMBER="serviceAccount:nexspence-gar@my-project.iam.gserviceaccount.com"
gcloud iam service-accounts add-iam-policy-binding \
  nexspence-gar@my-project.iam.gserviceaccount.com \
  --role=roles/iam.workloadIdentityUser \
  --member="serviceAccount:my-project.svc.id.goog[nexspence/nexspence]"
```

```yaml
serviceAccount:
  annotations:
    iam.gke.io/gcp-service-account: nexspence-gar@my-project.iam.gserviceaccount.com
```

Nothing else is needed: ADC finds the metadata server on its own.

## EKS (IRSA) and other clusters: workload identity federation

The pod presents a Kubernetes ServiceAccount token to Google's Security Token
Service, which exchanges it for a Google access token. No key is involved.

1. Create a workload identity pool and an OIDC provider that trusts the
   cluster's issuer (for EKS, the cluster's OIDC issuer URL):

   ```bash
   gcloud iam workload-identity-pools create nexspence --location=global
   gcloud iam workload-identity-pools providers create-oidc eks \
     --location=global \
     --workload-identity-pool=nexspence \
     --issuer-uri="$OIDC_ISSUER" \
     --attribute-mapping="google.subject=assertion.sub"
   ```

2. Grant the reader role to the ServiceAccount's principal:

   ```bash
   MEMBER="principal://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/nexspence/subject/system:serviceaccount:nexspence:nexspence"
   ```

3. Generate the credential configuration. It names the token file and the
   provider; it holds no secret.

   ```bash
   gcloud iam workload-identity-pools create-cred-config \
     "projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/nexspence/providers/eks" \
     --credential-source-file=/var/run/secrets/gcp/token \
     --credential-source-type=text \
     --output-file=credential-configuration.json
   kubectl -n nexspence create configmap nexspence-gcp-credentials \
     --from-file=credential-configuration.json
   ```

4. Project a ServiceAccount token with the provider as its audience, mount both
   files and point ADC at the configuration:

   ```yaml
   extraVolumes:
     - name: gcp-token
       projected:
         sources:
           - serviceAccountToken:
               path: token
               audience: "https://iam.googleapis.com/projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/nexspence/providers/eks"
               expirationSeconds: 3600
     - name: gcp-credentials
       configMap:
         name: nexspence-gcp-credentials
   extraVolumeMounts:
     - name: gcp-token
       mountPath: /var/run/secrets/gcp
       readOnly: true
     - name: gcp-credentials
       mountPath: /var/run/gcp
       readOnly: true
   extraEnv:
     - name: GOOGLE_APPLICATION_CREDENTIALS
       value: /var/run/gcp/credential-configuration.json
   ```

The exchange with the Security Token Service goes through the server-wide
forward proxy (`proxy.http_proxy`, `proxy.https_proxy`, `proxy.no_proxy`,
`proxy.username`, `proxy.password`) or, when those are empty, the standard
proxy environment variables. `proxy.socks5_proxy` does not apply to it. A
repository's own `proxy_config` is never used to obtain the token.

## A workstation

```bash
gcloud auth application-default login
```

ADC then reads `~/.config/gcloud/application_default_credentials.json`. In a
container, mount that file and set `GOOGLE_APPLICATION_CREDENTIALS` to its path.
The account needs the same reader role.

## Caveats

- **Rollback.** A version without this feature ignores `remote_auth`: it starts
  and lists the repositories, but serves `gcp` proxies with no credential, so
  the upstream refuses them. Before rolling back, take those proxies offline or
  delete them, or accept that they fail until you upgrade again; `remote_auth`
  is kept and works again after the upgrade. During a rolling upgrade, an old
  node behaves the same way. What to expect on a version from v2.13.9 on:
  - straight at the proxy, a Maven, npm or PyPI `gcp` proxy answers the
    upstream's `401`, and a Docker one answers `401` or `404 manifest unknown`;
  - in a group, that `401` is an upstream failure like any other: the member
    is skipped and the next one serves. If none does, the group answers `502`
    saying the member's upstream answered `401`. For Docker, the `401` on a
    manifest becomes a `404`, so the member is skipped without a trace;
  - an edit made there that sends `proxyConfig` without `remote_auth` drops the
    mode, which then has to be set again after the upgrade.
- **Anonymous access.** A `gcp` proxy with `allowAnonymous` (or a group that
  contains it), with `auth.anonymous_enabled` on, serves private Artifact
  Registry content to anyone who can reach Nexspence.
- **Do not open the metadata range.** The token comes from the metadata server
  through its own client; `outbound.allowed_internal_cidrs` is not involved.
  Never add `169.254.0.0/16` (or `169.254.169.254`) to it: that would let any
  proxy repository read the metadata server. `netguard` checks the address
  Nexspence dials: with a server-wide forward proxy (`proxy.http_proxy` /
  `proxy.https_proxy`), proxy repositories reach their upstream through it, so
  blocking internal and metadata addresses is up to the forward proxy. This is
  how every proxy repository already behaves; `remote_auth` does not change
  it.
- **Groups.** A group asks its members in order (hosted members first) and
  skips a member whose upstream fails:
  - **Which `gcp` members are skipped.** One that cannot authenticate: no
    token, credentials unavailable, the provider turned off, a host not in
    `allowed_hosts`, an invalid `remote_auth`, or a token endpoint (realm) that
    refuses or fails. Nothing is sent to its upstream, and the group asks the
    next member. Also, like any proxy member, one whose token is valid but
    whose upstream refuses the request (`403`, for example a missing IAM role)
    or fails (`5xx`). Where a failing proxy member still ends the lookup —
    Docker manifests, and the requests that Terraform, conda, NuGet, Helm and
    Hugging Face proxies handle themselves — an upstream `403` or `5xx` ends
    it for a `gcp` member too, while a `gcp` member that cannot authenticate is
    still skipped.
  - **When no member serves.** If the `gcp` member was the first to fail
    because it could not authenticate, the group answers `502` with
    `upstream authentication failed` (inside the Docker error envelope on
    `/v2/`), never `401` or `404`. The body carries no detail and no member
    name; the `X-Nexspence-Source` header names the member, as on any answer
    the group relays. If another member failed first, the group answers its
    usual `502`, which names that member and what went wrong.
  - **Merged indexes.** The npm package document, `maven-metadata.xml` and
    the PyPI `simple/` pages are merged from every member, and a member that
    fails is left out. With no other member to merge, they answer `502`
    and name the member that could not answer (`npm install` stops there,
    before it asks for a tarball). Listings that
    must not come out short — npm search, and Docker tag lists, catalog and
    referrers — answer the failing member's `502` instead.
  - **Member order.** Put private members (`gcp`, hosted) before public ones,
    so a name that exists in both is served from the private one.
  - **Routing rules.** Give public members a routing rule that blocks your
    private prefixes (Maven group IDs, npm scopes, image namespaces), so those
    names are never asked of a public registry.
  - **Dependency confusion.** When a `gcp` member is skipped, the next member
    answers. If that is a public registry holding a package with the same
    name as a private one that is not cached yet, the group serves the public
    package. Member order and routing rules are what prevent it.
- **Docker blobs.** Artifact Registry redirects blob downloads to other hosts;
  those requests never carry the token.

## Blob storage (GCS)

A blob store of type `gcs` keeps blobs in a Google Cloud Storage bucket, either
created through the API or the UI (`POST /service/rest/v1/blobstores/gcs`) or
as the default store (`storage.default_type: gcs`). The bucket must already
exist; Nexspence never creates or configures it. A store authenticates in one
of three ways:

- **Application Default Credentials (ADC)**, with neither `credentials_json`
  nor `anonymous`: the server's own identity, exactly as for proxy
  repositories above (GKE Workload Identity, workload identity federation from
  EKS or another cluster, a workstation's `gcloud` login).
- **A service account key**, `credentials_json` (`type: service_account`). Its
  token is requested with the
  `https://www.googleapis.com/auth/devstorage.read_write` scope and only goes
  to `storage.googleapis.com` or another `*.googleapis.com` host, whatever
  `allowed_hosts` says; the key's own `token_uri` must be one of Google's.
- **Anonymous**, `anonymous: true` with an `endpoint`: no credentials at all,
  for an emulator such as fake-gcs-server.

### ADC: the provider switch and the host list

A store in ADC mode uses `outbound.cloud_auth.gcp` like a `gcp` proxy does:

- `outbound.cloud_auth.gcp.enabled` must be `true`, and the host of the
  store's `endpoint` (`storage.googleapis.com` when `endpoint` is empty) must be
  in `outbound.cloud_auth.gcp.allowed_hosts`. Otherwise creating, editing or
  testing the store answers `400` (or `ok: false`) naming the key, a stored
  store refuses its requests without asking for a token, and a server with
  `storage.default_type: gcs` in ADC mode does not start.
- **The default list does not include `storage.googleapis.com`.** Adding it (or
  another endpoint) is the operator's decision. Once it is listed, any
  `nx-admin` can point a `gcs` blob store at any bucket the server's identity
  can reach, so give that identity a role on the Nexspence bucket only (IAM
  below), never on the project.
- **One switch and one list for proxies and stores.** Turning `enabled` off or
  trimming `allowed_hosts` to harden the proxies also cuts the ADC blob stores,
  and the other way round. `allowed_hosts` replaces the default, so keep the
  Artifact Registry entries you rely on next to `storage.googleapis.com`.
- **One token.** Proxies and stores share the server's token, its renewal and
  the 5-second memory of a failed fetch: when no token can be obtained, both
  fail together for those seconds.

```yaml
outbound:
  cloud_auth:
    gcp:
      enabled: true
      allowed_hosts:
        - "storage.googleapis.com"   # plus the Artifact Registry entries, if any
```

A store with `credentials_json` or `anonymous` depends on neither key.

### IAM

Grant the identity a role **on the bucket**, not on the project. The store
lists, reads, writes, composes and deletes objects; it does not read or change
the bucket's own settings. `roles/storage.objectAdmin` on the bucket covers
that:

```bash
gcloud storage buckets add-iam-policy-binding gs://nexspence-blobs \
  --member="$MEMBER" \
  --role=roles/storage.objectAdmin
```

`$MEMBER` is the same as for Artifact Registry: the Kubernetes ServiceAccount's
principal, a linked Google service account (with the
`iam.gke.io/gcp-service-account` annotation on the chart's
`serviceAccount.annotations`), the workload identity federation principal, or
the service account whose key is in `credentials_json`. A store whose identity
lacks the role fails its connection test with an access-denied message (with
`credentials_json`, it names the key's `client_email`); repository clients
only ever see a fixed message.

### Server and chart configuration

| Key | Env | Default | Meaning |
| --- | --- | --- | --- |
| `storage.default_type` | `NEXSPENCE_STORAGE_DEFAULT_TYPE` | `local` | `gcs` puts the default stores on the bucket below |
| `storage.gcs.bucket` | `NEXSPENCE_STORAGE_GCS_BUCKET` | `""` | Existing bucket |
| `storage.gcs.endpoint` | `NEXSPENCE_STORAGE_GCS_ENDPOINT` | `""` | `scheme://host[:port]`; empty means `https://storage.googleapis.com` |
| `storage.gcs.credentials_json` | `NEXSPENCE_STORAGE_GCS_CREDENTIALS_JSON` | `""` | Service account key; empty means ADC |
| `storage.gcs.anonymous` | `NEXSPENCE_STORAGE_GCS_ANONYMOUS` | `false` | No credentials (emulators only, with `endpoint`) |

With `storage.default_type: gcs` the server checks these settings at startup,
after `outbound.cloud_auth`, and refuses to start with a message naming the
key: ADC with the provider off or the endpoint's host not listed, an invalid
key (any `type` other than `service_account`, including `external_account`),
or `anonymous` without an `endpoint`. It then lists the bucket once and does
not start if that fails (missing bucket, access denied, no credentials). The
seeded `default` and `docker` stores become `gcs` stores only while they hold
no repositories, assets or bytes; otherwise the server refuses to start rather
than move them. With the Helm chart, set `storage.type=gcs` and
`storage.gcs.*`; the key goes in a Secret, ideally `storage.gcs.existingSecret`,
never in the ConfigMap. `deploy/helm/nexspence/values-examples/gcs-workload-identity.yaml`
is a GKE Workload Identity example.

### Egress

A `gcs` store, and the client that exchanges a service account key for a
token at its `token_uri`, connect through the standard proxy environment
variables (`HTTPS_PROXY`, `NO_PROXY`), like the S3 and Azure stores. The
server-wide `proxy.*` settings apply to the Security Token Service exchange
of workload identity federation (above), not to the store. A store never
follows a redirect, and every request, including the upload URL Google hands
back, is checked against the store's allowed hosts before a token is attached.

### Caveats

- **Backups carry the key.** A backup export includes each blob store's
  configuration, `credentials_json` included. A scheduled backup written to a
  `gcs` store lands under `backups/` in that same bucket, next to the key it
  contains: protect the bucket accordingly, or back up to another store.
- **Bucket settings the store cannot override.** Soft delete keeps deleted
  objects (and bills for them) for its retention window. A retention policy,
  an object hold or a locked bucket makes deletes fail: garbage collection
  reports them as errors and does not subtract them from the store's usage,
  and backup retention cannot remove old backups. Colder storage classes
  (Nearline, Coldline, Archive) charge for early deletion and for reads.
  Writes, lists and composes are Class A operations, billed per request.
  Google allows about one write per second to the same object name; the store
  retries the `429` it gets beyond that.
- **Chunked uploads.** Docker uploads by chunks and other appends keep their
  parts under `_append/` in the bucket until the upload finishes; garbage
  collection removes abandoned ones after its minimum age. A bucket lifecycle
  rule that deletes `_append/` objects older than a few days is a reasonable
  safety net, as long as its age is far above the longest upload.
- **Do not share a bucket between an `s3` store and a `gcs` store.** An `s3`
  store pointed at `storage.googleapis.com` (the S3-compatible XML API) and a
  `gcs` store on the same bucket are treated as the same physical store, so
  garbage collection on either keeps the other's blobs; the same holds for
  any two `gcs` stores on one bucket through any Google host. Use one store
  type per bucket.
- **Never migrate a repository between two stores on the same bucket.** The
  blob store migration copies each blob to the target and then deletes it
  from the source. When both stores point at one bucket (an `s3` store on
  `storage.googleapis.com` and a `gcs` store, two `gcs` stores, or the seeded
  `default` and `docker` stores with `storage.default_type: gcs`), the copy
  lands on the same object and the delete then removes it: the migration
  reports success and the blobs are gone. The same happens today with two
  `s3` stores on one bucket. To move from an `s3` store on Google's XML API to
  a `gcs` store, give the `gcs` store a different bucket and migrate. To keep
  the same bucket, do not migrate: point the repository at the new store
  (`blobStoreId` in the repository update), so that new uploads go there
  while existing assets keep being read through the store they were written
  to, and keep that store until they are gone.
- **Mixed versions (HA and rolling upgrades).** A node without `gcs` support
  cannot open a `gcs` store (`unknown blob store type "gcs"`), and it does not
  know that `credentials_json` is a secret: it serves the whole service
  account key, private key included, to every authenticated user who lists or
  reads blob stores. Create `gcs` stores and set `storage.default_type: gcs`
  only once every node runs a version that has them, and never run older
  nodes next to newer ones while a `gcs` store holds a key.
- **Rollback.** Migration 041 only widens the allowed store types, and an older
  version starts on a database that has it. Before going back to a version
  without `gcs`:
  1. **Remove the keys first.** The older version serves `credentials_json`
     in clear, private key included, to every authenticated user in the blob
     store list, the store detail and its usage, whether or not the down
     migration below has run. Migrate the repositories off the `gcs` stores
     and delete those stores. In every case, revoke or rotate in IAM the
     service account keys that were ever stored: it is the only step that
     also covers a key that cannot be removed, such as the one of the seeded
     `default` and `docker` stores while they are the fallback. Clearing the
     key in place is not a way around this with the default settings: a
     `PUT` with `"credentials_json": ""` turns the store to the server's
     Application Default Credentials, and with
     `outbound.cloud_auth.gcp.enabled: false` the server answers `400` and
     keeps the key. It only works with ADC turned on (and the endpoint's host
     in `outbound.cloud_auth.gcp.allowed_hosts`), or with `"anonymous": true`,
     which leaves the store without credentials. Either way the request must
     resend the store's `bucket` and `endpoint`, because a `PUT` replaces the
     whole config: without `bucket` it fails with `400` and the key stays, and
     without `endpoint` the store moves to `storage.googleapis.com` (with ADC,
     a `400` unless that host is allowed). In HA or a rolling update, do not run
     older nodes next to newer ones while a `gcs` store holds a key: an older
     node exposes the keys that a newer one stored.
  2. With `storage.default_type: gcs`, the older version refuses the setting
     and does not start. Move the repositories of the seeded `default` and
     `docker` stores with the blob store migration to a store on **another**
     bucket (or a local store), never from one seed to the other (they share
     the bucket, see above), then set `default_type` back. With data still in
     those stores there is no simple way back.
  3. Repositories on a `gcs` store answer `500` (`unknown blob store type
     "gcs"`) on the older version, and garbage collection skips the store
     without deleting anything. Migrate them first, to a store on another
     bucket, if they must keep serving.
  4. If an `s3` store and a `gcs` store share a bucket (see above), the older
     version treats them as different stores again and garbage collection on
     one can delete the other's blobs once they pass the minimum age. Remove
     one of them first, after moving its repositories to a store on another
     bucket (not to the other store of the same bucket).
  5. Optionally, run `migrate -d down` with the **current** version, the
     server stopped, before switching images: the older image cannot run that
     down migration (`no current version found`). It keeps existing `gcs`
     rows, but any later insert or update of such a row fails: while one is
     left, usage recomputation (`POST /api/v1/blobstores/recompute-usage`)
     answers `500` for every store, and so does a quota change on that store.
     Delete the `gcs` stores (after migrating their repositories) beforehand.
     Without the down migration, the older version works with migration 041
     applied.
  6. With the Helm chart, set `storage.type` back before `helm rollback`: an
     older chart refuses `storage.type=gcs`.
  7. Objects already in the bucket are left alone, including abandoned
     `_append/` parts. Restoring a backup that has a `gcs` store on an older
     version fails to create that store and carries on with the rest.
