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
