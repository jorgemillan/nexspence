# Docker / OCI guide — images, charts, signatures

Nexspence speaks the OCI Distribution v2 protocol, so one repository serves
container images, Helm charts pushed with `helm push oci://`, ORAS artifacts and
cosign signatures — with the Referrers API to find the signatures, SBOMs and
attestations attached to a manifest.

Assumes a fresh instance on `http://localhost:8081`.

## 1. Where the registry lives

**The registry is served by the same HTTP server as the web UI — there is no
separate registry port.** Everything a Docker-family client needs is under
`/v2/` on the port you already use for the UI.

Two path shapes are accepted:

| Path | Use it for |
|---|---|
| `/v2/<repository>/…` | Docker, Helm, ORAS, cosign — clients that build the OCI path themselves |
| `/v2/repository/<repository>/…` | scripts that want the repository prefix spelled out |

A Docker client does the translation itself, so you never type the path — you
type the image reference:

```
localhost:8081/<repository>/<image>:<tag>
```

```bash
docker push localhost:8081/docker-dev/myapp:1.0.0
# → PUT /v2/docker-dev/myapp/manifests/1.0.0
```

> Older documentation for this project described a dedicated registry port
> (`5000` natively, `5001` under Docker Compose). No such listener exists —
> the server binds a single port. If you carried that port over from an older
> setup, drop it.

The registry endpoint itself answers the Distribution Spec version check:

```bash
curl -i http://localhost:8081/v2/
# HTTP/1.1 401 Unauthorized
# WWW-Authenticate: Bearer realm="http://localhost:8081/v2/token",service="nexspence-registry"
```

A `401` with that challenge is the **correct** answer, not a misconfiguration:
the ping always challenges so that a client picks the Bearer flow and sends its
credentials. A client that follows the challenge gets its token and continues.

## 2. Create the repositories

```bash
BASE_URL=http://localhost:8081 ./scripts/create-docker-repos.sh
```

That script creates the three repositories this guide uses — `docker-dev`
(hosted), `docker-proxy` (proxy) and `docker-common` (group).

By hand, with the v1-compatible API:

```bash
BLOB_STORE_ID=$(curl -s -u admin:admin123 \
  http://localhost:8081/service/rest/v1/blobstores/default \
  | sed -n 's/.*"id":"\([^"]*\)".*/\1/p')

# hosted — your own images
curl -u admin:admin123 -X POST \
  http://localhost:8081/service/rest/v1/repositories/docker/hosted \
  -H "Content-Type: application/json" \
  -d "{
    \"name\": \"docker-dev\",
    \"online\": true,
    \"allowAnonymous\": false,
    \"description\": \"Internal images\",
    \"blobStoreId\": \"${BLOB_STORE_ID}\"
  }"

# proxy in front of Docker Hub
curl -u admin:admin123 -X POST \
  http://localhost:8081/service/rest/v1/repositories/docker/proxy \
  -H "Content-Type: application/json" \
  -d "{
    \"name\": \"docker-proxy\",
    \"online\": true,
    \"allowAnonymous\": true,
    \"description\": \"Proxy to Docker Hub\",
    \"blobStoreId\": \"${BLOB_STORE_ID}\",
    \"proxyConfig\": { \"remote_url\": \"https://registry-1.docker.io\" }
  }"

# group
curl -u admin:admin123 -X POST \
  http://localhost:8081/service/rest/v1/repositories/docker/group \
  -H "Content-Type: application/json" \
  -d "{
    \"name\": \"docker-common\",
    \"online\": true,
    \"allowAnonymous\": true,
    \"description\": \"Group of hosted and proxy\",
    \"formatConfig\": { \"member_names\": [\"docker-dev\", \"docker-proxy\"] }
  }"
```

Image paths:

```
localhost:8081/<repository-name>/<image>:<tag>
```

## 3. Plain HTTP and `insecure-registries`

Docker refuses plain-HTTP registries unless they are listed as insecure — but
the daemon's default allowlist already covers loopback: `127.0.0.0/8` and
`::1/128` are insecure by default. So `localhost:8081` and `127.0.0.1:8081`
work with no daemon configuration at all.

Only a host on a real network needs the entry:

```json
// /etc/docker/daemon.json
{
  "insecure-registries": ["registry.internal.example.com:8081"]
}
```

```bash
sudo systemctl restart docker
```

Then log in:

```bash
docker login localhost:8081 -u admin -p admin123
```

> Put the **host and port** in `insecure-registries`, exactly as the client
> spells them. `localhost:8081` and `localhost` are different entries, and an
> entry without the port does not cover a non-default port.

## 4. Push and pull

```bash
# tag for the hosted repository
docker tag myapp:1.0.0 localhost:8081/docker-dev/myapp:1.0.0

# push
docker push localhost:8081/docker-dev/myapp:1.0.0

# pull through the proxy
docker pull localhost:8081/docker-proxy/nginx:latest

# pull your own image back
docker pull localhost:8081/docker-dev/myapp:1.0.0
```

### Official images and the `library/` namespace

Docker Hub keeps official images under `library/`. A client that pulls `nginx`
from `docker.io` asks for `docker.io/library/nginx` — the client normalises, the
registry does not, and a naive proxy forwards the short name and gets
`401 insufficient_scope` back.

Nexspence applies the same fix Docker does: the short name is tried first, and
the `library/` form is used when the upstream does not know the short one. So
`docker pull localhost:8081/docker-proxy/nginx:latest` works.

### A path in `remote_url`

A path at the end of a proxy's `remote_url` means one of two things, and the
URL alone does not say which:

- **The registry is served under the path.** Artifactory's path method
  (`https://artifactory.example.com/artifactory/api/docker/docker-remote`),
  Nexus (`https://nexus.example.com/repository/docker-hosted`), another
  Nexspence, or nginx in front of a registry answer the whole API at
  `<remote_url>/v2/...`. This is how `remote_url` has always been read, and
  these proxies keep working as before.
- **The path is the start of the image name.** Google Artifact Registry is a
  registry at the host root whose image names start with the project and the
  repository: `europe-docker.pkg.dev/my-project/my-repo/app` is the image
  `my-project/my-repo/app` at `https://europe-docker.pkg.dev`.

So a proxy of an Artifact Registry repository can point at it and be pulled
with short names:

```bash
curl -u admin:admin123 -X POST \
  http://localhost:8081/service/rest/v1/repositories/docker/proxy \
  -H "Content-Type: application/json" \
  -d "{
    \"name\": \"gar-proxy\",
    \"online\": true,
    \"allowAnonymous\": false,
    \"blobStoreId\": \"${BLOB_STORE_ID}\",
    \"proxyConfig\": { \"remote_url\": \"https://REGION-docker.pkg.dev/PROJECT/REPO\" }
  }"

# pulls REGION-docker.pkg.dev/PROJECT/REPO/app:1.0
docker pull localhost:8081/gar-proxy/app:1.0
```

A proxy of the host alone (`remote_url` `https://REGION-docker.pkg.dev`) still
works as well, with the long name:
`docker pull localhost:8081/gar-host/PROJECT/REPO/app:1.0`.

**How the proxy tells the two apart.** The first request that has to go to the
upstream — never one served from the cache — first asks `<remote_url>/v2/`. That
request follows redirects like any request of the proxy, and the proxy's
credential only goes to the `remote_url` host. A registry's answer there (`200`
or `401` with `Docker-Distribution-API-Version`, a `Bearer` or `Basic`
challenge, or a `200` that is not a web page) means the path is in front of the
API. Anything else — a `404`, a `403`, or a redirect to a web page, which is what
Artifact Registry answers — means the path is the start of the image name, and
the proxy asks for `<host>/v2/PROJECT/REPO/<image>/...`.

That second reading is **provisional** until a manifest is served that way:

- Each request first goes out as before, with the path in front of `/v2/`. Only
  when that does not serve it does it go out once more with the path as the
  start of the image name, and that second request has 5 seconds to answer.
  A manifest served the first way settles the proxy on the path in front; one
  served the second way confirms the image-name reading, and from then on each
  request goes out once, that way.
- An upstream that serves its images under the path but does not answer
  `<remote_url>/v2/` like a registry (a reverse proxy that only forwards image
  paths, say) costs only the probe: its first manifest is served as before and
  settles the path in front.
- Until a manifest confirms it, an Artifact Registry proxy pays the request as
  before (the redirect to a Cloud console page) ahead of each request in the
  image-name form. Blobs and referrers never confirm the reading, so after a
  restart a proxy whose manifests are cached keeps paying it until the next
  manifest that is not cached.
- When neither way serves the request, the client gets the registry's own
  answer — for Artifact Registry, its `404 MANIFEST_UNKNOWN` — never the web
  page, and no web page is cached as a layer. When both answer alike, or the
  second gets no answer in its 5 seconds, the client gets the first answer, as
  before.

What the proxy learns is kept in memory, per `remote_url` and per process:

- There is one probe per `remote_url`. Repositories with the same `remote_url`
  share the answer, and changing a repository's credentials does not probe
  again.
- Changing `remote_url` probes again on the next request, without a restart.
- A restart forgets it, and each node of a cluster finds out on its own.
- A probe that gets no answer (a network error, a `5xx`, a `429`, or nothing in
  10 seconds) decides nothing: that request uses the path in front, as before,
  and the next probe waits 30 seconds.

A `remote_url` without a path, or whose path has a `.` or `..` segment, a query
or a fragment, is never probed and works exactly as before. A Docker Hub proxy
with a path does not apply the `library/` fallback to the image-name form.

Each detection, confirmation and settlement is logged, and so are the first
request that goes out in the image-name form after the request as before and
the first one of those that gets no answer in its 5 seconds, once per
`remote_url`. Each line carries the repository, scheme, host, path, mode and
HTTP status — never the credential.

## 5. The `docker` and `oci` format labels

One implementation, two labels:

- `docker` — container images
- `oci` — Helm charts pushed with `helm push oci://`, ORAS artifacts, cosign
  signatures, SBOMs

A repository created with the `oci` label accepts everything the `docker` label
does, plus the artifact types. Use `docker` for images and `oci` when the
repository also holds charts or signed artifacts.

## 6. Helm charts over OCI

Helm refuses plain-HTTP registries unless you say so, and it has no loopback
allowlist — `--plain-http` is required for every Helm command that talks to an
HTTP registry:

```bash
helm registry login localhost:8081 -u admin -p admin123 --plain-http

helm push mychart-1.0.0.tgz oci://localhost:8081/docker-dev --plain-http
helm pull oci://localhost:8081/docker-dev/mychart --version 1.0.0 --plain-http
```

> `helm registry login` and `helm push`/`helm pull` need the flag separately.
> A login that worked does not make the following push work without it.

## 7. Signatures, SBOMs and attestations

Push a cosign signature and it lands next to the image, discoverable through the
Referrers API:

```bash
cosign sign --key cosign.key \
  localhost:8081/docker-dev/myapp:1.0.0
```

```bash
# what is attached to this manifest?
curl -u admin:admin123 \
  "http://localhost:8081/v2/docker-dev/myapp/referrers/sha256:<digest>"

# only signatures
curl -u admin:admin123 \
  "http://localhost:8081/v2/docker-dev/myapp/referrers/sha256:<digest>?artifactType=application/vnd.dev.cosign.simplesigning.v1+json"
```

The Referrers API answers with `artifactType` filtering, so a client can ask
for exactly the artifact type it understands instead of parsing the whole list.

Cross-repository blob mounts are supported: a blob already present in another
repository can be mounted instead of uploaded again, and the access check against
the source repository is performed first.

## 8. Anonymous access

The Docker registry implements the token flow that the Docker client expects:
`/v2/token` issues an anonymous bearer token for credential-less pulls, and the
per-repository RBAC decides whether the pull is allowed. With
`"allowAnonymous": true` on the repository, pulls work without `docker login`;
pushes never do.

A hosted repository with `"allowAnonymous": false` answers an anonymous pull
with `401`, not `403` — the client has no credentials at all, so it is asked to
authenticate rather than told it may not.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Error response from daemon: Get "https://localhost:8081/v2/": http: server gave HTTP response to HTTPS client` | Plain HTTP registry on a non-loopback host | Add the host:port to `insecure-registries` and restart Docker — loopback needs no entry |
| `connection refused` on `localhost:5001` | An older port mapping | There is no separate registry port; use the web port |
| `unauthorized: authentication required` | Push without credentials, or the user lacks write access | `docker login`, and grant the write privilege on that repository |
| `403 Forbidden` on pull | Anonymous access disabled and no credentials were sent | `docker login`, or enable `allowAnonymous` for read-only use |
| `405 Method Not Allowed` | Pushing into a proxy repository | Proxy repositories are read-only |
| `401 insufficient_scope` from the upstream | Official image short name not resolved | Use the `library/` form, or rely on the built-in fallback |
| `manifest unknown` from a proxy with a path in `remote_url` | The image is not where either reading of the path puts it, the probe got no answer, or the image-name form got no answer in its 5 seconds | Check the proxy's log lines for the detected mode; see "A path in `remote_url`" in section 4 |
| `blob unknown` on push | The blob was never uploaded | Let the client complete the upload session; do not reuse an expired upload URL |
| `429 Too Many Requests` | The rate limit is per client address | See the rate-limit settings in `config.yaml.example` |
| Helm push fails with `401` | `helm registry login` was not run, or used a different host | Log in to the exact host and port you push to |
| Helm fails with a TLS or scheme error | Helm insists on HTTPS by default | Add `--plain-http` to `registry login`, `push` and `pull` |

## Related

- [Docker subdomain connector](../docker-subdomain-connector.md) — serve images without the port and the `/repository/` prefix
- [Image scanning](../scanning.md)
- [RBAC and content selectors](../security-rbac.md)
- [GitHub Actions guide](github-actions.md)
- [API specification](../api-spec.yaml)
