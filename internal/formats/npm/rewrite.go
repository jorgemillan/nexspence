package npm

import (
	"encoding/json"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/nexspence-oss/nexspence/internal/formats/repoproxy"
)

// RewritePackument rewrites every versions.*.dist.tarball URL in an npm
// packument to point at this proxy (#98). Upstream registries embed absolute
// URLs to themselves; served verbatim they make npm download tarballs directly
// from upstream, bypassing the proxy cache. localBase is the proxy repo base
// (e.g. "http://host/repository/npm-proxy"); the tarball's upstream path
// ("/<pkg>/-/<file>.tgz", scoped packages included) is preserved.
//
// Malformed bodies are returned unchanged — serving upstream bytes verbatim
// is strictly better than serving nothing.
//
// It is RewritePackumentForRemote for a remote_url without a path prefix.
func RewritePackument(body []byte, localBase string) []byte {
	return RewritePackumentForRemote(body, localBase, "")
}

// RewritePackumentForRemote is RewritePackument for a proxy of remoteURL. A
// registry served under a path prefix — Artifact Registry's
// https://REGION-npm.pkg.dev/PROJECT/REPO — advertises its tarballs under that
// prefix, and the proxy forwards a tarball path through remote_url, which
// already ends in it. So a tarball on remote_url's host and under its path
// loses that path: the proxy URL is localBase plus the rest, and the upstream
// sees its prefix once. Any other tarball keeps its whole path, as with
// RewritePackument. A remoteURL without a path, or one that does not parse,
// rewrites exactly like RewritePackument.
func RewritePackumentForRemote(body []byte, localBase, remoteURL string) []byte {
	var remote *url.URL
	if remoteURL != "" {
		if u, err := url.Parse(remoteURL); err == nil {
			remote = u
		}
	}

	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return body
	}

	versions, ok := doc["versions"].(map[string]any)
	if !ok {
		return body
	}
	changed := false
	for _, v := range versions {
		ver, ok := v.(map[string]any)
		if !ok {
			continue
		}
		dist, ok := ver["dist"].(map[string]any)
		if !ok {
			continue
		}
		tb, ok := dist["tarball"].(string)
		if !ok || tb == "" {
			continue
		}
		u, err := url.Parse(tb)
		if err != nil || u.Path == "" {
			continue
		}
		if rel, ok := tarballUnderRemote(u, remote); ok {
			dist["tarball"] = localBase + "/" + rel
		} else {
			dist["tarball"] = localBase + u.Path
		}
		changed = true
	}
	if !changed {
		return body
	}

	out, err := json.Marshal(doc)
	if err != nil {
		return body
	}
	return out
}

// tarballUnderRemote reports whether tarball sits on remote's host and under
// its path prefix, a whole segment at a time, and returns the path below the
// prefix. The host match is helm's sameUpstreamHost: case and default port do
// not count, the scheme does not either — the tarball is fetched through
// remote_url, so an http URL on an https remote stays on TLS. A remote with no
// path, a relative tarball (no host to match), a tarball that is the prefix
// itself, and a path with a ".." segment do not qualify: they keep the whole
// path, as they always did.
func tarballUnderRemote(tarball, remote *url.URL) (rel string, ok bool) {
	if remote == nil || tarball.Host == "" {
		return "", false
	}
	prefix := path.Clean("/" + strings.Trim(remote.Path, "/"))
	if prefix == "/" {
		return "", false
	}
	if repoproxy.NormalizedHost(tarball, remote.Scheme) != repoproxy.NormalizedHost(remote, tarball.Scheme) {
		return "", false
	}
	if slices.Contains(strings.Split(tarball.Path, "/"), "..") {
		return "", false
	}
	rel, ok = strings.CutPrefix(path.Clean("/"+strings.TrimPrefix(tarball.Path, "/")), prefix+"/")
	if !ok || rel == "" {
		return "", false
	}
	return rel, true
}
