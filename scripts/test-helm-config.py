#!/usr/bin/env python3
"""The chart must expose the request rate limit, a generic extraEnv,
outbound.cloud_auth.gcp and the gcs storage settings.

Two gaps made the limit unusable from a chart install (#721):

- `auth.rate_limit_enabled`, `auth.rate_limit_rps` and `auth.rate_limit_burst`
  had no value, so an operator who needed a different limit had to mount a
  complete /app/config.yaml through extraVolumes — which collides with the
  file the chart mounts for `config.docker.subdomainConnector.aliases`.
- There was no way to pass an environment variable the chart does not model.

The env names are checked against internal/config/config.go by
scripts/check-helm-env.py; this script checks that the values actually reach
the rendered ConfigMap and Deployment.
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHART = ROOT / "deploy" / "helm" / "nexspence"


def render(*args: str) -> str:
    out = subprocess.run(
        ["helm", "template", "check", str(CHART), *args],
        capture_output=True, text=True,
    )
    if out.returncode != 0:
        print(out.stderr, file=sys.stderr)
        sys.exit(f"helm template failed with arguments {args}")
    return out.stdout


def expect(text: str, needle: str, what: str) -> None:
    if needle not in text:
        print(f"missing from the rendered chart: {needle} ({what})", file=sys.stderr)
        sys.exit(1)


def expect_absent(text: str, needle: str, what: str) -> None:
    if needle in text:
        print(f"unexpected in the rendered chart: {needle} ({what})", file=sys.stderr)
        sys.exit(1)


def main() -> int:
    # The defaults have to match the application defaults
    # (internal/config/config.go): a chart that pins a different number would
    # silently change the behaviour of every install.
    default = render()
    expect(default, 'NEXSPENCE_AUTH_RATE_LIMIT_ENABLED: "true"', "rate limit enabled by default")
    expect(default, 'NEXSPENCE_AUTH_RATE_LIMIT_RPS: "50"', "default rate limit rps")
    expect(default, 'NEXSPENCE_AUTH_RATE_LIMIT_BURST: "100"', "default rate limit burst")

    # An operator's own values have to reach the ConfigMap the Deployment
    # reads with envFrom.
    configured = render(
        "--set", "config.rateLimitEnabled=false",
        "--set", "config.rateLimitRps=7",
        "--set", "config.rateLimitBurst=9",
    )
    expect(configured, 'NEXSPENCE_AUTH_RATE_LIMIT_ENABLED: "false"', "rate limit disabled")
    expect(configured, 'NEXSPENCE_AUTH_RATE_LIMIT_RPS: "7"', "configured rps")
    expect(configured, 'NEXSPENCE_AUTH_RATE_LIMIT_BURST: "9"', "configured burst")

    # extraEnv reaches the container as a plain environment variable.
    extra = render(
        "--set", "extraEnv[0].name=NEXSPENCE_LOG_LEVEL",
        "--set", "extraEnv[0].value=debug",
    )
    expect(extra, "name: NEXSPENCE_LOG_LEVEL", "extraEnv name")
    expect(extra, "value: debug", "extraEnv value")

    # outbound.cloud_auth.gcp is only emitted when set, so a default install
    # keeps the server's defaults (provider off, ["*.pkg.dev"]).
    gcp_env = "NEXSPENCE_OUTBOUND_CLOUD_AUTH_GCP_"
    expect_absent(default, gcp_env, "cloud auth left to the server defaults")
    gcp = render(
        "--set", "config.outbound.cloudAuth.gcp.enabled=true",
        "--set", "config.outbound.cloudAuth.gcp.allowedHosts={europe-west1-docker.pkg.dev,*.googleapis.com}",
    )
    expect(gcp, gcp_env + 'ENABLED: "true"', "cloud auth enabled")
    expect(gcp, gcp_env + 'ALLOWED_HOSTS: "europe-west1-docker.pkg.dev,*.googleapis.com"',
           "cloud auth allowed hosts, comma-separated")
    enabled_only = render("--set", "config.outbound.cloudAuth.gcp.enabled=true")
    expect(enabled_only, gcp_env + 'ENABLED: "true"', "cloud auth enabled")
    expect_absent(enabled_only, gcp_env + "ALLOWED_HOSTS",
                  "an empty allowedHosts keeps the server default")

    check_gcs_storage()

    print("chart exposes the rate limit, extraEnv, outbound.cloud_auth.gcp and gcs storage")
    return 0


def documents(text: str, kind: str) -> str:
    """The rendered manifests of one kind, joined."""
    return "\n---\n".join(
        d for d in text.split("\n---\n") if f"\nkind: {kind}\n" in "\n" + d + "\n"
    )


def check_gcs_storage() -> None:
    # storage.type=gcs sends bucket, endpoint and anonymous through the
    # ConfigMap. The service account key is a credential: it goes to the
    # chart's Secret, or comes from an existing Secret by secretKeyRef, and
    # never into the ConfigMap. Without a key the store uses the pod's
    # Application Default Credentials, so the env name is left out entirely.
    gcs_env = "NEXSPENCE_STORAGE_GCS_"
    key_env = gcs_env + "CREDENTIALS_JSON"
    marker = "t50-chart-key-mark"

    adc = render("--set", "storage.type=gcs", "--set", "storage.gcs.bucket=b")
    adc_config = documents(adc, "ConfigMap")
    expect(adc_config, 'NEXSPENCE_STORAGE_DEFAULT_TYPE: "gcs"', "gcs default store")
    expect(adc_config, gcs_env + 'BUCKET: "b"', "gcs bucket")
    expect(adc_config, gcs_env + 'ENDPOINT: ""', "gcs endpoint left to the public one")
    expect(adc_config, gcs_env + 'ANONYMOUS: "false"', "gcs anonymous off by default")
    expect_absent(adc, key_env, "no key means Application Default Credentials")

    emulator = render(
        "--set", "storage.type=gcs", "--set", "storage.gcs.bucket=b",
        "--set", "storage.gcs.endpoint=http://fake-gcs:4443",
        "--set", "storage.gcs.anonymous=true",
    )
    expect(documents(emulator, "ConfigMap"), gcs_env + 'ENDPOINT: "http://fake-gcs:4443"', "gcs endpoint")
    expect(documents(emulator, "ConfigMap"), gcs_env + 'ANONYMOUS: "true"', "gcs anonymous")

    inline = render(
        "--set", "storage.type=gcs", "--set", "storage.gcs.bucket=b",
        "--set-string", "storage.gcs.credentialsJson=" + marker,
    )
    expect(documents(inline, "Secret"), key_env + f': "{marker}"', "gcs key in the chart Secret")
    expect_absent(documents(inline, "ConfigMap"), marker, "gcs key kept out of the ConfigMap")
    expect_absent(documents(inline, "ConfigMap"), key_env, "gcs key kept out of the ConfigMap")

    # A key file passed with --set-file keeps its quotes, backslashes and
    # newlines once YAML reads the quoted value back.
    key_json = '{\n  "type": "service_account",\n  "private_key": "line-1\\nline-2\\n"\n}\n'
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        f.write(key_json)
    try:
        from_file = render(
            "--set", "storage.type=gcs", "--set", "storage.gcs.bucket=b",
            "--set-file", "storage.gcs.credentialsJson=" + f.name,
        )
    finally:
        os.unlink(f.name)
    expect(documents(from_file, "Secret"), key_env + ": " + json.dumps(key_json),
           "gcs key file quoted for YAML")

    existing = render(
        "--set", "storage.type=gcs", "--set", "storage.gcs.bucket=b",
        "--set", "storage.gcs.existingSecret=gcs-key",
        "--set-string", "storage.gcs.credentialsJson=" + marker,
    )
    deployment = documents(existing, "Deployment")
    expect(deployment, "- name: " + key_env, "gcs key from an existing Secret")
    expect(deployment, "name: gcs-key\n                  key: credentials.json",
           "gcs key read by secretKeyRef with the default key")
    expect_absent(documents(existing, "Secret"), key_env, "existingSecret wins over the inline key")
    expect_absent(existing, marker, "existingSecret wins over the inline key")
    custom_key = render(
        "--set", "storage.type=gcs", "--set", "storage.gcs.bucket=b",
        "--set", "storage.gcs.existingSecret=gcs-key",
        "--set", "storage.gcs.existingSecretKey=sa.json",
    )
    expect(documents(custom_key, "Deployment"), "name: gcs-key\n                  key: sa.json",
           "gcs key read by secretKeyRef with the configured key")

    # The other storage types never see a gcs setting.
    for other in (render(), render("--set", "storage.type=s3", "--set", "storage.s3.bucket=b")):
        expect_absent(other, gcs_env, "gcs settings only with storage.type=gcs")


if __name__ == "__main__":
    sys.exit(main())
