import { defineRailway, project, service, volume } from "railway/iac";

// Replaces railway.toml (Railway stopped reading Config as Code on 2026-12-01).
// This repository manages only its own resources in the environment.
// See https://docs.railway.com/infrastructure-as-code#multi-repo-projects
export const partial = "steepd";

export default defineRailway(() => {
  // The existing data volume. Declared here so IaC keeps it attached at /data;
  // leaving it out would detach it from the service.
  const data = volume("steepd-volume", {
    sizeMB: 5000,
    region: "us-west2",
    alerts: { usage: { "80": {}, "95": {}, "100": {} } },
  });

  const steepd = service("steepd", {
    build: { builder: "DOCKERFILE", dockerfilePath: "Dockerfile" },
    // Restart on failure, up to 3 times. ON_FAILURE is Railway's default
    // policy type, and Railway stores it as null, so only the retries are set.
    deploy: { restartPolicyMaxRetries: 3 },
    healthcheck: "/healthz",
    healthcheckTimeout: 120,
    replicas: { "us-west2": 1 },
    domains: ["steepd.app"],
    volumeMounts: { "/data": data },
  });

  return project("steepd", {
    variables: { managed: false },
    resources: [data, steepd],
  });
});
