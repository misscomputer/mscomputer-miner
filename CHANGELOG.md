# Changelog

## v0.4.1

Recommended update.

- Deploy: the axon now returns the agent's actual refusal status and code
  instead of HTTP 500. An unreachable agent answers 502.
- Logging: long error tracebacks keep their final frames, and the exception
  type and message are logged as separate fields.

## v0.4.0

Required update; older versions will be phased out.

- Qualification: support for the next version of the qualification checks.
- Axon hardening: stricter handling of incoming requests, with per-source
  limits.
- Optional axon firewall (default off): set `MC_AXON_ALLOW_CIDRS` in
  `miner.env` and run `install.sh enable` to accept axon traffic only from
  the listed CIDRs (loopback is always allowed; the direct-files port stays
  open). Only use it if you know every validator and edge address; empty it
  and run `enable` again to remove it.
- Sandbox and receipt fixes: reliability and security fixes for customer
  sandboxes and response receipts.
- Neuron: safer startup checks before reporting ready.
- Installer: every installed component (agent, observer, ops helper, axon
  wheel, Python lock) is verified against the signed release digests;
  upgrades name the release with `MC_INSTALL_REF` and
  `MC_INSTALL_SHA256SUMS`. `miner.env` owner and mode are checked. Builds
  use Go 1.24.11.

## v0.3.0

- Docker-capable sandboxes come with nested Docker address pools preset, so
  projects with many networks (for example large compose files) start
  without restarting the inner engine. An image's own
  `/etc/docker/daemon.json` is never replaced.
- New sandbox op `lease_usage`: reports a running sandbox's host-side CPU,
  peak memory, disk and network use. Informational only.
- New sandbox op `network_set`: changes a running `allowlist` sandbox's
  egress policy in place.
- Image prefetch (`sandbox-image-prefetch-v1`): the agent accepts signed,
  digest-pinned prefetch requests and pulls the image into its warm image
  cache ahead of use, through the same checks as a create.

## v0.2.1

- Sandboxes now report ready only after network rules are active. An
  `allowlist` sandbox's create returns only once the agent has read its
  rules back from the kernel (its MAC paired with every allowlist CIDR and
  resolver in `allow_dsts`, in the egress tables it loaded). A miss is
  refilled and checked again for about 10 s; then the sandbox is removed and
  the create fails as `egress_firewall_unavailable`, instead of reporting
  ready before its rules are in place.

## v0.2.0

- First public release.
