# Warpgate fork rebuilds

`zyno/consolidated` is the source for the internal AMD64 image. Keep each fork
change on a focused branch based on the corresponding upstream release.
`zyno/v0.32.0/consolidated` records the reviewed v0.32.0 integration. Compare
it with the source commit selected by Flux when preparing the next release.
Carry forward any applicable differences from that deployed source.

## Feature branches

Use the `zyno/v0.32.0/` prefix for these v0.32.0 branches. When updating to a
new upstream release, port the behavior and tests to branches based on the new
tag, then merge those branches into the new consolidated integration.

| Branch suffix | Behavior to retain |
| --- | --- |
| `active-ticket-grants` | Resolve active grants from approved tickets. |
| `admin-user-api-tokens` | Let authorized administrators list, issue and revoke user API tokens. Enroll local automation while password sign-in is disabled. |
| `database-active-ticket-grants` | Honor active grants for MySQL and PostgreSQL. |
| `fork-database-upgrade` | Preserve migration identities and normalize existing SSH public keys without recreating credentials. |
| `fork-image-publisher` | Publish the internal AMD64 image from `zyno/consolidated`. |
| `kubernetes-active-ticket-grants` | Check active grants on Kubernetes requests. |
| `kubernetes-ephemeral-client-certificates` | Mint short-lived certificates for the upstream identity configured on the Kubernetes target. |
| `kubernetes-oidc-sso-policy` | Enforce the configured Kubernetes SSO credential policy, including separation between OIDC and API tokens. |
| `ssh-active-ticket-grants` | Honor active grants for SSH users using their registered keys. |

## Rebuild and verify

1. Fetch the upstream release tag and verify the feature merge against it.
   Recheck the deployed fork-specific changes and maintain the publisher
   workflow at `.github/workflows/zyno-consolidated-image.yml`.
2. Regenerate the OpenAPI schema and clients when API contracts change.
   Run the affected protocol, credential and migration checks.
3. Rehearse upgrades against restored PostgreSQL and SQLite state. Verify
   local token creation and revocation, human SSO, standing Kubernetes reads,
   and ticket denial, approval, activation and expiry.
4. Publish from `zyno/consolidated`. Record the source SHA and immutable image
   digest. Verify the staged image and the gateway flows before promoting the
   same image to production and Atlanta in Flux.

The [engineering handbook](https://docs.zyno.dev/infrastructure/services/warpgate-fork)
owns regional deployment, state, and acceptance procedures.
