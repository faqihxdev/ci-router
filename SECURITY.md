# Security policy

Use [GitHub Private Vulnerability Reporting](https://github.com/faqihxdev/ci-router/security/advisories/new) on `faqihxdev/ci-router`. Under **Security**, choose **Report a vulnerability**. Keep the report private. Include the commit or release, operating system, impact and steps to reproduce with dummy data. Redact credentials, private repository names and logs.

Reports in scope include broker authentication and authorization, GitHub webhook HMAC verification, deploy secret encryption and masking, and worker isolation across jobs, repositories and the host.

## For operators

- Bind the broker to loopback, enable `requireAdminAuth` and use TLS. Never expose unauthenticated `/api/*`. Check that a direct request to `/api/snapshot` without credentials returns HTTP 401.
- Never commit `broker.json`, `worker.json`, `secrets.key`, `*.pem`, tokens or environment files. Restrict access to the relevant service account and back up the encryption key separately.
- Run only trusted private repositories. Jobs execute as the worker account and can access files readable by that account. Use separate machines or VMs for distinct trust boundaries.

See the [deployment guide](docs/deployment.md) for service accounts and proxy settings.
