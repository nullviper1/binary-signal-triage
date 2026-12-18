# Running the review service

## Choose a trust boundary

For an individual reviewer, use the installed CLI from a dedicated user account. For one-off checks in a stricter environment, use a read-only container with no network. The API below is for one trusted team on a single host. Use separate service instances, keys and volumes for each client.

```sh
docker compose build
docker run --rm --network none --read-only --cap-drop ALL --memory 768m \
  --pids-limit 32 --security-opt=no-new-privileges \
  binary-signal-triage:0.1.0 signal-triage inspect example.mail
```

The demo intentionally returns 1 for review. For local files, mount only the chosen input read-only. The tool never starts the submitted file. Treat static parsers as code handling untrusted data. Process separation alone cannot contain a compromised parser. Use a disposable VM or separate worker boundary for genuinely hostile inputs. The API and worker share an OS identity and volume. A host administrator can inspect the input. Compose binds to loopback but permits outgoing networking. A customer with an egress prohibition must enforce it at the network layer or run offline.

## Enroll and operate

Use a Python 3.12 virtual environment with the package installed. In a private directory outside your checkout, run the following in a POSIX shell. Keep each private key with its holder. The demo places both roles on one host for convenience. Transport only public keys to the service host. For a Windows installation, use a directory with private NTFS permissions.

```sh
umask 077
signal-triage keygen analyst.key
signal-triage keygen reviewer.key
signal-triage enroll review.db alice analyst.key.pub analyst
signal-triage enroll review.db ops reviewer.key.pub admin
BST_DB="$PWD/review.db" uvicorn triage.api:factory --factory --host 127.0.0.1 --port 8765 \
  --limit-concurrency 8 --no-access-log --no-proxy-headers
```

With the service running, in a second terminal in the same private directory, set `SAMPLE` to the absolute path to `fixtures/example.mail`.

```sh
signal-triage inspect "$SAMPLE" --kind mime --principal alice --key analyst.key
signal-triage audit --principal ops --key reviewer.key
signal-triage revoke alice --principal ops --key reviewer.key
```

For the Compose variant use the following instead of local enrollment and Uvicorn. Set `PRIVATE` to the private key directory and run from the repository root. Change the operator names for each fresh deployment.

```sh
docker compose up -d --build --wait
docker compose cp "$PRIVATE/analyst.key.pub" triage:/tmp/analyst.pub
docker compose cp "$PRIVATE/reviewer.key.pub" triage:/tmp/reviewer.pub
docker compose exec -T --user 0 triage chmod 644 /tmp/analyst.pub /tmp/reviewer.pub
docker compose exec -T triage signal-triage enroll /state/triage.db alice /tmp/analyst.pub analyst
docker compose exec -T triage signal-triage enroll /state/triage.db ops /tmp/reviewer.pub admin
```

If the client already runs the native service, choose a different loopback port with `BST_PORT` and pass `--port` to the CLI. Health is available at `GET /healthz`. The schema is available at `GET /openapi.json`. Keep the listener inaccessible to untrusted callers. For a remote team, terminate authenticated TLS, enforce request rates, client separation, identity lifecycle and connection timeouts at a customer gateway. The bundled client accepts only loopback. No enterprise SSO, horizontal coordination or multi-tenant deployment is included.

## Wire contract

1. POST `/v1/challenges` with JSON containing `principal`. A 32-byte random challenge expires after 30 seconds. Up to 64 live challenges per enrolled account. Unknown identities receive an unusable random value.
2. Sign the ASCII JSON array `["bst/v1",principal,nonce,scope,target]` without spaces using Ed25519. The target for inspection is lowercase hex SHA-256 over the ASCII kind, one zero byte and the exact file bytes. For audit it is `latest`. For revocation it is the account name. POST `/v1/grants` with those four named fields and a standard base64 `signature`. One attempt consumes the nonce for a matching identity.
3. Attach the returned opaque token as a Bearer credential to a single matching operation within 60 seconds. Analysts use POST `/v1/inspect?kind=mime` with an octet-stream body and explicit Content-Length. Admins use GET `/v1/audit` or POST `/v1/revoke` with a target principal. No chunked requests. Every grant check revalidates account state. Consumption and revocation run in serialized SQLite transactions. Revoking an identity does not cancel already admitted work.
4. On 403 discard the grant and review identity state before requesting a new challenge. A mismatch consumes the grant. A 411 requires a content length, 413 means too large, 415 means wrong media type and 422 means invalid input. A 503 requires checking database access and available disk. Never retry indefinitely.

## Monitor and recover

- Watch denial rates, abstentions by reason, queue time, worker exits, p95, disk space and time synchronization. The health check verifies SQLite reachability. It does not exercise every parser. Periodically inspect the demo file and verify an expected review. An authorization event without a result may indicate an interrupted review. Investigate before resubmission.
- Audit stores sequence, UTC epoch, operator ID, event and outcome. It stores no file bodies, raw bearer values or source strings. SQLite stores hashed grants and target references temporarily. Expired records are removed at the next challenge. The audit endpoint returns only the latest 100 events. Events remain on disk until an operator archives or deletes the database. Set a retention period, disk alert and volume encryption policy before a pilot. SQLite logs are editable by a host administrator.
- Rotate keys by enrolling a new operator ID and revoking the previous one. Keep a separate recovery administrator. Database access is itself an enrollment privilege. Revoke compromised keys before reopening traffic.
- For backup, drain traffic and use the SQLite backup API to a protected file. Record the schema version and last sequence. Test integrity on a separate host. Before restoring, keep traffic closed, discard outstanding challenges and grants, reconcile all subsequent revocations against an independently maintained list, then run the signed demonstration. A stale backup may restore old permissions. The API refuses unknown schema versions.
- Roll back to a known image digest and compatible database backup together. Never share a SQLite volume across hosts. To remove the service run `docker compose down` and retain the volume until the owner's retention process authorizes disposal. Uninstall the standalone CLI with `pipx uninstall binary-signal-triage`. Remove any separate model service according to its own runbook.

## Disposable verification

Use a unique project name. The smoke script enrolls generated, disposable identities and restarts only the named test container. It checks durable revocation and audit with a fresh client after restart.

```sh
export COMPOSE_PROJECT_NAME=bst-check-demo BST_PORT=18765
docker compose up -d --build --wait
python -m scripts.smoke
docker compose down
```
