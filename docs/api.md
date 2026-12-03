# Session integration API

Use `client/api.py` or HTTP/1.1 JSON requests to the remote helper's loopback endpoint. Bearer tokens contain 256 bits of randomness. The owner token can approve operations; the launcher token can request operations, report errors, and drive sessions. Invalid authentication returns 401. Rejected operations return 409 with an `error` string.

Transport must be authenticated and encrypted between computers. The helper's HTTP listener itself is loopback only. The Python client refuses non-loopback plain HTTP, environment proxies, and redirects, and uses normal HTTPS certificate verification. The helper rejects browser Origin headers and non-loopback Host headers. A remote HTTPS proxy must rewrite Host when connecting to the loopback backend.

## Submit a tool launch

```python
from client.api import Client

client = Client("http://127.0.0.1:43187", "/private/path/launcher.token")
request = client.submit(
    executable="/absolute/path/to/tool",
    args=["argument with spaces", ""],
    cwd="/absolute/workspace",
    env={"PATH": "/usr/bin:/bin"},
    tty=False,
    argv0="tool",
    context={"launcherPID": 1234},
)
```

This calls `POST /v1/requests`. The helper resolves the executable and cwd, hashes the executable, captures signing information, and freezes the normalized specification. The response has an `id`, `fingerprint`, `spec`, and `state`. Arguments are a JSON array, never a shell command string. The supplied environment replaces the child's environment. The CLI sends the session service's full environment.

A launcher can supply a fresh UUID in `submissionID` when submitting a request. After an interrupted response, `GET /v1/requests?submissionID=<uuid>` can recover the accepted request while it remains in history. A well-formed ID with no matching request returns HTTP 409 with the message `Unknown submission`. The helper assigns its own request ID and rejects a repeated submission ID while that request is retained. The lookup uses the same role restrictions as reading by request ID. `mpctl run` waits up to ten seconds for its initial launch reply. If the reply is lost or stalls, it looks up the same submission for up to ten more seconds. A cancellation signal before dispatch stops the submission. Once dispatch starts, the CLI uses the same lookup to cancel the accepted request if it still needs the request ID.

The owner sees the command, environment, identity, claimed launcher context, and observed launcher ancestry. Future interactive input is part of the approved session's scope. Approving an interpreter also permits that interpreter to execute the supplied code or script. Imported modules, scripts, plugins, and other dependencies are not separately hashed.

`GET /v1/requests` lists requests for the owner. `GET /v1/requests/{id}` returns one request. The owner calls `POST /v1/requests/{id}/approve` with `{"fingerprint":"the displayed fingerprint"}`. Approvals expire after ten minutes, start once, and cannot be replayed for another operation. The helper rechecks the requested executable path and hash immediately before launch. A changed target gets `tool-changed` and needs a fresh submission.

`mpctl approve`, `deny`, `retry`, and `cancel` read the request's starting state before sending a single POST and wait up to ten seconds for its reply. If the reply is lost or stalls, the CLI spends up to ten more seconds reading the same request. Once the helper's history confirms the expected outcome, the CLI returns its usual JSON. A retry that stays blocked needs a newer recorded attempt. The CLI reports unconfirmed outcomes as errors.

Use `GET /v1/requests?limit=20` to read history in pages. The helper accepts limits from 1 to 50 and targets roughly 1 MiB per page. An individual request can exceed that target. The response includes the total `requestCount` and includes `nextBefore` when more requests are available. Pass that value as `before` on the next GET. The response echoes the applied `before` cursor. A cursor for a request that has aged out or belonged to an earlier helper instance returns the newest page.

The current release is not designed to defend against a hostile process changing files or reading credentials as the same remote user. Install binaries in an owner-controlled location and approve trusted tools. Different users cannot read the private state and token files under normal Unix permissions.

## Drive a running session

The request ID is also the session ID.

- `POST /v1/requests/{id}/input` accepts `{"data":"base64 bytes","eof":false}`. Frames are at most 64 KiB. Pipe EOF closes stdin. PTY EOF sends EOT.
- `GET /v1/requests/{id}/events?after=0` returns sequenced base64 stdout/stderr chunks and the next cursor. Start at 0 and pass the returned `next` value on the following poll. That acknowledges earlier chunks. Poll with the final cursor after consuming the last batch, including when that batch reports completion. `mpctl run` gives the final acknowledgement up to one second, with one retry if its reply is lost or stalls. It preserves the command result if the acknowledgement fails. There is one output consumer per session.
- `POST /v1/requests/{id}/resize` accepts `{"rows":40,"cols":120}` for a PTY. The helper can resize while a tool is slow to consume input. `mpctl run` keeps polling for output during a resize, closes the resize connection if its reply takes more than one second, and sends the latest size if more changes arrived.
- `POST /v1/requests/{id}/cancel` cancels pending or blocked requests and sends SIGTERM to running tools' process groups, followed by SIGKILL after two seconds if needed. A repeated or late cancellation returns `{"ok":true}` and preserves the recorded outcome.

When interrupted, `mpctl run` sends cancellation even while a poll or an output write is blocked. It gives each cancellation reply five seconds and closes the connection at the deadline. If both attempts have uncertain replies, it reads the same request to check whether it was cancelled or the tool already exited. The CLI still drains the tool's remaining output and returns its exit code.

When a launched request reports `sequencedInput: true`, a launcher can add an integer `sequence` to each input frame, starting at 0. Send the next frame only after the response acknowledges it with `nextSequence`. After a lost response, retry the last frame with the same sequence, bytes, and EOF flag. The helper acknowledges that repeat without a second write. Use one input mode for the life of the session. When a sequenced write fails partway, the helper closes input to protect against resending bytes already accepted by the tool.

Completion includes the child's `exitCode`. A signal exit uses 128 plus the signal number. Pipe mode preserves separate streams; PTY mode merges them. The native PTY has a controlling terminal, and the helper records the target's observed ancestry at launch.

After the launched tool exits, the helper sends SIGTERM to its process group. If members keep an inherited output pipe open for two seconds, the helper sends SIGKILL.

The output buffer holds at most 16 MiB of unacknowledged output. Overflow cancels the session and reports incomplete output. The helper retains at most 500 requests. When a new request or report needs room, the helper reclaims the oldest history that finished at least ten minutes earlier. Expired approvals age from their expiration time. A launched session starts aging once the process has exited and all output has been acknowledged. Pending approvals, blocked repairs, running tools, and unacknowledged output stay available. If nothing can be reclaimed, the helper declines the new request. Descendants that deliberately detach from the process group are outside cancellation guarantees. Detaching a process is also outside the tested permission path.

## Report a real permission block

`POST /v1/reports` accepts a positive `pid`, absolute `path`, failing `errno`, and an operation description. The helper records currently observable process ancestry. The controller labels the error as reported and the cause as uncertain. An optional `submissionID` lets callers recover the record through `GET /v1/requests?submissionID=<uuid>` while it is retained. `mpctl report` waits up to ten seconds for the reply, then looks up the same ID for up to ten more seconds if the reply is lost or stalls.

`GET /v1/status` returns helper signing identity, ancestry, app location, and the most recent live permission-operation evidence. There is no boolean that claims universal FDA or App Management access.

## Protected operations and repair

`POST /v1/requests` also accepts these operation specifications:

```json
{"operation":"probe","path":"/Users/owner/Library/Mail"}
```

This performs a read-only open without reading contents. `EPERM` confirms denial but leaves the cause uncertain. `EACCES` directs attention to Unix permissions and ACLs. An absent path is unverified. A successful open proves only that operation in the helper's current context.

`read-fixture` reads at most 256 bytes from an owned `probe.txt` in a `MacPermissionsFixture-` directory. `app-management-fixture` accepts a disposable app created by `scripts/create-fixture.py app` and changes its fixed resource marker from v1 to v2. Both require owner approval. The app update returns actual write evidence while leaving the global grant unverified.

For a blocked protected operation, the owner repairs macOS access on the remote desktop, then calls `POST /v1/requests/{id}/retry` with the original fingerprint. The helper performs the real operation again. Only success changes the result to `succeeded`. `deny` is owner-only and applies to pending or blocked requests.

Requests and sessions live in memory. Credential files survive a restart. Approvals expire on restart. `mpctl run` gives each approval poll, output poll, or input acknowledgement up to ten seconds for a complete reply and closes the connection at the deadline. If a poll reply stalls or the connection drops, the CLI gives recovery up to ten more seconds with the same request or output cursor. The approval deadline still limits the wait.

If an input reply stalls or the connection drops, `mpctl run` gives recovery up to ten more seconds by sending the identical frame when the helper advertises sequenced input. With older helpers, each frame has a single attempt. If input delivery remains uncertain while the tool is still running, `mpctl` reports the problem and requests cancellation of that session. A helper restart requires a fresh launch from the session service with its own retry or native session-resume arguments.

`mpctl read-fixture` waits up to ten seconds for its initial reply. If the reply is lost or stalls, the CLI looks up the submission ID for up to ten more seconds. It waits for the original approval when the helper confirms the request. If the helper can't confirm the submission, the CLI reports an error. While waiting for an approved read, the CLI uses ten-second polling deadlines and reconnects to the same request. When a known request disappears after a helper restart, the CLI submits the read for fresh approval. An interruption before dispatch stops the submission. After dispatch, the CLI cancels the same request and looks up the submission ID if it still needs the request ID.

`mpctl probe` and `mpctl probe --fixture-read` use the same submission deadline, lookup, and interruption handling. With `--wait`, the CLI prints the completed approval result as JSON and cancels the original request if interrupted while waiting.

`mpctl app-fixture-update` uses the same submission deadline, lookup, and interruption handling. It prints the request as JSON. The marker changes only after the owner approves that request.

The audit file records request IDs, fingerprints, timestamps, and decisions. It excludes arguments, environment values, input, output, and credentials. The local browser uses a separate session key, same-origin checks, a loopback Host check, and no CORS access. Request text renders with `textContent`.
