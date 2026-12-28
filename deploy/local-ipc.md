# Local IPC deployment

## Request admission

Each verified peer can have four concurrent requests reading bodies. Requests whose session lease matches the verified peer and principal binding share 32 reader slots. Login, unseal, and requests without a matching session share 16 reader slots. Body readers have 15 seconds to finish. Requests with complete bodies compete for 64 dispatch slots, and health reads no request body. Handlers still enforce live session leases and policy and record audit events.

The HPKE open, key rotation, and generate-data-key routes have limits for their encoded envelopes and escaped encryption contexts. HPKE accepts decoded PSKs of 32 to 1,024 bytes and PSK IDs of 1 to 1,024 bytes. Supply both fields together for PSK mode.

## Unix sockets

The daemon and SDK require an absolute socket path. Every ancestor must be a real directory owned by root or the trusted service UID, with no group or other write access. Root-owned sticky directories such as `/tmp` can occur above a protected socket directory. The socket's direct parent must have group and other writes disabled. The socket path itself must name a socket. Symlinks and parent traversal are rejected.

For standalone operation, provision the socket directory before starting the daemon. Give the daemon account ownership and give the client group directory traversal access. A mode of `2750` on a directory owned by `kms:kms-clients` gives the socket the client group. The daemon creates the socket with mode `0660`. For clients running under another account, obtain the service UID from trusted installation configuration and pass `kms-cli --unix-server-uid <uid>` or use the SDK's `KmsClient::with_unix_server_uid`. The SDK checks the connecting socket's kernel peer UID against this value.

The installed `rust-kms.socket` unit manages `/run/rust-kms/kms.sock`. Keep `socket_path` equal to the unit's `ListenStream` path. The daemon verifies that the inherited descriptor is a listening stream at that path and that the socket is owned by root or the service account with mode `0660`. The default SDK and CLI use the root-controlled directory created by the unit. Use the client group for socket access and configure the corresponding `auth_bindings.unix_uids` for KMS authorization.

## Windows named pipes

Run `kms-daemon` under a dedicated service account. Configure a local name such as `'\\.\pipe\rust-kms'` in `socket_path`. The daemon assigns the service account's user SID as pipe owner. Put permitted client account SIDs in `windows_pipe_allowed_sids` and map each authorized user SID to a KMS principal in `[auth_bindings.windows_sids]`. Store numeric canonical SID strings in both settings. The pipe ACL grants configured clients individual data rights and security-descriptor read access.

Distribute the service account SID through trusted installation configuration. Pass it with `kms-cli --windows-server-sid <service-sid>` or initialize the SDK with `KmsClient::with_windows_server_sid`. On every new connection the SDK checks the owner on the open handle and completes a bounded preface exchange before using HTTP. Update the daemon and clients together so they both use this exchange.

Put configuration, policy, protected secret and recovery files on a trusted filesystem beneath directories writable only by the service account or trusted administrators. Apply protected DACLs and use paths whose ancestors are free of reparse points. For offline custody, apply the same requirements to the working directory, removable media, and any off-host storage used to stage protected inputs before opening them locally. The daemon and CLI check the consumed file handle for the expected disk object type, owner and DACL, and reject reparse points. Service-owned secrets must have the service account as owner. The configuration reader also accepts `SYSTEM` or `BUILTIN\Administrators` ownership.

Windows creates new private state and audit artifacts with the service account as owner and a protected DACL. Before upgrading, verify that existing audit segments and lock files carry that owner and a protected DACL. A writer can refuse older files that inherited their ACL. Apply the expected permissions offline before opening the writer. Preserve the files and their audit contents.
