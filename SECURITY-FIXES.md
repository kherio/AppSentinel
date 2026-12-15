# Security fixes in AppSentinel (relative to upstream AppManager 4.1.1)

- **Local server (root/ADB mode)**: bound to `127.0.0.1` only (it listened on all interfaces);
  new handshake v1.3.0 in which the server reveals nothing derived from the token before the client
  has proven it knows it; 256-bit random token (legacy word-based tokens are regenerated); token is no
  longer written to logs; handshake timeout so an unauthenticated local app cannot hold the only slot.
- **Privileged launcher (`librun_server.so`)**: the server jars are verified by SHA-256 while being
  copied to `/data/local/tmp`; jars on shared storage (`/sdcard/AppManager`, `Android/data/.../cache`)
  that do not match the bundled ones are ignored.
- **Backup restore**: entries can no longer be written, deleted or linked outside of the destination
  through a previously extracted symbolic link; the destination check no longer accepts sibling
  directories sharing a prefix.
- **Android backup**: `server_config.xml` (local server token) is excluded from cloud backup/device transfer.
- `AuthFeatureDemultiplexer` (exported): constant-time key comparison, no crash on unknown feature.
- Debug log `am.txt` is now mode 0600.

Servers started by an older build speak an older protocol: run `killall am_local_server` once after updating.
