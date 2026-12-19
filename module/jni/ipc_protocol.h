/* ipc_protocol.h — constants shared by the root DNS daemon and the
 * app-side Zygisk hook. Keep these two in sync; both include this header.
 */
#pragma once

#include <cstddef>

namespace shbypass {

/* Abstract-namespace AF_UNIX socket name (.sun_path[0] == '\0').
   Abstract sockets have no filesystem node, so the socket object keeps the
   creating process's SELinux type (the daemon runs in u:r:ksu:s0 -> type
   "ksu"), which is exactly what the existing rule
   `allow untrusted_app_all ksu unix_stream_socket {connectto read write ...}`
   permits. A filesystem-backed socket under /dev/socket would instead be
   relabelled ksu_file/sock_file and would NOT match that rule. */
static constexpr char SOCKET_NAME[] = "shbypass_dns_v12";

static constexpr std::size_t MAX_IPS_PER_QUERY = 16;

/* Fixed response frame: u32 BE seq + u32 BE count + 16 * 4-byte IPv4.
   Fixed length + seq echo makes partial/stale frames safe. */
static constexpr std::size_t RESP_FRAME_LEN = 8 + MAX_IPS_PER_QUERY * 4;

/* Total IPC deadline on the app side. Must exceed the daemon's worst case
   (3 DNS servers * dns_core::SERVER_TIMEOUT_MS) plus scheduling slack. */
static constexpr long IPC_TIMEOUT_MS = 2500;

}  /* namespace shbypass */
