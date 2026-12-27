#pragma once

#include <cstdint>

namespace nodus {
namespace alpha {

// Save the socket mode for one synchronous HTTPD operation.
int makeHttpsSocketNonblocking(int socket);
bool restoreHttpsSocketFlags(int socket, int flags);
int waitForHttpsSocket(int socket, int64_t startedUs, int64_t budgetUs, bool write);

} // namespace alpha
} // namespace nodus
