#pragma once

#include <mbedtls/x509.h>
#include <time.h>

namespace nodus {
namespace alpha {

// Certificate dates are inclusive. Invalid input or an unavailable UTC clock
// rejects the certificate in either direction.
int certificateTimeIsPast(const mbedtls_x509_time* date, time_t now);
int certificateTimeIsFuture(const mbedtls_x509_time* date, time_t now);

} // namespace alpha
} // namespace nodus

extern "C" int __wrap_mbedtls_x509_time_is_past(const mbedtls_x509_time* date);
extern "C" int __wrap_mbedtls_x509_time_is_future(const mbedtls_x509_time* date);
